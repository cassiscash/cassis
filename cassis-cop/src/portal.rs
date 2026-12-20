//! The server's side of flows: a wallet serving its own portal (a
//! payment link, a shop) on its iroh endpoint. The host builds pages as
//! trees and this crate sends only what changed.

use crate::lines::{Lines, Out, spawn_writer};
use crate::{ALPN, CopUri};
use async_trait::async_trait;
use cassis_core::transport::Transport;
use hypereffect::message::{encode_line, parse_line};
use hypereffect::vtree::{self, Node};
use hypereffect::{Action, Close, Map, Metadata, RendererMessage, ServerMessage, Value, json};
use iroh::endpoint::Connection;
use iroh::{Endpoint, PublicKey};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// What a client opened a flow with.
#[derive(Clone, Debug)]
pub struct Hello {
    /// The client's name for the flow: a bearer token, so whoever has it
    /// may reopen the flow.
    pub session: String,
    /// The parameters of the URI it was opened from.
    pub params: BTreeMap<String, String>,
    /// The client asks to reopen `session` and nothing else: if it is
    /// unknown, [`PortalFlow::close`] with
    /// [`SESSION_NOT_FOUND`](crate::SESSION_NOT_FOUND).
    pub force_resume: bool,
    /// The client's iroh key. A hint (for rate limits, say), never an
    /// account: wallets choose how often they change it.
    pub peer: PublicKey,
}

/// What a wallet does with the flows of its portal. Each flow's calls
/// come in order, the next once the last returns. Everything in them
/// is user input.
#[async_trait]
pub trait PortalHandler: Send + Sync {
    /// A flow opened: send its first page (or an invoice right away).
    /// Keep `flow` to change it later, when a payment arrives, say.
    async fn on_open(&self, flow: PortalFlow, hello: Hello);

    /// The user did something on the page.
    async fn on_action(&self, flow: &PortalFlow, action: Action);

    /// The client answered an [`PortalFlow::offer_payment`] with this
    /// Cassis invoice (JSON, unchecked).
    async fn on_invoice(&self, flow: &PortalFlow, invoice: Value);

    /// The flow ended.
    async fn on_closed(&self, _flow: &PortalFlow) {}
}

/// One flow of the portal. Cheap to clone; every call queues what to
/// send and returns at once. Once the flow ended they do nothing.
#[derive(Clone)]
pub struct PortalFlow {
    session: Arc<str>,
    out: mpsc::UnboundedSender<Out>,
    /// The page last sent, to send only what changes.
    page: Arc<Mutex<Vec<Node>>>,
}

impl PortalFlow {
    pub fn session(&self) -> &str {
        &self.session
    }

    /// Whether the client is still there.
    pub fn is_open(&self) -> bool {
        !self.out.is_closed()
    }

    fn send(&self, messages: impl IntoIterator<Item = ServerMessage>) {
        let lines: String = messages.into_iter().map(|m| m.to_line()).collect();
        if !lines.is_empty() {
            let _ = self.out.send(Out::Line(lines));
        }
    }

    /// Show `page`, as a whole: only what differs from the last one is
    /// sent. Elements are matched by id, so ids should name what they
    /// show (`item-42`), and each may appear once.
    pub fn render(&self, page: Vec<Node>) {
        let mut last = self.page.lock().unwrap_or_else(|e| e.into_inner());
        self.send(vtree::diff_into(None, &last, &page));
        *last = page;
    }

    /// Merge `patch` into the client's signals.
    pub fn set_signals(&self, patch: Value) {
        self.send([ServerMessage::signal(patch)]);
    }

    /// Say who the portal is. `single_use` tells the client not to
    /// start new flows from the URI (for a refund, say); the portal must
    /// still pay out once only.
    pub fn set_metadata(&self, mut metadata: Metadata, single_use: bool) {
        if single_use {
            metadata.extra.insert("mode".into(), "single_use".into());
        }
        self.send([ServerMessage::from(metadata)]);
    }

    /// Ask the client to pay this Cassis invoice (JSON). A later one
    /// replaces it.
    pub fn request_payment(&self, invoice: Value) {
        let _ = self.out.send(Out::Line(encode_line(
            "invoice",
            &json!({ "invoice": invoice }),
        )));
    }

    /// Offer the client `amount_sat`, for it to answer with an invoice
    /// ([`PortalHandler::on_invoice`]), or not at all: never wait for it.
    pub fn offer_payment(&self, amount_sat: u64, description: Option<String>) {
        let mut body = json!({ "amount": amount_sat });
        if let Some(description) = description {
            body["description"] = json!(description);
        }
        let _ = self
            .out
            .send(Out::Line(encode_line("invoicerequest", &body)));
    }

    /// End the flow, with a `close` reason when given.
    pub fn close(&self, reason: Option<String>) {
        if let Some(reason) = reason {
            self.send([ServerMessage::from(Close::new(reason))]);
        }
        let _ = self.out.send(Out::Close);
    }
}

/// Serve the portal on `transport`'s endpoint, next to what it serves
/// already, with `handler` answering every flow.
pub fn serve_portal(transport: &Transport, handler: Arc<dyn PortalHandler>) {
    transport.accept(
        ALPN,
        Arc::new(move |connection| {
            let handler = handler.clone();
            cassis_core::rt::spawn(async move {
                if let Err(error) = serve_flow(connection, handler).await {
                    debug!("portal flow ended: {error}");
                }
            });
        }),
    );
}

/// The URI that opens the portal served at `endpoint`, through its home
/// relay when it has one, with `params`.
pub fn portal_uri(endpoint: &Endpoint, params: BTreeMap<String, String>) -> CopUri {
    let mut uri =
        CopUri::new(&endpoint.id().to_string()).expect("an endpoint id is 64 hex characters");
    uri.relay = endpoint
        .addr()
        .relay_urls()
        .next()
        .map(|url| url.to_string());
    uri.params = params;
    uri
}

/// Run one flow of `connection` with `handler` until it ends.
pub async fn serve_flow(
    connection: Connection,
    handler: Arc<dyn PortalHandler>,
) -> Result<(), String> {
    let peer = connection.remote_id();
    let (send, receive) = connection
        .accept_bi()
        .await
        .map_err(|e| format!("accept stream: {e}"))?;
    let mut lines = Lines::new(receive);
    let first = lines.next().await?.ok_or("closed before its hello")?;
    let Ok(RendererMessage::Hello(hello)) = RendererMessage::parse(&first) else {
        connection.close(0u32.into(), b"no hello");
        return Err("the flow does not start with a hello".into());
    };
    let Some(hello) = read_hello(&hello, peer) else {
        connection.close(0u32.into(), b"no session");
        return Err("the hello has no session".into());
    };
    let (out, _writer) = spawn_writer(send, connection.clone());
    let flow = PortalFlow {
        session: hello.session.as_str().into(),
        out,
        page: Default::default(),
    };
    handler.on_open(flow.clone(), hello).await;
    let ended = loop {
        let line = match lines.next().await {
            Ok(Some(line)) => line,
            Ok(None) => break Ok(()),
            Err(error) => break Err(error),
        };
        // `invoice` is COP's, not hypereffect's.
        if let Ok(("invoice", body)) = parse_line(&line) {
            match body.get("invoice").filter(|v| v.is_object()) {
                Some(invoice) => handler.on_invoice(&flow, invoice.clone()).await,
                None => warn!("portal: ignoring an invoice message without an invoice"),
            }
            continue;
        }
        match RendererMessage::parse(&line) {
            Ok(RendererMessage::Action(action)) => handler.on_action(&flow, action).await,
            Ok(RendererMessage::Hello(_)) => warn!("portal: ignoring a second hello"),
            // A portal with a file control is not supported yet.
            Ok(RendererMessage::File(_)) => warn!("portal: ignoring a file"),
            Err(error) => warn!("portal: ignoring a message: {error}"),
        }
    };
    handler.on_closed(&flow).await;
    let _ = flow.out.send(Out::Close);
    ended
}

fn read_hello(hello: &Map<String, Value>, peer: PublicKey) -> Option<Hello> {
    let session = hello
        .get("session")
        .and_then(Value::as_str)
        .filter(|session| !session.is_empty())?;
    let params = hello
        .get("params")
        .and_then(|params| serde_json::from_value(params.clone()).ok())
        .unwrap_or_default();
    Some(Hello {
        session: session.into(),
        params,
        force_resume: hello.get("force_resume").and_then(Value::as_bool) == Some(true),
        peer,
    })
}
