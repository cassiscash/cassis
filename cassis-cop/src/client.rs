//! The wallet's side of a flow: dial a server, keep its page resolved
//! for the host to draw, and pass on what it asks of the wallet's money.

use crate::lines::{Lines, Out, spawn_writer};
use crate::{ALPN, CopUri, SESSION_NOT_FOUND};
use cassis_core::rt::{self, Task};
use hypereffect::client::{Changes, Client, ResolvedTree};
use hypereffect::message::parse_line;
use hypereffect::{Metadata, Value, json};
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayUrl};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// The page as it stands, resolved: expressions evaluated against the
/// signals, defaults filled in. Draw `tree`; `changes` says what to
/// draw again since the last one.
#[derive(Clone, Debug)]
pub struct Page {
    pub tree: Vec<ResolvedTree>,
    pub changes: Changes,
    pub metadata: Metadata,
    /// The signals bound controls show (`bind` paths into it).
    pub signals: Value,
}

/// An `invoicerequest`: the server offers money and asks for an
/// invoice to pay it with.
#[derive(Clone, Debug, PartialEq)]
pub struct PaymentOffer {
    pub amount_sat: u64,
    /// To show, and to put in the invoice.
    pub description: Option<String>,
}

/// How the URI that opened a flow may be used, from the server's
/// metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// It may start any number of flows.
    #[default]
    Reusable,
    /// It starts one flow: scanning it again should reopen that flow,
    /// not start another.
    SingleUse,
}

impl Mode {
    pub fn of(metadata: &Metadata) -> Self {
        match metadata.extra.get("mode").map(String::as_str) {
            Some("single_use") => Self::SingleUse,
            _ => Self::Reusable,
        }
    }
}

/// What a flow tells the wallet. Called from one background task, in
/// order: hand the work to the UI's thread and return quickly.
pub trait OrderView: Send + Sync {
    /// The page changed.
    fn on_page(&self, page: Page);

    /// The server asks to be paid this Cassis invoice (JSON, unchecked:
    /// COP never looks inside). Show the wallet's own payment screen,
    /// with what the invoice says, never what the page says. A later
    /// one replaces it.
    fn on_payment_request(&self, invoice: Value);

    /// The server offers money: answer with
    /// [`OrderFlow::send_invoice`] if the user accepts, or not at all.
    fn on_payment_offer(&self, offer: PaymentOffer);

    /// The flow ended: the server's `close` reason when it gave one
    /// ([`SESSION_NOT_FOUND`] for a session it no longer has), else
    /// what went wrong, if anything.
    fn on_closed(&self, reason: Option<String>);
}

struct Shared {
    client: Mutex<Client>,
    view: Arc<dyn OrderView>,
    /// Lines for the server.
    out: mpsc::UnboundedSender<Out>,
    /// Set when the wallet changed the page itself (pressing, typing).
    dirty: Notify,
}

impl Shared {
    fn client(&self) -> std::sync::MutexGuard<'_, Client> {
        self.client.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Hand the page to the view if anything changed.
    fn show(&self) {
        let page = {
            let mut client = self.client();
            let changes = client.take_changes();
            if changes.is_empty() {
                return;
            }
            Page {
                tree: client.tree(),
                changes,
                metadata: client.metadata().clone(),
                signals: client.signals().clone(),
            }
        };
        self.view.on_page(page);
    }

    /// Act on one line from the server.
    fn receive(&self, line: &str) {
        match parse_line(line) {
            Ok(("invoice", body)) => {
                if let Some(invoice) = body.get("invoice").filter(|v| v.is_object()) {
                    self.view.on_payment_request(invoice.clone());
                }
            }
            Ok(("invoicerequest", body)) => {
                if let Some(amount_sat) = body.get("amount").and_then(Value::as_u64) {
                    self.view.on_payment_offer(PaymentOffer {
                        amount_sat,
                        description: body
                            .get("description")
                            .and_then(Value::as_str)
                            .map(Into::into),
                    });
                }
            }
            _ => self.client().receive_line(line),
        }
    }
}

/// One flow with a server. Dropping it ends the flow.
pub struct OrderFlow {
    uri: CopUri,
    session: String,
    shared: Arc<Shared>,
    connection: Connection,
    tasks: [Task; 3],
}

impl OrderFlow {
    /// Dial the server of `uri` from `endpoint` (its key is who the
    /// server sees: a stable one per server, say) and open a flow.
    /// `resume` names an earlier flow's session: the server resumes it
    /// or closes with [`SESSION_NOT_FOUND`]. `None` starts a new one.
    pub async fn open(
        endpoint: &Endpoint,
        uri: CopUri,
        resume: Option<String>,
        view: Arc<dyn OrderView>,
    ) -> Result<Self, String> {
        if uri.relay_is_onion() {
            return Err("this server is only reachable over Tor, which is not supported".into());
        }
        let mut addr = EndpointAddr::new(
            PublicKey::from_str(&uri.endpoint).map_err(|e| format!("endpoint id: {e}"))?,
        );
        if let Some(relay) = &uri.relay {
            addr = addr.with_relay_url(
                RelayUrl::from_str(relay).map_err(|e| format!("relay {relay}: {e}"))?,
            );
        }
        let connection = rt::timeout(CONNECT_TIMEOUT, endpoint.connect(addr, ALPN))
            .await
            .map_err(|_| "the server did not answer in time".to_string())?
            .map_err(|e| format!("connect: {e:#}"))?;
        let (send, receive) = connection
            .open_bi()
            .await
            .map_err(|e| format!("open stream: {e}"))?;

        let force_resume = resume.is_some();
        let session = resume.unwrap_or_else(crate::new_session_id);
        let mut hello = json!({ "session": session });
        if !uri.params.is_empty() {
            hello["params"] = json!(uri.params);
        }
        if force_resume {
            hello["force_resume"] = json!(true);
        }
        let mut client = Client::new();
        let hello = client.hello_with(&hello);

        let (out, writer) = spawn_writer(send, connection.clone());
        let _ = out.send(Out::Line(hello));
        let shared = Arc::new(Shared {
            client: Mutex::new(client),
            view,
            out,
            dirty: Notify::new(),
        });

        // Reading is not cancel safe, so it has a task of its own that
        // hands the lines to the one that acts on them.
        let (lines_tx, mut lines) = mpsc::unbounded_channel::<Result<String, String>>();
        let reader = rt::spawn(async move {
            let mut incoming = Lines::new(receive);
            loop {
                match incoming.next().await {
                    Ok(Some(line)) => {
                        if lines_tx.send(Ok(line)).is_err() {
                            return;
                        }
                    }
                    Ok(None) => return,
                    Err(error) => {
                        let _ = lines_tx.send(Err(error));
                        return;
                    }
                }
            }
        });
        let events = {
            let shared = shared.clone();
            rt::spawn(async move {
                let mut failure = None;
                loop {
                    tokio::select! {
                        line = lines.recv() => {
                            // Act on every line already here before
                            // drawing: a page arrives as many lines.
                            let mut next = line;
                            let ended = loop {
                                match next {
                                    Some(Ok(text)) => shared.receive(&text),
                                    Some(Err(error)) => {
                                        failure = Some(error);
                                        break true;
                                    }
                                    None => break true,
                                }
                                match lines.try_recv() {
                                    Ok(more) => next = Some(more),
                                    Err(mpsc::error::TryRecvError::Empty) => break false,
                                    Err(mpsc::error::TryRecvError::Disconnected) => break true,
                                }
                            };
                            shared.show();
                            if ended {
                                break;
                            }
                        }
                        _ = shared.dirty.notified() => shared.show(),
                    }
                }
                let reason = {
                    let mut client = shared.client();
                    let reason = client.closed().and_then(|close| close.reason.clone());
                    client.close();
                    reason
                };
                shared.show();
                shared.view.on_closed(reason.or(failure));
            })
        };
        Ok(Self {
            uri,
            session,
            shared,
            connection,
            tasks: [writer, reader, events],
        })
    }

    pub fn uri(&self) -> &CopUri {
        &self.uri
    }

    /// The flow's session, to reopen it later with
    /// [`OrderFlow::open`].
    pub fn session(&self) -> &str {
        &self.session
    }

    /// The server's metadata so far.
    pub fn metadata(&self) -> Metadata {
        self.shared.client().metadata().clone()
    }

    pub fn mode(&self) -> Mode {
        Mode::of(self.shared.client().metadata())
    }

    /// The page as it stands.
    pub fn page(&self) -> Page {
        let client = self.shared.client();
        Page {
            tree: client.tree(),
            changes: Changes::default(),
            metadata: client.metadata().clone(),
            signals: client.signals().clone(),
        }
    }

    /// The user pressed element `id`: run its `onPress`.
    pub fn press(&self, id: &str) {
        self.trigger(id, "onPress");
    }

    /// Run the handler in attribute `event` (`onPress`, `onChange`, ...)
    /// of element `id`: its local signal changes, and the action it
    /// sends, if any.
    pub fn trigger(&self, id: &str, event: &str) {
        let line = self.shared.client().trigger(id, event);
        if let Some(line) = line {
            let _ = self.shared.out.send(Out::Line(line));
        }
        self.shared.dirty.notify_one();
    }

    /// The user changed a bound control: write `value` at the signal
    /// `path` (as `order.note`). Local: the server sees it with the
    /// next action.
    pub fn set_signal(&self, path: &str, value: Value) {
        self.shared.client().write(path, value);
        self.shared.dirty.notify_one();
    }

    /// Answer a [`PaymentOffer`] with a Cassis invoice (JSON).
    pub fn send_invoice(&self, invoice: Value) {
        let _ = self
            .shared
            .out
            .send(Out::Line(hypereffect::message::encode_line(
                "invoice",
                &json!({ "invoice": invoice }),
            )));
    }

    /// End the flow, once what is queued is sent.
    pub fn close(&self) {
        let _ = self.shared.out.send(Out::Close);
    }
}

impl Drop for OrderFlow {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"done");
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Whether a flow ended because the server no longer has its session.
pub fn is_session_not_found(reason: Option<&str>) -> bool {
    reason == Some(SESSION_NOT_FOUND)
}
