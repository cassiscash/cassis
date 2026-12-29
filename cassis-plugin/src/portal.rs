//! The host wallet serving an order portal of its own (a payment link,
//! a shop): it builds pages as JSON, and the plugin sends only what
//! changed.

use crate::cassis::Inner;
use crate::error::CassisError;
use crate::types::{InvoiceRequest, InvoiceSummary};
use async_trait::async_trait;
use cassis_cop::page::page_from_json;
use cassis_cop::{Action, Hello, Metadata, PortalFlow, PortalHandler, Value};
use cassis_core::wallet_api;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::warn;

/// What a client opened a flow with.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "camelCase")
)]
pub struct PortalHello {
    /// The client's name for the flow: whoever has it may reopen it.
    pub session: String,
    /// The parameters of the URI it was opened from.
    pub params: HashMap<String, String>,
    /// The client asks to reopen `session` and nothing else: if the
    /// host does not know it, close with `session_not_found`.
    pub force_resume: bool,
    /// The client's iroh key: a hint (for rate limits, say), never an
    /// account. Wallets choose how often they change it.
    pub peer: String,
}

/// Something the user did on a page.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "camelCase")
)]
pub struct PortalAction {
    /// The `action` of the handler that ran.
    pub name: String,
    /// Its `payload`, as JSON.
    pub payload: Option<String>,
    /// The client's signals when it ran (what the user typed), as a
    /// JSON object.
    pub signals: String,
}

/// Who the portal is, as clients show it.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "camelCase")
)]
pub struct PortalMetadata {
    pub name: Option<String>,
    pub description: Option<String>,
    /// The URL of an icon.
    pub icon: Option<String>,
    /// Tell the client not to start new flows from the URI (a refund,
    /// say). The portal must still pay out once only.
    pub single_use: bool,
}

/// What the host does with the flows of its portal. Called from the
/// plugin's threads, each flow's calls in order: hand the work to the
/// host's own thread and return quickly. Everything in them is user
/// input.
#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
pub trait PortalListener: Send + Sync {
    /// A flow opened: render its first page (or request a payment
    /// right away). Keep `flow` to change it later, when a payment
    /// arrives, say.
    fn on_open(&self, flow: Arc<PortalSession>, hello: PortalHello);

    /// The user did something on the page.
    fn on_action(&self, flow: Arc<PortalSession>, action: PortalAction);

    /// The client answered [`PortalSession::offer_payment`] with this
    /// invoice, checked: `Cassis::pay` it, if it is for what was
    /// offered.
    fn on_invoice(&self, flow: Arc<PortalSession>, invoice: InvoiceSummary);

    /// The flow ended.
    fn on_closed(&self, flow: Arc<PortalSession>);
}

/// One flow of the portal. Every call returns at once, but
/// `request_payment`; once the flow ended they do nothing.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct PortalSession {
    flow: PortalFlow,
    inner: Arc<Inner>,
    node: cassis_node::Node,
}

#[cfg_attr(feature = "uniffi", uniffi::export(async_runtime = "tokio"))]
impl PortalSession {
    /// The client's name for the flow (see [`PortalHello::session`]).
    pub fn session(&self) -> String {
        self.flow.session().into()
    }

    /// Whether the client is still there.
    pub fn is_open(&self) -> bool {
        self.flow.is_open()
    }

    /// Show `page` (JSON): an element, or a list of them, each with its
    /// `id`, its `type` (a hypereffect component), its attributes and
    /// its `children`. Elements are matched by id with the page shown
    /// before and only what changed is sent, so ids should name what
    /// they show (`item-42`), each once.
    pub fn render(&self, page: String) -> Result<(), CassisError> {
        let page: Value = serde_json::from_str(&page)
            .map_err(|e| CassisError::invalid(format!("the page is not JSON: {e}")))?;
        self.flow
            .render(page_from_json(&page).map_err(CassisError::invalid)?);
        Ok(())
    }

    /// Merge `patch` (a JSON object) into the client's signals.
    pub fn set_signals(&self, patch: String) -> Result<(), CassisError> {
        let patch: Value = serde_json::from_str(&patch)
            .map_err(|e| CassisError::invalid(format!("the patch is not JSON: {e}")))?;
        if !patch.is_object() {
            return Err(CassisError::invalid("the patch must be a JSON object"));
        }
        self.flow.set_signals(patch);
        Ok(())
    }

    pub fn set_metadata(&self, metadata: PortalMetadata) {
        let mut sent = Metadata::new();
        sent.name = metadata.name;
        sent.description = metadata.description;
        sent.icon = metadata.icon;
        self.flow.set_metadata(sent, metadata.single_use);
    }

    /// Issue an invoice and ask the client to pay it. Its payment comes
    /// through `on_incoming` like any other: match it by payment hash.
    /// A later one replaces it.
    pub async fn request_payment(
        &self,
        request: InvoiceRequest,
    ) -> Result<InvoiceSummary, CassisError> {
        let (invoice, summary) = self.inner.create_invoice(&self.node, request).await?;
        self.flow
            .request_payment(serde_json::to_value(&invoice).map_err(CassisError::invalid)?);
        Ok(summary)
    }

    /// Offer the client `amount_sat`, for it to answer with an invoice
    /// ([`PortalListener::on_invoice`]), or not at all: never wait for
    /// it.
    pub fn offer_payment(&self, amount_sat: u64, description: Option<String>) {
        self.flow.offer_payment(amount_sat, description);
    }

    /// End the flow, with a `close` reason when given
    /// (`session_not_found`, say).
    pub fn close(&self, reason: Option<String>) {
        self.flow.close(reason);
    }
}

/// The host's [`PortalListener`], as the portal's flows report to it.
pub(crate) struct Portal {
    listener: Arc<dyn PortalListener>,
    inner: Arc<Inner>,
    node: cassis_node::Node,
}

impl Portal {
    pub fn new(
        listener: Arc<dyn PortalListener>,
        inner: Arc<Inner>,
        node: cassis_node::Node,
    ) -> Self {
        Self {
            listener,
            inner,
            node,
        }
    }

    fn session(&self, flow: &PortalFlow) -> Arc<PortalSession> {
        Arc::new(PortalSession {
            flow: flow.clone(),
            inner: self.inner.clone(),
            node: self.node.clone(),
        })
    }
}

#[async_trait]
impl PortalHandler for Portal {
    async fn on_open(&self, flow: PortalFlow, hello: Hello) {
        let hello = PortalHello {
            session: hello.session,
            params: hello.params.into_iter().collect(),
            force_resume: hello.force_resume,
            peer: hello.peer.to_string(),
        };
        self.listener.on_open(self.session(&flow), hello);
    }

    async fn on_action(&self, flow: &PortalFlow, action: Action) {
        let action = PortalAction {
            name: action.name,
            payload: action.payload.map(|payload| payload.to_string()),
            signals: Value::Object(action.signals).to_string(),
        };
        self.listener.on_action(self.session(flow), action);
    }

    async fn on_invoice(&self, flow: &PortalFlow, invoice: Value) {
        match wallet_api::parse_invoice(&invoice.to_string())
            .map_err(CassisError::invalid)
            .and_then(|invoice| InvoiceSummary::of(&invoice))
        {
            Ok(invoice) => self.listener.on_invoice(self.session(flow), invoice),
            Err(error) => warn!("portal: ignoring an invoice: {error}"),
        }
    }

    async fn on_closed(&self, flow: &PortalFlow) {
        self.listener.on_closed(self.session(flow));
    }
}
