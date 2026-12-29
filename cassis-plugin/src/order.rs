//! The host wallet as a client of order portals: it draws the page a
//! portal sends, passes presses and typing back, and pays (or is paid)
//! when the portal asks.

use crate::cassis::{Inner, lock};
use crate::error::CassisError;
use crate::types::{InvoiceRequest, InvoiceSummary};
use cassis_cop::page::page_to_json;
use cassis_cop::{Mode, OrderFlow, OrderView, Page, Value};
use cassis_core::wallet_api;
use iroh::PublicKey;
use std::sync::{Arc, Mutex};
use tracing::warn;

/// How long the invoice answering a [`PaymentOffer`] may be paid.
const OFFER_INVOICE_EXPIRY_SECS: u64 = 600;

/// The portal offers money and asks for an invoice to pay it with.
#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "camelCase")
)]
pub struct PaymentOffer {
    pub amount_sat: u64,
    /// To show, and to put in the invoice.
    pub description: Option<String>,
}

/// How the URI that opened a flow may be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "camelCase")
)]
pub enum OrderMode {
    /// It may start any number of flows.
    Reusable,
    /// It starts one flow: scanning it again should reopen that flow
    /// (`resume` with its session), not start another.
    SingleUse,
}

/// What a flow tells the host. Called from one background thread, in
/// order: hand the work to the UI's thread and return quickly.
#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
pub trait OrderListener: Send + Sync {
    /// The page changed: draw it. `page` is JSON, `{tree, changed,
    /// reset, removed, metadata}`: `tree` the elements, resolved (each
    /// with `id`, `type`, its `attrs` and `children`), `changed` the
    /// ids of the ones to draw again (`""` for the list of top
    /// elements), `reset` to draw it all anew, `signals` what controls
    /// bound to them (`bind`) show.
    fn on_page(&self, page: String);

    /// The portal asks to be paid this invoice: show the wallet's own
    /// payment screen, with what the invoice says, never what the page
    /// says, and `Cassis::pay` it if the user agrees. A later one
    /// replaces it.
    fn on_payment_request(&self, invoice: InvoiceSummary);

    /// The portal offers money: [`OrderSession::accept_offer`] if the
    /// user agrees, or nothing.
    fn on_payment_offer(&self, offer: PaymentOffer);

    /// The flow ended: the portal's reason when it gave one
    /// (`session_not_found` when it no longer has the session asked to
    /// resume), else what went wrong, if anything.
    fn on_closed(&self, reason: Option<String>);
}

/// The listener, as a flow reports to it, and the offer it was last
/// told of.
pub(crate) struct View {
    listener: Arc<dyn OrderListener>,
    /// The only one its invoices may pay, if the link names one.
    payee: Option<PublicKey>,
    offer: Mutex<Option<PaymentOffer>>,
}

impl View {
    pub fn new(listener: Arc<dyn OrderListener>, payee: Option<PublicKey>) -> Self {
        Self {
            listener,
            payee,
            offer: Mutex::new(None),
        }
    }
}

impl OrderView for View {
    fn on_page(&self, page: Page) {
        self.listener.on_page(page_to_json(&page).to_string());
    }

    fn on_payment_request(&self, invoice: Value) {
        match wallet_api::parse_invoice(&invoice.to_string())
            .map_err(CassisError::invalid)
            .and_then(|invoice| match self.payee {
                Some(payee) if payee != *invoice.receiver.payee() => Err(CassisError::invalid(
                    "it pays another payee than the link's",
                )),
                _ => InvoiceSummary::of(&invoice),
            }) {
            Ok(invoice) => self.listener.on_payment_request(invoice),
            Err(error) => warn!("order: ignoring an invoice: {error}"),
        }
    }

    fn on_payment_offer(&self, offer: cassis_cop::PaymentOffer) {
        let offer = PaymentOffer {
            amount_sat: offer.amount_sat,
            description: offer.description,
        };
        *lock(&self.offer) = Some(offer.clone());
        self.listener.on_payment_offer(offer);
    }

    fn on_closed(&self, reason: Option<String>) {
        self.listener.on_closed(reason);
    }
}

/// A flow with an order portal. Ends when closed or dropped, or when
/// the plugin is suspended.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct OrderSession {
    flow: OrderFlow,
    view: Arc<View>,
    inner: Arc<Inner>,
    node: cassis_node::Node,
}

impl OrderSession {
    pub(crate) fn new(
        flow: OrderFlow,
        view: Arc<View>,
        inner: Arc<Inner>,
        node: cassis_node::Node,
    ) -> Self {
        Self {
            flow,
            view,
            inner,
            node,
        }
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export(async_runtime = "tokio"))]
impl OrderSession {
    /// The URI it was opened from.
    pub fn uri(&self) -> String {
        self.flow.uri().to_string()
    }

    /// The flow's session: keep it (with the URI) to reopen the flow
    /// later with `Cassis::open_order`. Whoever has it may reopen it.
    pub fn session(&self) -> String {
        self.flow.session().into()
    }

    pub fn mode(&self) -> OrderMode {
        match self.flow.mode() {
            Mode::Reusable => OrderMode::Reusable,
            Mode::SingleUse => OrderMode::SingleUse,
        }
    }

    /// The page as it stands, as in [`OrderListener::on_page`], all
    /// of it to draw.
    pub fn page(&self) -> String {
        page_to_json(&self.flow.page()).to_string()
    }

    /// The user pressed element `id`: run its `onPress`.
    pub fn press(&self, id: String) {
        self.flow.press(&id);
    }

    /// Run the handler in attribute `event` (`onPress`, `onChange`,
    /// ...) of element `id`.
    pub fn trigger(&self, id: String, event: String) {
        self.flow.trigger(&id, &event);
    }

    /// The user changed a bound control: write `value` (JSON) at the
    /// signal `path` (as `order.note`). The page is drawn again through
    /// `on_page`; the portal sees it with the next action.
    pub fn set_signal(&self, path: String, value: String) -> Result<(), CassisError> {
        let value: Value = serde_json::from_str(&value)
            .map_err(|e| CassisError::invalid(format!("the value is not JSON: {e}")))?;
        self.flow.set_signal(&path, value);
        Ok(())
    }

    /// Take the money the portal last offered: issue an invoice for it
    /// on `networks` (every wallet's when empty) and send it. Its
    /// payment comes through `on_incoming` like any other.
    pub async fn accept_offer(&self, networks: Vec<String>) -> Result<InvoiceSummary, CassisError> {
        let offer = lock(&self.view.offer)
            .clone()
            .ok_or_else(|| CassisError::state("the portal offers nothing"))?;
        let request = InvoiceRequest {
            amount_msat: offer.amount_sat.saturating_mul(1000),
            networks,
            description: offer.description,
            expires_in_secs: OFFER_INVOICE_EXPIRY_SECS,
        };
        let (invoice, summary) = self.inner.create_invoice(&self.node, request).await?;
        self.flow
            .send_invoice(serde_json::to_value(&invoice).map_err(CassisError::invalid)?);
        // Answered once; a failure above leaves it to answer again.
        lock(&self.view.offer).take();
        Ok(summary)
    }

    /// End the flow, once what is queued is sent.
    pub fn close(&self) {
        self.flow.close();
    }
}
