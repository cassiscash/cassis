//! cassis-plugin's objects for Dart, taking closures where they take a
//! trait. Listener closures are called one at a time, in order.

use crate::api::hooks::{DartWallet, DoneReply, OutgoingReply, TextReply};
use cassis_plugin::{
    Cassis, CassisConfig, CassisError, CassisInfo, CassisListener, FundRequest, GatewayAccount,
    GatewayLink, GatewayProfile, GatewayProviders, GatewayStatus, HtlcInfo, IncomingPayment,
    InvoiceRecord, InvoiceRequest, InvoiceSummary, OrderListener, OrderMode, OrderSession,
    PaymentOffer, PaymentRecord, PaymentReport, PaymentUpdate, PortalAction, PortalHello,
    PortalListener, PortalMetadata, PortalSession, RouteChoice,
};
use flutter_rust_bridge::{DartFnFuture, frb};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Call `f` with each value sent, one at a time, in order, until the
/// sender is dropped.
fn forward<T: Send + 'static>(
    f: impl Fn(T) -> DartFnFuture<()> + Send + Sync + 'static,
) -> mpsc::UnboundedSender<T> {
    let (sender, mut values) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(value) = values.recv().await {
            f(value).await;
        }
    });
    sender
}

/// See `cassis_plugin::Cassis`.
#[frb(opaque)]
pub struct CassisPlugin(Arc<Cassis>);

impl CassisPlugin {
    #[frb(sync)]
    pub fn new(config: CassisConfig) -> Result<Self, CassisError> {
        Cassis::new(config).map(Self)
    }

    /// The plugin itself, for the host's own Rust crates: those whose
    /// wallets implement `HtlcWallet` in Rust register them with
    /// `add_wallet` on it, Dart passing them this `CassisPlugin`.
    #[frb(ignore)]
    pub fn cassis(&self) -> &Arc<Cassis> {
        &self.0
    }

    /// Where payments are reported; replaces the one set before.
    pub async fn set_listener(
        &self,
        on_payment_update: impl Fn(PaymentUpdate) -> DartFnFuture<()> + Send + Sync + 'static,
        on_incoming: impl Fn(IncomingPayment) -> DartFnFuture<()> + Send + Sync + 'static,
    ) {
        self.0.set_listener(Arc::new(Listener {
            payment_update: forward(on_payment_update),
            incoming: forward(on_incoming),
        }));
    }

    /// Pay and be paid on `network` through the host wallet these hooks
    /// are (see `cassis_plugin::HtlcWallet`).
    #[allow(clippy::too_many_arguments)]
    pub async fn add_wallet(
        &self,
        network: String,
        incoming_delta_secs: Option<u64>,
        receive_target: impl Fn(String, u64, u64) -> DartFnFuture<TextReply> + Send + Sync + 'static,
        cancel_receive: impl Fn(String) -> DartFnFuture<DoneReply> + Send + Sync + 'static,
        verify_incoming: impl Fn(HtlcInfo) -> DartFnFuture<DoneReply> + Send + Sync + 'static,
        claim_incoming: impl Fn(HtlcInfo, String) -> DartFnFuture<DoneReply> + Send + Sync + 'static,
        fund: impl Fn(FundRequest) -> DartFnFuture<TextReply> + Send + Sync + 'static,
        check_outgoing: impl Fn(HtlcInfo) -> DartFnFuture<OutgoingReply> + Send + Sync + 'static,
        refund_outgoing: impl Fn(HtlcInfo) -> DartFnFuture<DoneReply> + Send + Sync + 'static,
    ) -> Result<(), CassisError> {
        let wallet = DartWallet {
            receive_target: Box::new(receive_target),
            cancel_receive: Box::new(cancel_receive),
            verify_incoming: Box::new(verify_incoming),
            claim_incoming: Box::new(claim_incoming),
            fund: Box::new(fund),
            check_outgoing: Box::new(check_outgoing),
            refund_outgoing: Box::new(refund_outgoing),
        };
        self.0
            .add_wallet(network, wallet.into_wallet(), incoming_delta_secs)
            .await
    }

    pub async fn remove_wallet(&self, network: String) -> Result<(), CassisError> {
        self.0.remove_wallet(network).await
    }

    pub async fn start(&self) -> Result<(), CassisError> {
        self.0.start().await
    }

    pub async fn suspend(&self) {
        self.0.suspend().await
    }

    pub async fn resume(&self) -> Result<(), CassisError> {
        self.0.resume().await
    }

    pub async fn shutdown(&self) {
        self.0.shutdown().await
    }

    pub async fn info(&self) -> CassisInfo {
        self.0.info().await
    }

    pub async fn create_invoice(
        &self,
        request: InvoiceRequest,
    ) -> Result<InvoiceSummary, CassisError> {
        self.0.create_invoice(request).await
    }

    pub async fn find_route(
        &self,
        invoice: String,
        from: String,
    ) -> Result<RouteChoice, CassisError> {
        self.0.find_route(invoice, from).await
    }

    pub async fn find_routes(
        &self,
        invoice: String,
        from: String,
        max_routes: Option<u32>,
    ) -> Result<Vec<RouteChoice>, CassisError> {
        self.0.find_routes(invoice, from, max_routes).await
    }

    pub async fn pay(
        &self,
        invoice: String,
        from: String,
        max_routes: Option<u32>,
    ) -> Result<PaymentReport, CassisError> {
        self.0.pay(invoice, from, max_routes).await
    }

    pub async fn pay_with_route(
        &self,
        invoice: String,
        from: String,
        route: String,
    ) -> Result<PaymentReport, CassisError> {
        self.0.pay_with_route(invoice, from, route).await
    }

    pub async fn sync(&self) -> Result<(), CassisError> {
        self.0.sync().await
    }

    /// Be paid through a gateway while the app is closed (see
    /// `Cassis::register_gateway`).
    pub async fn register_gateway(
        &self,
        providers: GatewayProviders,
        max_offline_secs: Option<u64>,
        profile: Option<GatewayProfile>,
    ) -> Result<GatewayAccount, CassisError> {
        self.0
            .register_gateway(providers, max_offline_secs, profile)
            .await
    }

    pub async fn leave_gateway(&self, force: bool) -> Result<(), CassisError> {
        self.0.leave_gateway(force).await
    }

    pub fn gateway_account(&self) -> Result<Option<GatewayAccount>, CassisError> {
        self.0.gateway_account()
    }

    pub async fn check_gateway(&self) -> Result<GatewayStatus, CassisError> {
        self.0.check_gateway().await
    }

    pub fn gateway_link(&self, link: GatewayLink) -> Result<String, CassisError> {
        self.0.gateway_link(link)
    }

    pub async fn create_gateway_invoice(
        &self,
        request: InvoiceRequest,
    ) -> Result<InvoiceSummary, CassisError> {
        self.0.create_gateway_invoice(request).await
    }

    pub fn payments(&self) -> Result<Vec<PaymentRecord>, CassisError> {
        self.0.payments()
    }

    pub fn invoices(&self) -> Result<Vec<InvoiceRecord>, CassisError> {
        self.0.invoices()
    }

    /// Open the order portal at `uri` (see `Cassis::open_order`).
    pub async fn open_order(
        &self,
        uri: String,
        resume: Option<String>,
        on_page: impl Fn(String) -> DartFnFuture<()> + Send + Sync + 'static,
        on_payment_request: impl Fn(InvoiceSummary) -> DartFnFuture<()> + Send + Sync + 'static,
        on_payment_offer: impl Fn(PaymentOffer) -> DartFnFuture<()> + Send + Sync + 'static,
        on_closed: impl Fn(Option<String>) -> DartFnFuture<()> + Send + Sync + 'static,
    ) -> Result<OrderFlow, CassisError> {
        let (events, mut queue) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(event) = queue.recv().await {
                match event {
                    OrderEvent::Page(page) => on_page(page).await,
                    OrderEvent::PaymentRequest(invoice) => on_payment_request(invoice).await,
                    OrderEvent::PaymentOffer(offer) => on_payment_offer(offer).await,
                    OrderEvent::Closed(reason) => on_closed(reason).await,
                }
            }
        });
        let session = self
            .0
            .open_order(uri, resume, Arc::new(OrderEvents(events)))
            .await?;
        Ok(OrderFlow(session))
    }

    /// Serve an order portal of the host's own (see
    /// `Cassis::serve_portal`).
    pub async fn serve_portal(
        &self,
        on_open: impl Fn(PortalFlow, PortalHello) -> DartFnFuture<()> + Send + Sync + 'static,
        on_action: impl Fn(PortalFlow, PortalAction) -> DartFnFuture<()> + Send + Sync + 'static,
        on_invoice: impl Fn(PortalFlow, InvoiceSummary) -> DartFnFuture<()> + Send + Sync + 'static,
        on_closed: impl Fn(PortalFlow) -> DartFnFuture<()> + Send + Sync + 'static,
    ) {
        let (events, mut queue) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some((flow, event)) = queue.recv().await {
                let flow = PortalFlow(flow);
                match event {
                    PortalEvent::Open(hello) => on_open(flow, hello).await,
                    PortalEvent::Action(action) => on_action(flow, action).await,
                    PortalEvent::Invoice(invoice) => on_invoice(flow, invoice).await,
                    PortalEvent::Closed => on_closed(flow).await,
                }
            }
        });
        self.0.serve_portal(Arc::new(PortalEvents(events))).await
    }

    pub async fn portal_uri(&self, params: HashMap<String, String>) -> Result<String, CassisError> {
        self.0.portal_uri(params).await
    }
}

/// See `cassis_plugin::OrderSession`.
#[frb(opaque)]
pub struct OrderFlow(Arc<OrderSession>);

impl OrderFlow {
    #[frb(sync)]
    pub fn uri(&self) -> String {
        self.0.uri()
    }

    #[frb(sync)]
    pub fn session(&self) -> String {
        self.0.session()
    }

    #[frb(sync)]
    pub fn mode(&self) -> OrderMode {
        self.0.mode()
    }

    #[frb(sync)]
    pub fn page(&self) -> String {
        self.0.page()
    }

    #[frb(sync)]
    pub fn press(&self, id: String) {
        self.0.press(id)
    }

    #[frb(sync)]
    pub fn trigger(&self, id: String, event: String) {
        self.0.trigger(id, event)
    }

    #[frb(sync)]
    pub fn set_signal(&self, path: String, value: String) -> Result<(), CassisError> {
        self.0.set_signal(path, value)
    }

    pub async fn accept_offer(&self, networks: Vec<String>) -> Result<InvoiceSummary, CassisError> {
        self.0.accept_offer(networks).await
    }

    #[frb(sync)]
    pub fn close(&self) {
        self.0.close()
    }
}

/// See `cassis_plugin::PortalSession`.
#[frb(opaque)]
pub struct PortalFlow(Arc<PortalSession>);

impl PortalFlow {
    #[frb(sync)]
    pub fn session(&self) -> String {
        self.0.session()
    }

    #[frb(sync)]
    pub fn is_open(&self) -> bool {
        self.0.is_open()
    }

    #[frb(sync)]
    pub fn render(&self, page: String) -> Result<(), CassisError> {
        self.0.render(page)
    }

    #[frb(sync)]
    pub fn set_signals(&self, patch: String) -> Result<(), CassisError> {
        self.0.set_signals(patch)
    }

    #[frb(sync)]
    pub fn set_metadata(&self, metadata: PortalMetadata) {
        self.0.set_metadata(metadata)
    }

    pub async fn request_payment(
        &self,
        request: InvoiceRequest,
    ) -> Result<InvoiceSummary, CassisError> {
        self.0.request_payment(request).await
    }

    #[frb(sync)]
    pub fn offer_payment(&self, amount_sat: u64, description: Option<String>) {
        self.0.offer_payment(amount_sat, description)
    }

    #[frb(sync)]
    pub fn close(&self, reason: Option<String>) {
        self.0.close(reason)
    }
}

#[frb(sync)]
pub fn decode_invoice(json: String) -> Result<InvoiceSummary, CassisError> {
    cassis_plugin::decode_invoice(json)
}

#[frb(sync)]
pub fn parse_network_id(spec: String) -> Result<String, CassisError> {
    cassis_plugin::parse_network_id(spec)
}

#[frb(sync)]
pub fn default_incoming_delta(network: String) -> Result<u64, CassisError> {
    cassis_plugin::default_incoming_delta(network)
}

#[frb(sync)]
pub fn expected_hop_wait(network: String) -> Result<u64, CassisError> {
    cassis_plugin::expected_hop_wait(network)
}

#[frb(sync)]
pub fn generate_mnemonic() -> String {
    cassis_plugin::generate_mnemonic()
}

#[frb(sync)]
pub fn suggested_providers(test: bool) -> GatewayProviders {
    cassis_plugin::suggested_providers(test)
}

#[frb(sync)]
pub fn is_order_uri(text: String) -> bool {
    cassis_plugin::is_order_uri(text)
}

#[frb(sync)]
pub fn test_nostr_relays() -> Vec<String> {
    cassis_plugin::test_nostr_relays()
}

struct Listener {
    payment_update: mpsc::UnboundedSender<PaymentUpdate>,
    incoming: mpsc::UnboundedSender<IncomingPayment>,
}

impl CassisListener for Listener {
    fn on_payment_update(&self, update: PaymentUpdate) {
        let _ = self.payment_update.send(update);
    }

    fn on_incoming(&self, payment: IncomingPayment) {
        let _ = self.incoming.send(payment);
    }
}

enum OrderEvent {
    Page(String),
    PaymentRequest(InvoiceSummary),
    PaymentOffer(PaymentOffer),
    Closed(Option<String>),
}

/// One queue for a flow's events, so Dart gets them in order.
struct OrderEvents(mpsc::UnboundedSender<OrderEvent>);

impl OrderListener for OrderEvents {
    fn on_page(&self, page: String) {
        let _ = self.0.send(OrderEvent::Page(page));
    }

    fn on_payment_request(&self, invoice: InvoiceSummary) {
        let _ = self.0.send(OrderEvent::PaymentRequest(invoice));
    }

    fn on_payment_offer(&self, offer: PaymentOffer) {
        let _ = self.0.send(OrderEvent::PaymentOffer(offer));
    }

    fn on_closed(&self, reason: Option<String>) {
        let _ = self.0.send(OrderEvent::Closed(reason));
    }
}

enum PortalEvent {
    Open(PortalHello),
    Action(PortalAction),
    Invoice(InvoiceSummary),
    Closed,
}

/// One queue for the portal's events, so Dart gets each flow's in
/// order.
struct PortalEvents(mpsc::UnboundedSender<(Arc<PortalSession>, PortalEvent)>);

impl PortalListener for PortalEvents {
    fn on_open(&self, flow: Arc<PortalSession>, hello: PortalHello) {
        let _ = self.0.send((flow, PortalEvent::Open(hello)));
    }

    fn on_action(&self, flow: Arc<PortalSession>, action: PortalAction) {
        let _ = self.0.send((flow, PortalEvent::Action(action)));
    }

    fn on_invoice(&self, flow: Arc<PortalSession>, invoice: InvoiceSummary) {
        let _ = self.0.send((flow, PortalEvent::Invoice(invoice)));
    }

    fn on_closed(&self, flow: Arc<PortalSession>) {
        let _ = self.0.send((flow, PortalEvent::Closed));
    }
}
