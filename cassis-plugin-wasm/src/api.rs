use crate::opfs_file::OpfsFile;
use cassis_plugin::{
    CassisError, CassisListener, FundRequest, HtlcInfo, HtlcWallet, InMemoryBackend,
    IncomingPayment, InvoiceSummary, LogLevel, LogListener, OrderListener, OutgoingStatus,
    PaymentOffer, PaymentUpdate, PortalAction, PortalHello, PortalListener, async_trait,
};
use js_sys::{Error, Function, JSON, Promise, Reflect};
use send_wrapper::SendWrapper;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::HashMap;
use std::sync::Arc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, spawn_local};

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = include_str!("types.d.ts");

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "HtlcWallet")]
    pub type JsHtlcWallet;
    #[wasm_bindgen(typescript_type = "CassisListener")]
    pub type JsCassisListener;
    #[wasm_bindgen(typescript_type = "OrderListener")]
    pub type JsOrderListener;
    #[wasm_bindgen(typescript_type = "PortalListener")]
    pub type JsPortalListener;
    #[wasm_bindgen(typescript_type = "(level: string, target: string, message: string) => void")]
    pub type JsLogger;
    #[wasm_bindgen(typescript_type = "CassisInfo")]
    pub type JsCassisInfo;
    #[wasm_bindgen(typescript_type = "InvoiceSummary")]
    pub type JsInvoiceSummary;
    #[wasm_bindgen(typescript_type = "InvoiceRequest")]
    pub type JsInvoiceRequest;
    #[wasm_bindgen(typescript_type = "RouteChoice")]
    pub type JsRouteChoice;
    #[wasm_bindgen(typescript_type = "RouteChoice[]")]
    pub type JsRouteChoices;
    #[wasm_bindgen(typescript_type = "PaymentReport")]
    pub type JsPaymentReport;
    #[wasm_bindgen(typescript_type = "PaymentRecord[]")]
    pub type JsPaymentRecords;
    #[wasm_bindgen(typescript_type = "InvoiceRecord[]")]
    pub type JsInvoiceRecords;
    #[wasm_bindgen(typescript_type = "GatewayProviders")]
    pub type JsGatewayProviders;
    #[wasm_bindgen(typescript_type = "GatewayProfile | undefined")]
    pub type JsGatewayProfile;
    #[wasm_bindgen(typescript_type = "GatewayAccount")]
    pub type JsGatewayAccount;
    #[wasm_bindgen(typescript_type = "GatewayAccount | undefined")]
    pub type JsMaybeGatewayAccount;
    #[wasm_bindgen(typescript_type = "GatewayStatus")]
    pub type JsGatewayStatus;
    #[wasm_bindgen(typescript_type = "GatewayLink")]
    pub type JsGatewayLink;
    #[wasm_bindgen(typescript_type = "Record<string, string>")]
    pub type JsParams;
    #[wasm_bindgen(typescript_type = "PortalMetadata")]
    pub type JsPortalMetadata;
    #[wasm_bindgen(typescript_type = "OrderMode")]
    pub type JsOrderMode;
}

fn to_js(value: &impl Serialize) -> Result<JsValue, JsValue> {
    let json = serde_json::to_string(value).map_err(|e| failure("host", &e.to_string()))?;
    JSON::parse(&json)
}

fn out<T: JsCast>(value: &impl Serialize) -> Result<T, JsValue> {
    Ok(to_js(value)?.unchecked_into())
}

fn from_js<T: DeserializeOwned>(value: &JsValue) -> Result<T, JsValue> {
    let json = JSON::stringify(value)?.as_string().unwrap_or_default();
    serde_json::from_str(&json).map_err(|e| failure("invalid", &e.to_string()))
}

fn failure(kind: &str, message: &str) -> JsValue {
    let error = Error::new(message);
    let _ = Reflect::set(&error, &"kind".into(), &kind.into());
    error.into()
}

fn thrown(error: CassisError) -> JsValue {
    let kind = match &error {
        CassisError::Invalid { .. } => "invalid",
        CassisError::Network { .. } => "network",
        CassisError::NotYet { .. } => "notYet",
        CassisError::Payment { .. } => "payment",
        CassisError::Storage { .. } => "storage",
        CassisError::State { .. } => "state",
        CassisError::Host { .. } => "host",
    };
    failure(kind, &error.to_string())
}

fn caught(error: JsValue) -> CassisError {
    let field = |name: &str| {
        Reflect::get(&error, &name.into())
            .ok()
            .and_then(|value| value.as_string())
    };
    let message = field("message").unwrap_or_else(|| format!("{error:?}"));
    match field("kind").as_deref() {
        Some("invalid") => CassisError::Invalid { message },
        Some("notYet") => CassisError::NotYet { message },
        Some("network") => CassisError::Network { message },
        _ => CassisError::Host { message },
    }
}

/// A JavaScript object whose methods the plugin calls.
struct Host(SendWrapper<JsValue>);

impl Host {
    fn new(object: impl Into<JsValue>) -> Self {
        Self(SendWrapper::new(object.into()))
    }

    fn call(&self, method: &str, args: &[JsValue]) -> Result<JsValue, JsValue> {
        let function: Function = Reflect::get(&self.0, &method.into())?
            .dyn_into()
            .map_err(|_| failure("host", &format!("{method} is not a function")))?;
        function.apply(&self.0, &args.iter().cloned().collect())
    }

    /// Tell the host once the plugin's own call has returned, so that it
    /// may call back.
    fn tell(&self, method: &'static str, args: Vec<JsValue>) {
        let host = Self::new((*self.0).clone());
        spawn_local(async move {
            if let Err(error) = host.call(method, &args) {
                web_error(&error);
            }
        });
    }

    async fn ask(&self, method: &str, args: Vec<JsValue>) -> Result<JsValue, CassisError> {
        let args = SendWrapper::new(args);
        SendWrapper::new(async move {
            let answer = self.call(method, &args).map_err(caught)?;
            JsFuture::from(Promise::resolve(&answer))
                .await
                .map(SendWrapper::new)
                .map_err(caught)
        })
        .await
        .map(SendWrapper::take)
    }
}

fn web_error(error: &JsValue) {
    let scope = js_sys::global();
    if let Ok(report) = Reflect::get(&scope, &"reportError".into())
        && let Ok(report) = report.dyn_into::<Function>()
    {
        let _ = report.call1(&scope, error);
    }
}

fn arg(value: &impl Serialize) -> JsValue {
    to_js(value).unwrap_or(JsValue::UNDEFINED)
}

fn text(value: JsValue, method: &str) -> Result<String, CassisError> {
    value.as_string().ok_or_else(|| CassisError::Host {
        message: format!("{method} did not return a string"),
    })
}

struct Wallet(Host);

impl Wallet {
    fn ask<T: Send + 'static>(
        &self,
        method: &'static str,
        args: Vec<JsValue>,
        read: fn(JsValue) -> Result<T, CassisError>,
    ) -> SendWrapper<impl Future<Output = Result<T, CassisError>> + '_> {
        SendWrapper::new(async move { read(self.0.ask(method, args).await?) })
    }
}

#[async_trait]
impl HtlcWallet for Wallet {
    async fn receive_target(
        &self,
        payment_hash: String,
        amount_msat: u64,
        expiry: u64,
    ) -> Result<String, CassisError> {
        self.ask(
            "receiveTarget",
            vec![payment_hash.into(), arg(&amount_msat), arg(&expiry)],
            |answer| text(answer, "receiveTarget"),
        )
        .await
    }

    async fn cancel_receive(&self, payment_hash: String) -> Result<(), CassisError> {
        self.ask("cancelReceive", vec![payment_hash.into()], |_| Ok(()))
            .await
    }

    async fn verify_incoming(&self, htlc: HtlcInfo) -> Result<(), CassisError> {
        self.ask("verifyIncoming", vec![arg(&htlc)], |_| Ok(()))
            .await
    }

    async fn claim_incoming(&self, htlc: HtlcInfo, preimage: String) -> Result<(), CassisError> {
        self.ask("claimIncoming", vec![arg(&htlc), preimage.into()], |_| {
            Ok(())
        })
        .await
    }

    async fn fund(&self, request: FundRequest) -> Result<String, CassisError> {
        self.ask("fund", vec![arg(&request)], |answer| text(answer, "fund"))
            .await
    }

    async fn check_outgoing(&self, htlc: HtlcInfo) -> Result<OutgoingStatus, CassisError> {
        self.ask("checkOutgoing", vec![arg(&htlc)], |answer| {
            from_js(&answer).map_err(caught)
        })
        .await
    }

    async fn refund_outgoing(&self, htlc: HtlcInfo) -> Result<(), CassisError> {
        self.ask("refundOutgoing", vec![arg(&htlc)], |_| Ok(()))
            .await
    }
}

struct Listener(Host);

impl CassisListener for Listener {
    fn on_payment_update(&self, update: PaymentUpdate) {
        self.0.tell("onPaymentUpdate", vec![arg(&update)]);
    }

    fn on_incoming(&self, payment: IncomingPayment) {
        self.0.tell("onIncoming", vec![arg(&payment)]);
    }
}

impl OrderListener for Listener {
    fn on_page(&self, page: String) {
        self.0.tell("onPage", vec![page.into()]);
    }

    fn on_payment_request(&self, invoice: InvoiceSummary) {
        self.0.tell("onPaymentRequest", vec![arg(&invoice)]);
    }

    fn on_payment_offer(&self, offer: PaymentOffer) {
        self.0.tell("onPaymentOffer", vec![arg(&offer)]);
    }

    fn on_closed(&self, reason: Option<String>) {
        self.0.tell("onClosed", vec![reason.into()]);
    }
}

impl PortalListener for Listener {
    fn on_open(&self, flow: Arc<cassis_plugin::PortalSession>, hello: PortalHello) {
        self.0
            .tell("onOpen", vec![PortalSession(flow).into(), arg(&hello)]);
    }

    fn on_action(&self, flow: Arc<cassis_plugin::PortalSession>, action: PortalAction) {
        self.0
            .tell("onAction", vec![PortalSession(flow).into(), arg(&action)]);
    }

    fn on_invoice(&self, flow: Arc<cassis_plugin::PortalSession>, invoice: InvoiceSummary) {
        self.0
            .tell("onInvoice", vec![PortalSession(flow).into(), arg(&invoice)]);
    }

    fn on_closed(&self, flow: Arc<cassis_plugin::PortalSession>) {
        self.0.tell("onClosed", vec![PortalSession(flow).into()]);
    }
}

struct Logger(SendWrapper<Function>);

impl LogListener for Logger {
    fn on_log(&self, level: LogLevel, target: String, message: String) {
        let level = format!("{level:?}").to_lowercase();
        let _ = self.0.call3(
            &JsValue::UNDEFINED,
            &level.into(),
            &target.into(),
            &message.into(),
        );
    }
}

/// Send the plugin's logs, at `info` and more severe, to `logger`.
#[wasm_bindgen(js_name = setLogger)]
pub fn set_logger(logger: JsLogger) -> Result<(), JsValue> {
    let logger = Logger(SendWrapper::new(logger.unchecked_into()));
    cassis_plugin::set_logger(Arc::new(logger), LogLevel::Info).map_err(thrown)
}

#[wasm_bindgen(js_name = decodeInvoice)]
pub fn decode_invoice(json: String) -> Result<JsInvoiceSummary, JsValue> {
    out(&cassis_plugin::decode_invoice(json).map_err(thrown)?)
}

#[wasm_bindgen(js_name = isOrderUri)]
pub fn is_order_uri(text: String) -> bool {
    cassis_plugin::is_order_uri(text)
}

#[wasm_bindgen(js_name = suggestedProviders)]
pub fn suggested_providers(test: bool) -> Result<JsGatewayProviders, JsValue> {
    out(&cassis_plugin::suggested_providers(test))
}

#[wasm_bindgen]
pub struct Cassis(Arc<cassis_plugin::Cassis>);

#[wasm_bindgen]
impl Cassis {
    /// A node whose database is `file` in the origin's private file
    /// system, or in memory without one. One worker at a time can hold
    /// the file: a second one fails with `storage`.
    pub async fn open(
        mnemonic: String,
        nostr_relays: Vec<String>,
        file: Option<String>,
    ) -> Result<Cassis, JsValue> {
        console_error_panic_hook::set_once();
        let plugin = match file {
            Some(name) => {
                let file = OpfsFile::open(&name)
                    .await
                    .map_err(|e| failure("storage", &e.to_string()))?;
                cassis_plugin::Cassis::with_storage(&mnemonic, nostr_relays, file)
            }
            None => {
                cassis_plugin::Cassis::with_storage(&mnemonic, nostr_relays, InMemoryBackend::new())
            }
        };
        plugin.map(Cassis).map_err(thrown)
    }

    #[wasm_bindgen(js_name = setListener)]
    pub fn set_listener(&self, listener: JsCassisListener) {
        self.0.set_listener(Arc::new(Listener(Host::new(listener))));
    }

    #[wasm_bindgen(js_name = addWallet)]
    pub async fn add_wallet(
        &self,
        network: String,
        wallet: JsHtlcWallet,
        incoming_delta_secs: Option<u32>,
    ) -> Result<(), JsValue> {
        self.0
            .add_wallet(
                network,
                Arc::new(Wallet(Host::new(wallet))),
                incoming_delta_secs.map(Into::into),
            )
            .await
            .map_err(thrown)
    }

    #[wasm_bindgen(js_name = removeWallet)]
    pub async fn remove_wallet(&self, network: String) -> Result<(), JsValue> {
        self.0.remove_wallet(network).await.map_err(thrown)
    }

    pub async fn start(&self) -> Result<(), JsValue> {
        self.0.start().await.map_err(thrown)
    }

    pub async fn suspend(&self) {
        self.0.suspend().await;
    }

    pub async fn resume(&self) -> Result<(), JsValue> {
        self.0.resume().await.map_err(thrown)
    }

    pub async fn shutdown(&self) {
        self.0.shutdown().await;
    }

    pub async fn info(&self) -> Result<JsCassisInfo, JsValue> {
        out(&self.0.info().await)
    }

    #[wasm_bindgen(js_name = createInvoice)]
    pub async fn create_invoice(
        &self,
        request: JsInvoiceRequest,
    ) -> Result<JsInvoiceSummary, JsValue> {
        let request = from_js(&request)?;
        out(&self.0.create_invoice(request).await.map_err(thrown)?)
    }

    #[wasm_bindgen(js_name = findRoute)]
    pub async fn find_route(
        &self,
        invoice: String,
        from: String,
    ) -> Result<JsRouteChoice, JsValue> {
        out(&self.0.find_route(invoice, from).await.map_err(thrown)?)
    }

    #[wasm_bindgen(js_name = findRoutes)]
    pub async fn find_routes(
        &self,
        invoice: String,
        from: String,
        max_routes: Option<u32>,
    ) -> Result<JsRouteChoices, JsValue> {
        out(&self
            .0
            .find_routes(invoice, from, max_routes)
            .await
            .map_err(thrown)?)
    }

    pub async fn pay(
        &self,
        invoice: String,
        from: String,
        max_routes: Option<u32>,
    ) -> Result<JsPaymentReport, JsValue> {
        out(&self
            .0
            .pay(invoice, from, max_routes)
            .await
            .map_err(thrown)?)
    }

    #[wasm_bindgen(js_name = payWithRoute)]
    pub async fn pay_with_route(
        &self,
        invoice: String,
        from: String,
        route: String,
    ) -> Result<JsPaymentReport, JsValue> {
        out(&self
            .0
            .pay_with_route(invoice, from, route)
            .await
            .map_err(thrown)?)
    }

    pub async fn sync(&self) -> Result<(), JsValue> {
        self.0.sync().await.map_err(thrown)
    }

    pub fn payments(&self) -> Result<JsPaymentRecords, JsValue> {
        out(&self.0.payments().map_err(thrown)?)
    }

    pub fn invoices(&self) -> Result<JsInvoiceRecords, JsValue> {
        out(&self.0.invoices().map_err(thrown)?)
    }

    #[wasm_bindgen(js_name = openOrder)]
    pub async fn open_order(
        &self,
        uri: String,
        resume: Option<String>,
        listener: JsOrderListener,
    ) -> Result<OrderSession, JsValue> {
        self.0
            .open_order(uri, resume, Arc::new(Listener(Host::new(listener))))
            .await
            .map(OrderSession)
            .map_err(thrown)
    }

    #[wasm_bindgen(js_name = servePortal)]
    pub async fn serve_portal(&self, listener: JsPortalListener) {
        self.0
            .serve_portal(Arc::new(Listener(Host::new(listener))))
            .await;
    }

    #[wasm_bindgen(js_name = portalUri)]
    pub async fn portal_uri(&self, params: JsParams) -> Result<String, JsValue> {
        let params: HashMap<String, String> = from_js(&params)?;
        self.0.portal_uri(params).await.map_err(thrown)
    }

    #[wasm_bindgen(js_name = registerGateway)]
    pub async fn register_gateway(
        &self,
        providers: JsGatewayProviders,
        max_offline_secs: Option<u32>,
        profile: JsGatewayProfile,
    ) -> Result<JsGatewayAccount, JsValue> {
        let profile = match profile.is_undefined() {
            true => None,
            false => Some(from_js(&profile)?),
        };
        out(&self
            .0
            .register_gateway(
                from_js(&providers)?,
                max_offline_secs.map(Into::into),
                profile,
            )
            .await
            .map_err(thrown)?)
    }

    #[wasm_bindgen(js_name = leaveGateway)]
    pub async fn leave_gateway(&self, force: bool) -> Result<(), JsValue> {
        self.0.leave_gateway(force).await.map_err(thrown)
    }

    #[wasm_bindgen(js_name = gatewayAccount)]
    pub fn gateway_account(&self) -> Result<JsMaybeGatewayAccount, JsValue> {
        match self.0.gateway_account().map_err(thrown)? {
            Some(account) => out(&account),
            None => Ok(JsValue::UNDEFINED.unchecked_into()),
        }
    }

    #[wasm_bindgen(js_name = checkGateway)]
    pub async fn check_gateway(&self) -> Result<JsGatewayStatus, JsValue> {
        out(&self.0.check_gateway().await.map_err(thrown)?)
    }

    #[wasm_bindgen(js_name = gatewayLink)]
    pub fn gateway_link(&self, link: JsGatewayLink) -> Result<String, JsValue> {
        self.0.gateway_link(from_js(&link)?).map_err(thrown)
    }

    #[wasm_bindgen(js_name = createGatewayInvoice)]
    pub async fn create_gateway_invoice(
        &self,
        request: JsInvoiceRequest,
    ) -> Result<JsInvoiceSummary, JsValue> {
        let request = from_js(&request)?;
        out(&self
            .0
            .create_gateway_invoice(request)
            .await
            .map_err(thrown)?)
    }
}

#[wasm_bindgen]
pub struct OrderSession(Arc<cassis_plugin::OrderSession>);

#[wasm_bindgen]
impl OrderSession {
    pub fn uri(&self) -> String {
        self.0.uri()
    }

    pub fn session(&self) -> String {
        self.0.session()
    }

    pub fn mode(&self) -> Result<JsOrderMode, JsValue> {
        out(&self.0.mode())
    }

    pub fn page(&self) -> String {
        self.0.page()
    }

    pub fn press(&self, id: String) {
        self.0.press(id);
    }

    pub fn trigger(&self, id: String, event: String) {
        self.0.trigger(id, event);
    }

    #[wasm_bindgen(js_name = setSignal)]
    pub fn set_signal(&self, path: String, value: String) -> Result<(), JsValue> {
        self.0.set_signal(path, value).map_err(thrown)
    }

    #[wasm_bindgen(js_name = acceptOffer)]
    pub async fn accept_offer(&self, networks: Vec<String>) -> Result<JsInvoiceSummary, JsValue> {
        out(&self.0.accept_offer(networks).await.map_err(thrown)?)
    }

    pub fn close(&self) {
        self.0.close();
    }
}

#[wasm_bindgen]
pub struct PortalSession(Arc<cassis_plugin::PortalSession>);

#[wasm_bindgen]
impl PortalSession {
    pub fn session(&self) -> String {
        self.0.session()
    }

    #[wasm_bindgen(js_name = isOpen)]
    pub fn is_open(&self) -> bool {
        self.0.is_open()
    }

    pub fn render(&self, page: String) -> Result<(), JsValue> {
        self.0.render(page).map_err(thrown)
    }

    #[wasm_bindgen(js_name = setSignals)]
    pub fn set_signals(&self, patch: String) -> Result<(), JsValue> {
        self.0.set_signals(patch).map_err(thrown)
    }

    #[wasm_bindgen(js_name = setMetadata)]
    pub fn set_metadata(&self, metadata: JsPortalMetadata) -> Result<(), JsValue> {
        self.0.set_metadata(from_js(&metadata)?);
        Ok(())
    }

    #[wasm_bindgen(js_name = requestPayment)]
    pub async fn request_payment(
        &self,
        request: JsInvoiceRequest,
    ) -> Result<JsInvoiceSummary, JsValue> {
        let request = from_js(&request)?;
        out(&self.0.request_payment(request).await.map_err(thrown)?)
    }

    #[wasm_bindgen(js_name = offerPayment)]
    pub fn offer_payment(&self, amount_sat: u32, description: Option<String>) {
        self.0.offer_payment(amount_sat.into(), description);
    }

    pub fn close(&self, reason: Option<String>) {
        self.0.close(reason);
    }
}
