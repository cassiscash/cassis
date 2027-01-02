//! cassis-plugin's records, mirrored so the codegen makes Dart classes
//! of them: each `_Name` repeats the fields of `Name` (doc comments
//! included, for the Dart side), and must change with it.

use flutter_rust_bridge::frb;
use std::collections::HashMap;

pub use cassis_plugin::{
    CassisConfig, CassisError, CassisInfo, Direction, FundRequest, GatewayAccount, GatewayLink,
    GatewayProfile, GatewayProviders, GatewayStatus, HtlcInfo, IncomingPayment, InvoiceRecord,
    InvoiceRequest, InvoiceState, InvoiceSummary, OrderMode, PaymentFailure, PaymentOffer,
    PaymentPhase, PaymentRecord, PaymentReport, PaymentStatus, PaymentUpdate, PortalAction,
    PortalHello, PortalMetadata, RouteChoice, RouteHop,
};

#[frb(mirror(CassisConfig))]
pub struct _CassisConfig {
    /// A directory of the plugin's own, created on first use: it keeps
    /// its database there (invoices, payments in flight, what it knows
    /// of routers). Keep it across restarts: payments in flight are
    /// settled from it.
    pub data_dir: String,
    /// The seed phrase (12 or 24 words) the plugin's keys derive from: its
    /// identity as a payee and a payer. The host keeps it, with its own
    /// secrets; `generate_mnemonic` makes one. A data directory belongs
    /// to one seed phrase.
    pub mnemonic: String,
    /// Nostr relays routes are discovered on; the defaults when empty
    /// (`test_nostr_relays` for test money).
    pub nostr_relays: Vec<String>,
}

#[frb(mirror(CassisInfo))]
pub struct _CassisInfo {
    /// The routing identity (x-only, hex).
    pub node_pubkey: String,
    /// The iroh id that signs the invoices and is paid at, and serves
    /// the portal.
    pub payee_key: String,
    /// The networks the host registered a wallet for.
    pub networks: Vec<String>,
    pub running: bool,
}

#[frb(mirror(CassisError))]
pub enum _CassisError {
    /// The input is wrong (an invoice, a network id, an amount, an
    /// HTLC): retrying the same call will not help.
    Invalid { message: String },
    /// A network, a peer or a backend failed: retrying may help.
    Network { message: String },
    /// Valid, but not usable yet (an HTLC whose lockup is not
    /// confirmed, say): the plugin asks again later.
    NotYet { message: String },
    /// A payment could not be made; see the message for what stays
    /// locked, if anything.
    Payment { message: String },
    /// The plugin's files or database failed.
    Storage { message: String },
    /// The call does not fit the lifecycle (paying before `start`,
    /// after `shutdown`, ...).
    State { message: String },
    /// A host hook failed or threw.
    Host { message: String },
}

#[frb(mirror(InvoiceRequest))]
pub struct _InvoiceRequest {
    pub amount_msat: u64,
    /// Networks it can be paid on; every wallet's when empty.
    pub networks: Vec<String>,
    pub description: Option<String>,
    pub expires_in_secs: u64,
}

/// An invoice, checked (see [`crate::decode_invoice`]).
#[frb(mirror(InvoiceSummary))]
pub struct _InvoiceSummary {
    pub payment_hash: String,
    pub amount_msat: u64,
    /// Unix seconds.
    pub expires_at: u64,
    pub description: Option<String>,
    /// The networks it can be paid on.
    pub networks: Vec<String>,
    /// The iroh id of the final payee.
    pub payee: String,
    /// The invoice itself, to share and to hand back to `pay`.
    pub json: String,
}

/// One router a route passes, from one network to the next.
#[frb(mirror(RouteHop))]
pub struct _RouteHop {
    /// The router's node key (x-only, hex).
    pub router: String,
    /// A readable name derived from the key, to display.
    pub router_name: String,
    pub from: String,
    pub to: String,
}

/// A way to pay an invoice from one network.
#[frb(mirror(RouteChoice))]
pub struct _RouteChoice {
    /// The invoice's network the route ends at.
    pub network: String,
    /// Locked on the paying network, fees included.
    pub cost_msat: u64,
    pub fee_msat: u64,
    /// The most the routers may charge from upfront credits, on top of
    /// `cost_msat`; part of it is given back when the payment succeeds.
    pub upfront_fee_msat: u64,
    /// Seconds the hops are expected to add.
    pub expected_wait_secs: u64,
    /// None when paid directly.
    pub hops: Vec<RouteHop>,
    /// The route itself, to hand back to `pay_with_route`.
    pub json: String,
}

#[frb(mirror(PaymentStatus))]
pub enum _PaymentStatus {
    /// Funded, neither claimed nor refunded yet: the node settles it
    /// in the background and reports the end with `on_payment_update`.
    Pending,
    /// The payee claimed it; the preimage (hex) proves the payment.
    Succeeded { preimage: String },
    /// It failed before anything was locked.
    Failed { reason: String },
    /// It failed after funding, and the funds came back.
    Refunded,
}

#[frb(mirror(PaymentPhase))]
pub enum _PaymentPhase {
    /// Hops and the payee were asked to reserve; nothing was funded.
    Prepare,
    /// Funding the first HTLC failed; nothing stays locked.
    Fund,
    /// A hop failed to forward; the HTLCs up to it stay locked until
    /// they expire.
    Execute,
    /// The payee did not claim; every HTLC stays locked until it
    /// expires.
    Commit,
}

#[frb(mirror(PaymentFailure))]
pub struct _PaymentFailure {
    pub phase: PaymentPhase,
    pub message: String,
    /// Position of the hop to blame in the route, from 0, if one is.
    pub hop_index: Option<u32>,
    /// That hop's router (x-only, hex).
    pub hop_router: Option<String>,
}

/// What came of `pay` or `pay_with_route`.
#[frb(mirror(PaymentReport))]
pub struct _PaymentReport {
    pub payment_hash: String,
    pub status: PaymentStatus,
    /// The route of the last attempt: empty when direct.
    pub route: Vec<RouteHop>,
    pub failure: Option<PaymentFailure>,
}

/// A payment changed state. Updates may repeat: treat each as the
/// payment's current state, not as a transition.
#[frb(mirror(PaymentUpdate))]
pub struct _PaymentUpdate {
    pub payment_hash: String,
    pub amount_msat: u64,
    /// The network it was paid from.
    pub network: String,
    pub status: PaymentStatus,
}

/// An invoice of this node was paid.
#[frb(mirror(IncomingPayment))]
pub struct _IncomingPayment {
    pub payment_hash: String,
    pub amount_msat: u64,
    /// The network it was received on.
    pub network: String,
}

#[frb(mirror(Direction))]
pub enum _Direction {
    Incoming,
    Outgoing,
}

/// Money that moved, or is still moving, in or out.
#[frb(mirror(PaymentRecord))]
pub struct _PaymentRecord {
    pub payment_hash: String,
    pub direction: Direction,
    pub amount_msat: u64,
    pub network: String,
    /// Unix seconds: when it settled, or when it was funded if pending.
    pub at: u64,
    pub status: PaymentStatus,
}

#[frb(mirror(InvoiceState))]
pub enum _InvoiceState {
    Waiting,
    Settled,
    Expired,
}

/// An invoice this node issued.
#[frb(mirror(InvoiceRecord))]
pub struct _InvoiceRecord {
    pub payment_hash: String,
    pub amount_msat: u64,
    pub expires_at: u64,
    pub description: Option<String>,
    pub networks: Vec<String>,
    pub state: InvoiceState,
    pub created_at: u64,
    pub settled_at: Option<u64>,
}

/// The portal offers money and asks for an invoice to pay it with.
#[frb(mirror(PaymentOffer))]
pub struct _PaymentOffer {
    pub amount_sat: u64,
    /// To show, and to put in the invoice.
    pub description: Option<String>,
}

/// How the URI that opened a flow may be used.
#[frb(mirror(OrderMode))]
pub enum _OrderMode {
    /// It may start any number of flows.
    Reusable,
    /// It starts one flow: scanning it again should reopen that flow
    /// (`resume` with its session), not start another.
    SingleUse,
}

/// What a client opened a flow with.
#[frb(mirror(PortalHello))]
pub struct _PortalHello {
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
#[frb(mirror(PortalAction))]
pub struct _PortalAction {
    /// The `action` of the handler that ran.
    pub name: String,
    /// Its `payload`, as JSON.
    pub payload: Option<String>,
    /// The client's signals when it ran (what the user typed), as a
    /// JSON object.
    pub signals: String,
}

/// Who the portal is, as clients show it.
#[frb(mirror(PortalMetadata))]
pub struct _PortalMetadata {
    pub name: Option<String>,
    pub description: Option<String>,
    /// The URL of an icon.
    pub icon: Option<String>,
    /// Tell the client not to start new flows from the URI (a refund,
    /// say). The portal must still pay out once only.
    pub single_use: bool,
}

/// One HTLC, as both sides see it.
#[frb(mirror(HtlcInfo))]
pub struct _HtlcInfo {
    pub payment_hash: String,
    /// What the receiver must net. Networks with coarser units lock at
    /// least this much (rounded up).
    pub amount_msat: u64,
    /// Unix seconds before which it cannot be refunded.
    pub expiry: u64,
    /// The network's handle to the HTLC, as JSON: the receiver's key
    /// and what it needs to find and claim it (proofs, an outpoint, a
    /// contract), as `HtlcDescriptor` in `cassis-core` serializes:
    /// `{"Cashu": {"proofs_b64": [...], "target": "<x-only hex>"}}`.
    pub descriptor: String,
}

/// An HTLC to lock: `amount_msat` (plus whatever the network charges
/// the claimer) with `payment_hash` as its hash lock, claimable by
/// `target` with the preimage, and refundable by the host from `expiry`.
#[frb(mirror(FundRequest))]
pub struct _FundRequest {
    pub payment_hash: String,
    pub amount_msat: u64,
    /// Unix seconds.
    pub expiry: u64,
    /// Who claims it, in the network's format: a key in hex (x-only or
    /// compressed, as the network's kind uses), a Starknet or Solana
    /// address, a BOLT11 hold invoice for Lightning.
    pub target: String,
}

#[frb(mirror(GatewayProviders))]
pub struct _GatewayProviders {
    /// Its iroh key, its `cassis-gateway://` address, or a web address
    /// whose page has that in a `<link rel="cassis-gateway">`.
    pub gateway: String,
    /// Likewise (`cassis-preimage-server`): one, or every one of a group
    /// that must all agree to each payment.
    pub preimage_servers: Vec<String>,
}

#[frb(mirror(GatewayProfile))]
pub struct _GatewayProfile {
    pub name: Option<String>,
    /// An `https:` or `data:image/` URL.
    pub image: Option<String>,
    pub message: Option<String>,
}

#[frb(mirror(GatewayAccount))]
pub struct _GatewayAccount {
    /// Their addresses, as found when registering.
    pub providers: GatewayProviders,
    /// The `cop://` link payers open, for any amount (see
    /// `Cassis::gateway_link`).
    pub portal: String,
    /// The user's private page at the gateway: a web address for a
    /// browser, or a `cop://` one for `open_order`. Never to be shared.
    pub management: Option<String>,
    /// Where the gateway may pay the host.
    pub networks: Vec<String>,
    /// Unix seconds; renewed before, while running.
    pub valid_until: u64,
    /// How long the host may stay closed before a payment may go back.
    pub max_offline_secs: u64,
}

#[frb(mirror(GatewayStatus))]
pub struct _GatewayStatus {
    /// The currencies its links may ask for (ISO 4217 codes).
    pub fiat: Vec<String>,
    /// What it charges, in its own words.
    pub fees: Option<String>,
}

#[frb(mirror(GatewayLink))]
pub struct _GatewayLink {
    /// Excludes the fiat fields.
    pub amount_msat: Option<u64>,
    /// An ISO 4217 code: alone, the payer types the amount in it.
    pub fiat: Option<String>,
    /// In decimal (`4.50`), converted when paid. Needs `fiat`.
    pub amount_fiat: Option<String>,
    pub description: Option<String>,
}
