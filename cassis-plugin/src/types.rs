//! The plain data that crosses to hosts: no `cassis-core` types, keys
//! and hashes as hex strings, amounts in msat, invoices as their JSON.

use crate::error::CassisError;
use cassis_core::protocol::Invoice;
use cassis_core::routing::RouteAnnouncement;
use cassis_core::{Bytes32, NetworkId};
use cassis_node::node::{PayFailure, PayPhase, PayReport, PayRoute};

/// An invoice, checked (see [`crate::decode_invoice`]).
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct InvoiceSummary {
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

impl InvoiceSummary {
    pub(crate) fn of(invoice: &Invoice) -> Result<Self, CassisError> {
        Ok(Self {
            payment_hash: invoice.body.payment_hash.to_string(),
            amount_msat: invoice.body.amount_msat,
            expires_at: invoice.body.expires_at,
            description: invoice.body.description.clone(),
            networks: invoice
                .body
                .networks
                .iter()
                .map(|entry| entry.target.network().0.clone())
                .collect(),
            payee: invoice.receiver.payee().to_string(),
            json: serde_json::to_string(invoice).map_err(CassisError::invalid)?,
        })
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct InvoiceRequest {
    pub amount_msat: u64,
    /// Networks it can be paid on; every wallet's when empty.
    pub networks: Vec<String>,
    pub description: Option<String>,
    pub expires_in_secs: u64,
}

/// One router a route passes, from one network to the next.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct RouteHop {
    /// The router's node key (x-only, hex).
    pub router: String,
    pub from: String,
    pub to: String,
}

impl From<&RouteAnnouncement> for RouteHop {
    fn from(hop: &RouteAnnouncement) -> Self {
        Self {
            router: hop.node_pubkey.to_hex(),
            from: hop.from.0.clone(),
            to: hop.to.0.clone(),
        }
    }
}

/// The best way found to pay an invoice from one network.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct RouteChoice {
    /// The invoice's network the route ends at.
    pub network: String,
    /// Locked on the paying network, fees included.
    pub cost_msat: u64,
    pub fee_msat: u64,
    /// Seconds the hops are expected to add.
    pub expected_wait_secs: u64,
    /// None when paid directly.
    pub hops: Vec<RouteHop>,
}

impl RouteChoice {
    pub(crate) fn of(route: &PayRoute, invoice: &Invoice) -> Self {
        Self {
            network: route.network.0.clone(),
            cost_msat: route.cost_msat(),
            fee_msat: route.cost_msat().saturating_sub(invoice.body.amount_msat),
            expected_wait_secs: route.expected_wait_secs(),
            hops: route.hops.iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PaymentStatus {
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

#[derive(Clone, Copy, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PaymentPhase {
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

impl From<PayPhase> for PaymentPhase {
    fn from(phase: PayPhase) -> Self {
        match phase {
            PayPhase::Prepare => Self::Prepare,
            PayPhase::Fund => Self::Fund,
            PayPhase::Execute => Self::Execute,
            PayPhase::Commit => Self::Commit,
        }
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PaymentFailure {
    pub phase: PaymentPhase,
    pub message: String,
    /// Position of the hop to blame in the route, from 0, if one is.
    pub hop_index: Option<u32>,
    /// That hop's router (x-only, hex).
    pub hop_router: Option<String>,
}

impl From<&PayFailure> for PaymentFailure {
    fn from(failure: &PayFailure) -> Self {
        Self {
            phase: failure.phase.into(),
            message: failure.message.clone(),
            hop_index: failure.hop.as_ref().map(|hop| hop.index as u32),
            hop_router: failure.hop.as_ref().map(|hop| hop.node.to_hex()),
        }
    }
}

/// What came of `pay`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PaymentReport {
    pub payment_hash: String,
    pub status: PaymentStatus,
    /// The route of the last attempt: empty when direct.
    pub route: Vec<RouteHop>,
    pub failure: Option<PaymentFailure>,
}

impl PaymentReport {
    pub(crate) fn of(payment_hash: Bytes32, report: &PayReport) -> Self {
        let status = match &report.outcome {
            Ok(preimage) => PaymentStatus::Succeeded {
                preimage: preimage.to_string(),
            },
            Err(failure) => match failure.phase {
                PayPhase::Prepare | PayPhase::Fund => PaymentStatus::Failed {
                    reason: failure.message.clone(),
                },
                PayPhase::Execute | PayPhase::Commit => PaymentStatus::Pending,
            },
        };
        Self {
            payment_hash: payment_hash.to_string(),
            status,
            route: report.route.iter().map(Into::into).collect(),
            failure: report.outcome.as_ref().err().map(Into::into),
        }
    }
}

/// A payment changed state. Updates may repeat: treat each as the
/// payment's current state, not as a transition.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PaymentUpdate {
    pub payment_hash: String,
    pub amount_msat: u64,
    /// The network it was paid from.
    pub network: String,
    pub status: PaymentStatus,
}

/// An invoice of this node was paid.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct IncomingPayment {
    pub payment_hash: String,
    pub amount_msat: u64,
    /// The network it was received on.
    pub network: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum Direction {
    Incoming,
    Outgoing,
}

/// Money that moved, or is still moving, in or out.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PaymentRecord {
    pub payment_hash: String,
    pub direction: Direction,
    pub amount_msat: u64,
    pub network: String,
    /// Unix seconds: when it settled, or when it was funded if pending.
    pub at: u64,
    pub status: PaymentStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum InvoiceState {
    Waiting,
    Settled,
    Expired,
}

/// An invoice this node issued.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct InvoiceRecord {
    pub payment_hash: String,
    pub amount_msat: u64,
    pub expires_at: u64,
    pub description: Option<String>,
    pub networks: Vec<String>,
    pub state: InvoiceState,
    pub created_at: u64,
    pub settled_at: Option<u64>,
}

pub(crate) fn parse_network(spec: &str) -> Result<NetworkId, CassisError> {
    NetworkId::parse(spec).map_err(CassisError::invalid)
}

pub(crate) fn hex(bytes: &[u8; 32]) -> String {
    Bytes32(*bytes).to_string()
}
