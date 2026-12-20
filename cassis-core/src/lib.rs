//! Cassis core: everything shared by every Cassis component.
//!
//! * [`network`] — the [`Network`] trait each network crate implements,
//!   and the HTLC types it speaks.
//! * [`protocol`] — wire messages between payer, routers and payee.
//! * [`routing`] — route announcements, pathfinding, fee and timelock
//!   planning.
//! * [`keys`] — key derivation from the node's mnemonic.
//! * [`offline`] — receiving while offline: the payee's authorization
//!   of a gateway and a preimage server group, and their signed
//!   statements.
//! * [`receive`] — the requests between payees, gateways and preimage
//!   servers, on ALPNs of their own.
//! * [`signing`] — the canonical bytes every signature covers.
//! * [`transport`] — peer addresses, and (feature `node`, on by
//!   default) the iroh transport nodes talk over. Without the feature
//!   the crate stays light enough for network crates and wasm. Paying and receiving is `cassis-wallet`'s,
//!   routing `cassis-routerd`'s.
//! * [`wallet_api`] — the invoice and network checks every wallet
//!   binding (`cassis-wasm`, `cassis-ffi`) exposes alike.

pub mod keys;
pub mod logging;
pub mod network;
pub mod offline;
mod primitives;
pub mod protocol;
pub mod receive;
pub mod routing;
pub mod rt;
pub mod signing;
pub mod transport;
pub mod wallet_api;

pub use network::{
    Htlc, HtlcDescriptor, HtlcFunder, HtlcReceiver, HtlcRequest, InvoiceTarget, LightningTarget,
    Network, NetworkError, NetworkId, OutgoingHtlcs, OutgoingState, network_span,
};
pub use primitives::{
    Bytes32, Ed25519PubKey, LicashAddress, MSAT_PER_SAT, OperationId, PubKey, StarknetAddress,
    XOnlyPubKey, sats_for_msat, unix_now,
};
pub use protocol::{Invoice, InvoiceBody, InvoiceReceiver};
