//! Cassis for wallets that already exist, in Rust or through UniFFI
//! (React Native through uniffi-bindgen-react-native, Kotlin, Swift,
//! Python; Flutter through `cassis-plugin-flutter`). The money stays
//! the wallet's: the plugin does the networking, and the wallet the
//! HTLCs.
//!
//! * [`Cassis`] — a Cassis node in a data directory, with an explicit
//!   lifecycle (`start`, `suspend`, `resume`, `shutdown`): pays, issues
//!   invoices, reports through one [`CassisListener`].
//! * [`HtlcWallet`] — the hooks the wallet implements on each network
//!   it pays and is paid on: lock, check and refund what it pays, check
//!   and claim what it is paid.
//! * Order portals: [`Cassis::open_order`] opens one and keeps its page
//!   for the wallet to draw ([`OrderListener`], [`OrderSession`]);
//!   [`Cassis::serve_portal`] serves one of the wallet's own
//!   ([`PortalListener`], [`PortalSession`]).
//! * Being paid while the wallet is closed, through a gateway and
//!   preimage servers: [`Cassis::register_gateway`],
//!   [`Cassis::gateway_link`]. What they took is claimed through the
//!   same hooks when the plugin starts.
//! * Free functions — the checks `cassis-wasm` exposes to browsers,
//!   from the same `cassis_core::wallet_api`.
//!
//! Everything crosses as plain records: keys and hashes in hex, amounts
//! in msat, invoices, pages and HTLC descriptors as JSON. Errors are one
//! flat [`CassisError`]. Rust hosts use the same API without the
//! `uniffi` feature, or `cassis-node` and `cassis-cop` directly.

mod cassis;
mod error;
mod events;
mod gateway;
mod log;
mod order;
mod portal;
mod provider;
mod types;
mod wallet;

/// To implement [`HtlcWallet`] in Rust.
pub use async_trait::async_trait;
pub use cassis::{Cassis, CassisConfig, CassisInfo, test_nostr_relays};
/// What [`Cassis::with_storage`] keeps the database on, and one in memory.
pub use cassis_node::{InMemoryBackend, StorageBackend};
pub use error::CassisError;
pub use events::CassisListener;
pub use log::{LogLevel, LogListener, set_logger};
pub use order::{OrderListener, OrderMode, OrderSession, PaymentOffer};
pub use portal::{PortalAction, PortalHello, PortalListener, PortalMetadata, PortalSession};
pub use types::*;
pub use wallet::{FundRequest, HtlcInfo, HtlcWallet, OutgoingStatus};

use cassis_core::wallet_api;

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

/// Parse and check an invoice (JSON): signed as its kind requires,
/// valid networks, a positive amount, not expired.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn decode_invoice(json: String) -> Result<InvoiceSummary, CassisError> {
    InvoiceSummary::of(&wallet_api::parse_invoice(&json).map_err(CassisError::invalid)?)
}

/// Validate a network id (`cashu::mint.example`, `arkade`, ...),
/// returning it unchanged.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn parse_network_id(spec: String) -> Result<String, CassisError> {
    parse_network(&spec).map(|id| id.0)
}

/// The default safety margin (seconds) of an HTLC received on `network`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn default_incoming_delta(network: String) -> Result<u64, CassisError> {
    wallet_api::default_incoming_delta(&network).map_err(CassisError::invalid)
}

/// Typical seconds one hop on `network` adds to a payment.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn expected_hop_wait(network: String) -> Result<u64, CassisError> {
    wallet_api::expected_hop_wait(&network).map_err(CassisError::invalid)
}

/// A fresh seed phrase for [`CassisConfig::mnemonic`].
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn generate_mnemonic() -> String {
    cassis_core::keys::generate_mnemonic()
}

/// Whether `text` (a scanned QR code, a pasted link) opens an order
/// portal: a `cop://` URI, or a `bitcoin:` URI carrying one.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn is_order_uri(text: String) -> bool {
    cassis_cop::CopUri::parse_any(text.trim()).is_ok()
}

/// The gateway and the preimage server to suggest, for real or `test`
/// money.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn suggested_providers(test: bool) -> GatewayProviders {
    let domain = if test {
        "test.cassis.cash"
    } else {
        "cassis.cash"
    };
    GatewayProviders {
        gateway: format!("gateway.{domain}"),
        preimage_servers: vec![format!("preimage-server.{domain}")],
    }
}
