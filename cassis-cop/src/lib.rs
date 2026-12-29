//! The [Cassis Order Protocol](https://cop.cassis.cash) (COP) over iroh,
//! for wallets, with no UI of its own.
//!
//! COP is hypereffect on the ALPN `cassis-order`, plus two messages for
//! money: `invoice`, a payment the server asks for, and
//! `invoicerequest`, money it offers, which the client answers with an
//! `invoice`. Invoices pass through as JSON: paying and issuing them is
//! the wallet's.
//!
//! * [`OrderFlow`] — the wallet as a client: it opens a server's
//!   [`CopUri`] and keeps the page resolved, so the host only draws it
//!   ([`OrderView::on_page`]), passing presses and typing back
//!   ([`OrderFlow::press`], [`OrderFlow::set_signal`]).
//! * [`serve_portal`] — the wallet as a server: a [`PortalHandler`]
//!   answers each flow and renders pages as trees on its
//!   [`PortalFlow`]; only what changed is sent.
//! * `provider` — where gateways and preimage servers are, by key,
//!   address or web page, with the `providers` feature.
//! * [`page`] — pages as JSON, for hosts outside Rust.

mod client;
mod lines;
pub mod page;
mod portal;
#[cfg(feature = "providers")]
pub mod provider;
mod uri;

pub use client::{Mode, OrderFlow, OrderView, Page, PaymentOffer, is_session_not_found};
pub use hypereffect::client::{Changes, ResolvedTree};
pub use hypereffect::{Action, Metadata, Value, vtree};
pub use portal::{Hello, PortalFlow, PortalHandler, portal_uri, serve_flow, serve_portal};
pub use uri::{CopUri, new_session_id};

/// ALPN of the Cassis Order Protocol.
pub const ALPN: &[u8] = b"cassis-order";

/// The `close` reason of a server asked to resume a session it does not
/// have.
pub const SESSION_NOT_FOUND: &str = "session_not_found";
