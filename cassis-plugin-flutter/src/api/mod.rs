//! What Dart sees.
//!
//! * [`types`] — cassis-plugin's records, mirrored for the codegen.
//! * [`hooks`] — the replies of Dart's hooks, and the hooks as an
//!   [`cassis_plugin::HtlcWallet`].
//! * [`plugin`] — [`plugin::CassisPlugin`], [`plugin::OrderFlow`] and
//!   [`plugin::PortalFlow`]: cassis-plugin's objects, taking closures
//!   where they take a trait.

pub mod hooks;
pub mod plugin;
pub mod types;
