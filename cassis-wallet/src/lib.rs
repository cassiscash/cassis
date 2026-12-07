//! A Cassis wallet: a `cassis-node` on networks it holds a wallet of its
//! own on, living in a home directory (see [`home`]). `cassis-routerd`
//! keeps its wallet the same way.
//!
//! * [`config`] — `<home>/config.toml`: its keys and its networks.
//! * [`home`] — the directory, and opening its networks.

pub mod config;
pub mod home;

pub use home::{Home, routine_checks};
