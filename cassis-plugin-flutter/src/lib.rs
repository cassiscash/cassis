//! [`cassis_plugin`] for Flutter: `flutter_rust_bridge_codegen generate`
//! makes the Dart side from [`api`], and adds `mod frb_generated;` here.
//!
//! Dart cannot implement Rust traits, so the hooks and listeners are
//! Dart closures, one per method; `dart/cassis.dart` puts them back
//! together as Dart classes.

pub mod api;
