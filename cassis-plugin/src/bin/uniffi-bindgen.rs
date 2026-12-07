//! `uniffi-bindgen` at the version cassis-plugin is built with, so the
//! Kotlin, Swift and Python bindings match its scaffolding:
//!
//! ```text
//! cargo run -p cassis-plugin --features bindgen --bin uniffi-bindgen -- \
//!     generate --library target/release/libcassis_plugin.so --language kotlin --out-dir out
//! ```

fn main() {
    uniffi::uniffi_bindgen_main()
}
