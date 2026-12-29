//! `cassis-plugin` for JavaScript wallets in a browser. Records cross as
//! plain objects with camelCase fields, amounts as numbers. Errors are
//! `Error`s with a `kind`: `invalid`, `network`, `notYet`, `payment`,
//! `storage`, `state` or `host`. The hooks of an [`HtlcWallet`] throw
//! the same.

#[cfg(target_arch = "wasm32")]
mod api;
#[cfg(target_arch = "wasm32")]
mod opfs_file;
