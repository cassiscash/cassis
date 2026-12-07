//! The checks every wallet binding exposes the same way (`cassis-wasm`
//! for browsers, `cassis-ffi` for native hosts), kept here so the two
//! cannot drift.

use crate::protocol::Invoice;
use crate::{NetworkId, unix_now};

/// Parse and check an invoice: well-formed JSON in the [`Invoice`]
/// shape, signed as its kind requires (see [`Invoice::verify`]), valid
/// network ids, a positive amount, at least one network, not expired.
pub fn parse_invoice(json: &str) -> Result<Invoice, String> {
    let invoice: Invoice =
        serde_json::from_str(json).map_err(|e| format!("invalid invoice: {e}"))?;
    invoice.verify()?;
    for entry in &invoice.body.networks {
        NetworkId::parse(&entry.target.network().0)?;
    }
    if invoice.body.amount_msat == 0 {
        return Err("invoice amount is zero".into());
    }
    if invoice.body.expires_at <= unix_now() {
        return Err("invoice expired".into());
    }
    if invoice.body.networks.is_empty() {
        return Err("invoice names no network".into());
    }
    Ok(invoice)
}

/// The default safety margin (seconds) of an HTLC received on `network`.
pub fn default_incoming_delta(network: &str) -> Result<u64, String> {
    Ok(NetworkId::parse(network)?.default_incoming_delta())
}

/// Typical seconds one hop on `network` adds to a payment on the happy
/// path (see [`NetworkId::expected_wait_secs`]).
pub fn expected_hop_wait(network: &str) -> Result<u64, String> {
    Ok(NetworkId::parse(network)?.expected_wait_secs())
}
