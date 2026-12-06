//! The stored types as the schemas stored them before preimage server
//! groups, when an authorization named a single preimage server: what
//! the migrations of the wallet and gateway schemas read old rows as.
//! Frozen: never change these, add a new version instead. The types
//! they embed did not change since, and are shared with the current
//! ones.

use super::{StoredGatewayDestination, StoredPayeeGatewayReceiveAuthorizationKind};

/// [`super::StoredPayeeGatewayReceiveAuthorization`] as v2 stored it.
#[orangedb::embed]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPayeeGatewayReceiveAuthorization {
    pub kind: StoredPayeeGatewayReceiveAuthorizationKind,
    pub payee: [u8; 32],
    pub gateway: [u8; 32],
    pub preimage_server: [u8; 32],
    pub description: Option<String>,
    pub valid_from: u64,
    pub valid_until: u64,
    pub min_amount_msat: u64,
    pub max_amount_msat: u64,
    pub min_final_timeout_secs: u64,
    pub destinations: Vec<StoredGatewayDestination>,
    /// 64 bytes.
    pub signature: Vec<u8>,
}

/// Its single preimage server becomes a group of one. The payee signed
/// the authorization in an older form, so it no longer verifies: it is
/// kept for the payments made under it to be found and claimed.
impl From<StoredPayeeGatewayReceiveAuthorization>
    for super::StoredPayeeGatewayReceiveAuthorization
{
    fn from(authorization: StoredPayeeGatewayReceiveAuthorization) -> Self {
        Self {
            kind: authorization.kind,
            payee: authorization.payee,
            gateway: authorization.gateway,
            preimage_threshold: 1,
            preimage_servers: vec![authorization.preimage_server],
            description: authorization.description,
            valid_from: authorization.valid_from,
            valid_until: authorization.valid_until,
            min_amount_msat: authorization.min_amount_msat,
            max_amount_msat: authorization.max_amount_msat,
            min_final_timeout_secs: authorization.min_final_timeout_secs,
            destinations: authorization.destinations,
            signature: authorization.signature,
        }
    }
}
