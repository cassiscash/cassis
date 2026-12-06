//! Peer-to-peer transport over iroh: one bidirectional stream per
//! request, carrying one JSON request and one JSON response of the
//! [`Service`] the connection's ALPN names: the payments of
//! [`Hop`](crate::protocol::Hop), and the gateway's and preimage
//! servers' of [`crate::receive`].
//!
//! [`PeerAddr`] and [`Service`] are always available, so addresses can
//! be parsed and passed around without the node runtime; the endpoint
//! itself ([`Transport`], [`Handler`], [`Services`]) needs feature
//! `node`.

use iroh_base::PublicKey;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[cfg(feature = "node")]
mod endpoint;

#[cfg(feature = "node")]
pub use endpoint::{ConnectionHandler, Handler, Services, Transport};

/// Requests and responses spoken on one ALPN.
pub trait Service: Send + Sync + 'static {
    const ALPN: &'static [u8];
    type Request: Serialize + DeserializeOwned + Send + 'static;
    type Response: Serialize + DeserializeOwned + Send + 'static;

    /// The response to a request that cannot be answered: malformed, or
    /// on an ALPN that does not carry it.
    fn error(reason: String) -> Self::Response;
}

/// Where to reach a peer: its iroh endpoint id plus, optionally, its
/// home relay.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PeerAddr {
    pub id: PublicKey,
    pub relay: Option<String>,
}
