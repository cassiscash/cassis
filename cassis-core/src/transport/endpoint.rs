//! The iroh endpoint nodes talk over.

use super::PeerAddr;
use crate::protocol::{ALPN, Request, Response};
use futures::future::BoxFuture;
use iroh::endpoint::{Connection, presets};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayUrl, SecretKey};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::{debug, warn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Answers are quick (EXECUTE and COMMIT answer `Pending` rather than
/// wait), but PREPARE asks the wallets, which may be slow backends.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

impl PeerAddr {
    fn endpoint_addr(&self) -> Result<EndpointAddr, String> {
        let mut addr = EndpointAddr::new(self.id);
        if let Some(relay) = &self.relay {
            addr = addr.with_relay_url(
                RelayUrl::from_str(relay).map_err(|e| format!("relay {relay}: {e}"))?,
            );
        }
        Ok(addr)
    }
}

/// Answers one request; the second argument is the authenticated iroh
/// id of the peer that sent it.
pub type Handler = Arc<dyn Fn(Request, PublicKey) -> BoxFuture<'static, Response> + Send + Sync>;

/// Takes a connection opened with another ALPN than `cassis-hop` (see
/// [`Transport::accept`]).
pub type ConnectionHandler = Arc<dyn Fn(Connection) + Send + Sync>;

#[derive(Clone)]
pub struct Transport {
    endpoint: Endpoint,
    /// Other protocols served on the same endpoint, by ALPN.
    others: Arc<RwLock<HashMap<Vec<u8>, ConnectionHandler>>>,
}

impl Transport {
    /// Bind an endpoint with the stable identity of `secret`, accepting
    /// requests. There are no ephemeral endpoints: every one has a key
    /// the node derives (see [`crate::keys::NodeKeys`]).
    pub async fn bind(secret: [u8; 32]) -> Result<Self, String> {
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(SecretKey::from(secret))
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .map_err(|e| format!("bind iroh endpoint: {e}"))?;
        Ok(Self {
            endpoint,
            others: Default::default(),
        })
    }

    /// Bind a client-only endpoint with a stable identity, so the peers
    /// it talks to can tell who is asking.
    pub async fn bind_client(secret: [u8; 32]) -> Result<Self, String> {
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(SecretKey::from(secret))
            .bind()
            .await
            .map_err(|e| format!("bind iroh endpoint: {e}"))?;
        Ok(Self {
            endpoint,
            others: Default::default(),
        })
    }

    /// The iroh endpoint, to dial other protocols from the same
    /// identity.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Also accept connections opened with `alpn`, handing each to
    /// `handler` once [`Transport::serve`] runs, so one identity can
    /// speak several protocols. Only an endpoint bound with
    /// [`Transport::bind`] is reachable.
    pub fn accept(&self, alpn: &[u8], handler: ConnectionHandler) {
        let mut others = self.others.write().unwrap_or_else(|e| e.into_inner());
        others.insert(alpn.to_vec(), handler);
        let alpns = std::iter::once(ALPN.to_vec())
            .chain(others.keys().cloned())
            .collect();
        self.endpoint.set_alpns(alpns);
    }

    pub fn peer_id(&self) -> String {
        self.endpoint.id().to_string()
    }

    /// The relay peers can reach this endpoint through, once known.
    pub async fn home_relay(&self) -> Option<String> {
        if tokio::time::timeout(Duration::from_secs(10), self.endpoint.online())
            .await
            .is_err()
        {
            warn!("iroh endpoint has no home relay after 10s");
            return None;
        }
        self.endpoint
            .addr()
            .relay_urls()
            .next()
            .map(|url| url.to_string())
    }

    pub async fn request(&self, peer: &PeerAddr, request: &Request) -> Result<Response, String> {
        let connection = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.endpoint.connect(peer.endpoint_addr()?, ALPN),
        )
        .await
        .map_err(|_| format!("connect to {} timed out", peer.id))?
        .map_err(|e| format!("connect to {}: {e:#}", peer.id))?;
        let (mut send, mut receive) = connection
            .open_bi()
            .await
            .map_err(|e| format!("open stream: {e}"))?;
        let bytes = serde_json::to_vec(request).map_err(|e| format!("encode request: {e}"))?;
        send.write_all(&bytes)
            .await
            .map_err(|e| format!("send request: {e}"))?;
        let _ = send.finish();
        let reply = tokio::time::timeout(RESPONSE_TIMEOUT, receive.read_to_end(MAX_MESSAGE_BYTES))
            .await
            .map_err(|_| format!("no response from {} in time", peer.id))?
            .map_err(|e| format!("read response: {e}"))?;
        connection.close(0u32.into(), b"done");
        serde_json::from_slice(&reply).map_err(|e| format!("decode response: {e}"))
    }

    /// Close the endpoint: open connections are dropped and peers can
    /// no longer reach it.
    pub async fn close(&self) {
        self.endpoint.close().await;
    }

    /// Accept requests until the endpoint closes, answering each with
    /// `handler`.
    pub async fn serve(&self, handler: Handler) {
        while let Some(incoming) = self.endpoint.accept().await {
            let handler = handler.clone();
            let others = self.others.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(connection) if connection.alpn() == ALPN => {
                        if let Err(error) = answer(connection, handler).await {
                            debug!("request failed: {error}");
                        }
                    }
                    Ok(connection) => {
                        let other = others
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(connection.alpn())
                            .cloned();
                        match other {
                            Some(other) => other(connection),
                            None => debug!("no protocol for this connection's ALPN"),
                        }
                    }
                    Err(error) => debug!("handshake failed: {error}"),
                }
            });
        }
    }
}

async fn answer(connection: Connection, handler: Handler) -> Result<(), String> {
    let peer = connection.remote_id();
    let (mut send, mut receive) = tokio::time::timeout(CONNECT_TIMEOUT, connection.accept_bi())
        .await
        .map_err(|_| "no stream opened".to_string())?
        .map_err(|e| format!("accept stream: {e}"))?;
    let bytes = tokio::time::timeout(CONNECT_TIMEOUT, receive.read_to_end(MAX_MESSAGE_BYTES))
        .await
        .map_err(|_| "request not received in time".to_string())?
        .map_err(|e| format!("read request: {e}"))?;
    let response = match serde_json::from_slice(&bytes) {
        Ok(request) => handler(request, peer).await,
        Err(error) => Response::Error(format!("malformed request: {error}")),
    };
    let bytes = serde_json::to_vec(&response).map_err(|e| format!("encode response: {e}"))?;
    send.write_all(&bytes)
        .await
        .map_err(|e| format!("send response: {e}"))?;
    let _ = send.finish();
    // Dropping the connection before the peer read everything would
    // reset the stream; wait for it to close its side.
    connection.closed().await;
    Ok(())
}
