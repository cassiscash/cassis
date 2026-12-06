//! The iroh endpoint nodes talk over.

use super::{PeerAddr, Service};
use crate::protocol::Hop;
use crate::receive::{GatewayService, PreimageService};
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

/// Answers one request of service `S`; the second argument is the
/// authenticated iroh id of the peer that sent it.
pub type Handler<S = Hop> = Arc<
    dyn Fn(<S as Service>::Request, PublicKey) -> BoxFuture<'static, <S as Service>::Response>
        + Send
        + Sync,
>;

/// What an endpoint serves: a handler per ALPN it answers on.
#[derive(Clone, Default)]
pub struct Services {
    pub hop: Option<Handler<Hop>>,
    pub gateway: Option<Handler<GatewayService>>,
    pub preimage_server: Option<Handler<PreimageService>>,
}

impl Services {
    /// Only the payments of [`Hop`].
    pub fn hop(handler: Handler<Hop>) -> Self {
        Self {
            hop: Some(handler),
            ..Self::default()
        }
    }

    fn alpns(&self) -> Vec<Vec<u8>> {
        let mut alpns = Vec::new();
        if self.hop.is_some() {
            alpns.push(Hop::ALPN.to_vec());
        }
        if self.gateway.is_some() {
            alpns.push(GatewayService::ALPN.to_vec());
        }
        if self.preimage_server.is_some() {
            alpns.push(PreimageService::ALPN.to_vec());
        }
        alpns
    }
}

/// Takes a connection opened with another ALPN than `cassis-hop` (see
/// [`Transport::accept`]).
pub type ConnectionHandler = Arc<dyn Fn(Connection) + Send + Sync>;

#[derive(Clone)]
pub struct Transport {
    endpoint: Endpoint,
    /// The ALPNs of the [`Services`] being served.
    served: Arc<RwLock<Vec<Vec<u8>>>>,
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
            .alpns(vec![Hop::ALPN.to_vec()])
            .bind()
            .await
            .map_err(|e| format!("bind iroh endpoint: {e}"))?;
        Ok(Self {
            endpoint,
            served: Arc::new(RwLock::new(vec![Hop::ALPN.to_vec()])),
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
            served: Arc::new(RwLock::new(vec![Hop::ALPN.to_vec()])),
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
        self.others
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(alpn.to_vec(), handler);
        self.set_alpns();
    }

    /// Tell the endpoint to accept the ALPNs of the services and of the
    /// other protocols.
    fn set_alpns(&self) {
        let mut alpns = self
            .served
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let others = self.others.read().unwrap_or_else(|e| e.into_inner());
        alpns.extend(others.keys().cloned());
        self.endpoint.set_alpns(alpns);
    }

    pub fn peer_id(&self) -> String {
        self.endpoint.id().to_string()
    }

    /// The endpoint's key: who peers see asking.
    pub fn public_key(&self) -> PublicKey {
        self.endpoint.id()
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

    /// Send a payment request ([`Hop`]) to `peer`.
    pub async fn request(
        &self,
        peer: &PeerAddr,
        request: &crate::protocol::Request,
    ) -> Result<crate::protocol::Response, String> {
        self.call::<Hop>(peer, request).await
    }

    /// Send `request` to `peer` on `S`'s ALPN.
    pub async fn call<S: Service>(
        &self,
        peer: &PeerAddr,
        request: &S::Request,
    ) -> Result<S::Response, String> {
        let connection = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.endpoint.connect(peer.endpoint_addr()?, S::ALPN),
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

    /// Accept requests on the ALPNs of `services` until the endpoint
    /// closes, answering each with the handler of its connection's ALPN.
    /// Connections on the ALPNs of [`Transport::accept`] go to their own
    /// handler.
    pub async fn serve(&self, services: Services) {
        *self.served.write().unwrap_or_else(|e| e.into_inner()) = services.alpns();
        self.set_alpns();
        while let Some(incoming) = self.endpoint.accept().await {
            let services = services.clone();
            let others = self.others.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(connection) => {
                        let other = others
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(connection.alpn())
                            .cloned();
                        match other {
                            Some(other) => other(connection),
                            None => {
                                if let Err(error) = dispatch(connection, services).await {
                                    debug!("request failed: {error}");
                                }
                            }
                        }
                    }
                    Err(error) => debug!("handshake failed: {error}"),
                }
            });
        }
    }
}

/// Answer a request on `connection` with the handler of its ALPN.
async fn dispatch(connection: Connection, services: Services) -> Result<(), String> {
    let alpn = connection.alpn().to_vec();
    if alpn == Hop::ALPN {
        answer::<Hop>(connection, services.hop).await
    } else if alpn == GatewayService::ALPN {
        answer::<GatewayService>(connection, services.gateway).await
    } else if alpn == PreimageService::ALPN {
        answer::<PreimageService>(connection, services.preimage_server).await
    } else {
        Err(format!("unknown ALPN {}", String::from_utf8_lossy(&alpn)))
    }
}

async fn answer<S: Service>(
    connection: Connection,
    handler: Option<Handler<S>>,
) -> Result<(), String> {
    let peer = connection.remote_id();
    let (mut send, mut receive) = tokio::time::timeout(CONNECT_TIMEOUT, connection.accept_bi())
        .await
        .map_err(|_| "no stream opened".to_string())?
        .map_err(|e| format!("accept stream: {e}"))?;
    let bytes = tokio::time::timeout(CONNECT_TIMEOUT, receive.read_to_end(MAX_MESSAGE_BYTES))
        .await
        .map_err(|_| "request not received in time".to_string())?
        .map_err(|e| format!("read request: {e}"))?;
    let response = match (serde_json::from_slice(&bytes), handler) {
        (Ok(request), Some(handler)) => handler(request, peer).await,
        (Ok(_), None) => S::error("this endpoint does not serve this ALPN".into()),
        (Err(error), _) => S::error(format!("malformed request: {error}")),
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
