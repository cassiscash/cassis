//! The node: coordinates the [`Network`] adapters of one wallet as a
//! payer and a payee.
//!
//! * **Payer** ([`Node::pay`]): finds a route, PREPAREs every hop, funds
//!   the first HTLC, EXECUTEs the hops in order and COMMITs to the payee.
//!   It keeps an assessment of every router it pays through
//!   ([`RouterAssessment`](crate::db::RouterAssessment)), and buys the
//!   upfront credits routers charge their upfront fees from.
//! * **Payee**: on PREPARE checks it still expects the payment, on
//!   COMMIT verifies the final HTLC and claims it.
//!
//! Routing is `cassis-routerd`'s: it hands this node the hop requests'
//! handler ([`Node::route_with`]) and drives its hops on this node's
//! networks and endpoint.
//!
//! Every HTLC this node funds is journaled in the [`Db`] as a
//! [`PendingPayment`](crate::db::PendingPayment) right after the network
//! call, and a settlement loop drives each to an end: a
//! [`Transaction`](crate::db::Transaction) once the payee claims it, a
//! refund once it expires.

mod assessment;
mod offline;
mod payee;
mod payer;
mod releaser;
mod settle;
mod verify;

use crate::db::Db;
use cassis_core::keys::NodeKeys;
use cassis_core::network::{HtlcFunder, HtlcReceiver, Network, NetworkId};
use cassis_core::protocol::{Request, Response};
use cassis_core::routing::HopLimits;
use cassis_core::rt;
use cassis_core::transport::{Handler, PeerAddr, Services, Transport};
use cassis_core::{Bytes32, XOnlyPubKey};
use iroh_base::PublicKey;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tracing::{Instrument, Span};

pub use offline::{
    AuthorizedGateway, ConfigLink, ConfigLinkKind, DelegationRequest, FixedProviders,
    GatewayChoice, OfflineEndpoints, OfflineProviders, PreimageChoice, RedeemReport,
    authorize_gateway, create_gateway_invoice, redeem_offline_payments, revoke_delegation,
};
pub use payee::{build_invoice, create_invoice};
pub use payer::{
    DEFAULT_MAX_ROUTES, FailedHop, HopError, PayFailure, PayPhase, PayReport, PayRoute, RouteFinder,
};
pub use releaser::{PreimageReleaser, Released};
pub use settle::{Outcome, settle_outgoing};
pub use verify::{Unverified, verify_incoming};

/// How long COMMIT works before answering [`Response::Pending`] instead
/// of the outcome.
pub const INLINE_WAIT: Duration = Duration::from_secs(5);
/// How often an incoming HTLC that does not verify yet is verified again.
pub const VERIFY_RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// How often a serving node drives its journaled HTLCs, unless
/// [`NodeConfig::settle_interval`] says otherwise.
pub const DEFAULT_SETTLE_INTERVAL: Duration = Duration::from_secs(30);

pub struct NodeConfig {
    pub keys: NodeKeys,
    pub db: Arc<Db>,
    /// Span carrying the node's name; every task the node runs is
    /// instrumented with it.
    pub span: Span,
    /// Accept requests at the node's receiver endpoint: receive payments,
    /// and settle journaled HTLCs in the background. Without it the node
    /// can only pay. Either way it talks to others from the endpoint it
    /// has for each (see [`Node::peer_endpoint`]).
    pub serve: bool,
    /// How often to check the HTLCs this node funded: claim what the payee
    /// claimed, refund what expired. Defaults to
    /// [`DEFAULT_SETTLE_INTERVAL`].
    pub settle_interval: Duration,
}

/// Handle to a running node. Cheap to clone.
#[derive(Clone)]
pub struct Node(Arc<Inner>);

struct Inner {
    keys: NodeKeys,
    db: Arc<Db>,
    transport: Transport,
    span: Span,
    networks: RwLock<HashMap<NetworkId, Arc<dyn Network>>>,
    /// Wallets that fund (and refund) the HTLCs paid from a network,
    /// in place of the network's own.
    funders: RwLock<HashMap<NetworkId, Arc<dyn HtlcFunder>>>,
    /// Wallets that receive the HTLCs paid on a network, in place of
    /// the network's own.
    receivers: RwLock<HashMap<NetworkId, Arc<dyn HtlcReceiver>>>,
    /// Answers PREPARE and COMMIT for invoices the node has no record of.
    releaser: RwLock<Option<Arc<dyn PreimageReleaser>>>,
    /// Hops left out of the routes this node pays over.
    hop_limits: RwLock<HopLimits>,
    /// Answers PREPARE, EXECUTE, DISCARD and SETTLE, when routing.
    router: RwLock<Option<Handler>>,
    /// Keys of records some task is currently acting on; others skip
    /// them instead of acting twice.
    busy: Mutex<HashSet<String>>,
    /// Claims started by COMMIT, by payment hash, until a repeated
    /// COMMIT collects their failure.
    commits: Mutex<HashMap<Bytes32, payee::CommitState>>,
    /// Background work, stopped by [`Node::shutdown`].
    tasks: Mutex<Vec<rt::Task>>,
    /// The endpoints it talks to each peer from (see
    /// [`Node::peer_endpoint`]), bound the first time it does.
    peers: tokio::sync::Mutex<HashMap<PublicKey, Transport>>,
}

impl Node {
    pub async fn start(
        config: NodeConfig,
        networks: Vec<Arc<dyn Network>>,
    ) -> Result<Self, String> {
        let transport = if config.serve {
            Transport::bind(config.keys.iroh).await?
        } else {
            Transport::bind_client(config.keys.iroh).await?
        };
        let settle_interval = config.settle_interval;
        let node = Self(Arc::new(Inner {
            keys: config.keys,
            db: config.db,
            transport,
            span: config.span,
            networks: RwLock::new(
                networks
                    .into_iter()
                    .map(|network| (network.id(), network))
                    .collect(),
            ),
            funders: Default::default(),
            receivers: Default::default(),
            releaser: RwLock::new(None),
            hop_limits: RwLock::new(HopLimits::default()),
            router: RwLock::new(None),
            busy: Default::default(),
            commits: Default::default(),
            tasks: Default::default(),
            peers: Default::default(),
        }));
        if config.serve {
            let server = node.clone();
            let handler: Handler = Arc::new(move |request, peer| {
                let node = server.clone();
                Box::pin(async move { node.handle(request, peer).await })
            });
            let transport = node.0.transport.clone();
            node.spawn(async move { transport.serve(Services::hop(handler)).await });
            node.spawn(node.clone().settle_loop(settle_interval));
        }
        Ok(node)
    }

    /// The endpoint this node talks to `peer` from, routers and order
    /// servers alike, with [`NodeKeys::peer_endpoint_secret`]: each peer
    /// sees the node under a stable key of its own, which no other peer
    /// can link to it. It only dials: what the node is paid and serves
    /// stays on its receiver endpoint ([`Node::transport`]).
    pub async fn peer_endpoint(&self, peer: &PublicKey) -> Result<Transport, String> {
        let mut peers = self.0.peers.lock().await;
        if let Some(transport) = peers.get(peer) {
            return Ok(transport.clone());
        }
        let transport = Transport::bind_client(self.0.keys.peer_endpoint_secret(peer)).await?;
        peers.insert(*peer, transport.clone());
        Ok(transport)
    }

    /// Send `request` to `peer` from the endpoint this node talks to it
    /// from.
    pub(crate) async fn request(
        &self,
        peer: &PeerAddr,
        request: &Request,
    ) -> Result<Response, String> {
        self.peer_endpoint(&peer.id)
            .await?
            .request(peer, request)
            .await
    }

    /// Run `task` in the background, under the node's span, until it
    /// ends or the node shuts down.
    pub fn spawn(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        let handle = rt::spawn(task.instrument(self.span()));
        let mut tasks = self.0.tasks.lock().unwrap_or_else(|e| e.into_inner());
        tasks.retain(|task| !task.is_finished());
        tasks.push(handle);
    }

    /// Stop serving, routing and settling, and close the endpoint. The
    /// journal stays in the database: a node started again on it resumes
    /// settling where this one stopped.
    pub async fn shutdown(&self) {
        for task in self
            .0
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            task.abort();
        }
        self.0.transport.close().await;
        for (_, transport) in self.0.peers.lock().await.drain() {
            transport.close().await;
        }
    }

    /// Answer the hop requests (PREPARE, EXECUTE, DISCARD, SETTLE) with
    /// `router` from now on.
    pub fn route_with(&self, router: Handler) {
        *self.0.router.write().unwrap_or_else(|e| e.into_inner()) = Some(router);
    }

    pub fn span(&self) -> Span {
        self.0.span.clone()
    }

    pub fn db(&self) -> &Db {
        &self.0.db
    }

    pub fn keys(&self) -> &NodeKeys {
        &self.0.keys
    }

    pub fn node_pubkey(&self) -> XOnlyPubKey {
        self.0.keys.node.pubkey()
    }

    pub fn iroh_peer_id(&self) -> String {
        self.0.transport.peer_id()
    }

    /// The node's receiver endpoint, so the offline flows (see
    /// [`create_gateway_invoice`]) can talk from it, and other protocols
    /// can be served on it (see [`Transport::accept`]).
    pub fn transport(&self) -> &Transport {
        &self.0.transport
    }

    pub fn add_network(&self, network: Arc<dyn Network>) {
        self.0
            .networks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(network.id(), network);
    }

    /// Fund the HTLCs this node pays from `network` with `funder`
    /// instead of the network's own wallet, which is then not needed to
    /// pay: the node asks `funder` to lock each first HTLC, to report
    /// on it and to refund it. Set it before paying; payments journaled
    /// under it are settled through it, also after a restart.
    pub fn set_funder(&self, network: NetworkId, funder: Arc<dyn HtlcFunder>) {
        self.0
            .funders
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(network, funder);
    }

    /// Receive the HTLCs paid to this node on `network` with `receiver`
    /// instead of the network's own wallet, which is then not needed to
    /// be paid: invoices take their targets from it, and it verifies and
    /// claims what payers lock.
    pub fn set_receiver(&self, network: NetworkId, receiver: Arc<dyn HtlcReceiver>) {
        self.0
            .receivers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(network, receiver);
    }

    /// Fund from the network's own wallet again, as before
    /// [`Node::set_funder`].
    pub fn remove_funder(&self, network: &NetworkId) {
        self.0
            .funders
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(network);
    }

    /// Receive with the network's own wallet again, as before
    /// [`Node::set_receiver`].
    pub fn remove_receiver(&self, network: &NetworkId) {
        self.0
            .receivers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(network);
    }

    /// What receives on `id`: the receiver set for it, else its network.
    pub fn receiver(&self, id: &NetworkId) -> Result<Arc<dyn HtlcReceiver>, String> {
        if let Some(receiver) = self
            .0
            .receivers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
        {
            return Ok(receiver.clone());
        }
        let network = self.network(id)?;
        Ok(Arc::new(network))
    }

    /// Answer PREPARE and COMMIT for the payment hashes this node has
    /// no stored invoice for with `releaser`: it accepts or refuses the
    /// payment, and hands over the preimage to claim it with. Lets a
    /// node receive invoices made with [`Node::build_invoice`], which it
    /// keeps no record of.
    pub fn set_preimage_releaser(&self, releaser: Arc<dyn PreimageReleaser>) {
        *self.0.releaser.write().unwrap_or_else(|e| e.into_inner()) = Some(releaser);
    }

    /// Leave the hops that charge more than `limits` allow out of the
    /// routes this node pays over, instead of the
    /// [`HopLimits::default`].
    pub fn set_hop_limits(&self, limits: HopLimits) {
        *self.0.hop_limits.write().unwrap_or_else(|e| e.into_inner()) = limits;
    }

    pub fn hop_limits(&self) -> HopLimits {
        *self.0.hop_limits.read().unwrap_or_else(|e| e.into_inner())
    }

    fn preimage_releaser(&self) -> Option<Arc<dyn PreimageReleaser>> {
        self.0
            .releaser
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn funder(&self, network: &NetworkId) -> Option<Arc<dyn HtlcFunder>> {
        self.0
            .funders
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(network)
            .cloned()
    }

    /// Stop using `id`, returning it. Tasks that hold it already keep
    /// it until they end.
    pub fn remove_network(&self, id: &NetworkId) -> Option<Arc<dyn Network>> {
        self.0
            .networks
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
    }

    pub fn network(&self, id: &NetworkId) -> Result<Arc<dyn Network>, String> {
        self.0
            .networks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
            .ok_or_else(|| format!("network {id} is not enabled on this node"))
    }

    pub fn network_ids(&self) -> Vec<NetworkId> {
        let mut ids: Vec<_> = self
            .0
            .networks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        ids.sort();
        ids
    }

    /// Answer one request from `peer`.
    pub async fn handle(&self, request: Request, peer: PublicKey) -> Response {
        match request {
            Request::PreparePayee(prepare) => {
                Response::PayeePrepared(self.prepare_payee(prepare).await)
            }
            Request::Commit(commit) => self.commit(commit, peer).await,
            Request::Prepare(_)
            | Request::Execute(_)
            | Request::Discard(_)
            | Request::Settle(_) => {
                let router = self
                    .0
                    .router
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                match router {
                    Some(router) => router(request, peer).await,
                    None => Response::Error("this node does not route".into()),
                }
            }
        }
    }

    /// Mark `key` as being acted on; `None` if another task already is.
    pub fn busy(&self, key: String) -> Option<BusyGuard> {
        let mut busy = self.0.busy.lock().unwrap_or_else(|e| e.into_inner());
        busy.insert(key.clone()).then(|| BusyGuard {
            node: self.0.clone(),
            key,
        })
    }
}

/// Held while a task acts on a record: see [`Node::busy`].
pub struct BusyGuard {
    node: Arc<Inner>,
    key: String,
}

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.node
            .busy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}

/// A database error, as the node reports errors.
pub(crate) fn db_error(error: orangedb::Error) -> String {
    format!("database: {error}")
}
