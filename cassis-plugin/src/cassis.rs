//! The plugin a host wallet runs: a Cassis node in a data directory,
//! paying and paid through the host's [`HtlcWallet`]s, with an explicit
//! lifecycle so mobile hosts can tear its iroh endpoints down while in
//! the background.

use crate::error::CassisError;
use crate::events::{CassisListener, Listener, watch};
use crate::gateway::{self, Offline};
use crate::order::{OrderListener, OrderSession, View};
use crate::portal::{Portal, PortalListener};
use crate::types::{
    Direction, GatewayAccount, GatewayLink, GatewayProfile, GatewayProviders, GatewayStatus,
    InvoiceRecord, InvoiceRequest, InvoiceState, InvoiceSummary, PaymentRecord, PaymentReport,
    PaymentStatus, PaymentUpdate, RouteChoice, hex, parse_network,
};
use crate::wallet::{HostWallet, HtlcWallet};
use cassis_cop::{CopUri, OrderFlow};
use cassis_core::keys::NodeKeys;
use cassis_core::network::{Network, NetworkId};
use cassis_core::protocol::Invoice;
use cassis_core::routing::{DEFAULT_NOSTR_RELAYS, TEST_NOSTR_RELAYS};
use cassis_core::{unix_now, wallet_api};
use cassis_node::db::{self, Db};
use cassis_node::node::{DEFAULT_MAX_ROUTES, PayReport, PayRoute};
use cassis_node::{DEFAULT_SETTLE_INTERVAL, open_db, open_db_on};
use iroh::PublicKey;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use tracing::{Span, debug, info_span};

/// The file that names the identity a data directory belongs to.
const IDENTITY_FILE: &str = "node.pub";

#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "camelCase")
)]
pub struct CassisConfig {
    /// A directory of the plugin's own, created on first use: it keeps
    /// its database there (invoices, payments in flight, what it knows
    /// of routers). Keep it across restarts: payments in flight are
    /// settled from it.
    pub data_dir: String,
    /// The seed phrase (12 or 24 words) the plugin's keys derive from: its
    /// identity as a payee and a payer. The host keeps it, with its own
    /// secrets; `generate_mnemonic` makes one. A data directory belongs
    /// to one seed phrase.
    pub mnemonic: String,
    /// Nostr relays routes are discovered on; the defaults when empty
    /// (`test_nostr_relays` for test money).
    pub nostr_relays: Vec<String>,
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "camelCase")
)]
pub struct CassisInfo {
    /// The routing identity (x-only, hex).
    pub node_pubkey: String,
    /// The iroh id that signs the invoices and is paid at, and serves
    /// the portal.
    pub payee_key: String,
    /// The networks the host registered a wallet for.
    pub networks: Vec<String>,
    pub running: bool,
}

/// What payments, orders and the portal share.
pub(crate) struct Inner {
    pub(crate) keys: NodeKeys,
    pub(crate) db: Arc<Db>,
    relays: Vec<String>,
    span: Span,
    listener: Listener,
    wallets: Mutex<HashMap<NetworkId, Hosted>>,
    pub(crate) offline: Offline,
}

/// What pays and is paid on one network: the host's hooks, or, for Rust
/// hosts, a full adapter.
#[derive(Clone)]
enum Hosted {
    Wallet(Arc<HostWallet>),
    Network(Arc<dyn Network>),
}

impl Hosted {
    fn attach(&self, node: &cassis_node::Node, network: &NetworkId) {
        match self {
            Self::Wallet(hosted) => {
                node.remove_network(network);
                node.set_funder(network.clone(), hosted.clone());
                node.set_receiver(network.clone(), hosted.clone());
            }
            Self::Network(adapter) => {
                node.remove_funder(network);
                node.remove_receiver(network);
                node.add_network(adapter.clone());
            }
        }
    }
}

impl Inner {
    /// The networks the host registered a wallet for, sorted.
    pub(crate) fn network_ids(&self) -> Vec<NetworkId> {
        let mut ids: Vec<_> = lock(&self.wallets).keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Issue an invoice on `node`.
    pub(crate) async fn create_invoice(
        &self,
        node: &cassis_node::Node,
        request: InvoiceRequest,
    ) -> Result<(Invoice, InvoiceSummary), CassisError> {
        let networks = if request.networks.is_empty() {
            self.network_ids()
        } else {
            request
                .networks
                .iter()
                .map(|spec| parse_network(spec))
                .collect::<Result<_, _>>()?
        };
        if networks.is_empty() {
            return Err(CassisError::state("no wallet to be paid on: add one"));
        }
        let invoice = node
            .create_invoice(
                &networks,
                request.amount_msat,
                unix_now() + request.expires_in_secs,
                request.description,
                None,
            )
            .await
            .map_err(CassisError::network)?;
        let summary = InvoiceSummary::of(&invoice)?;
        Ok((invoice, summary))
    }

    /// Run `payment`, reporting its start and its outcome.
    async fn report_payment(
        &self,
        invoice: &Invoice,
        from: &NetworkId,
        payment: impl Future<Output = Result<PayReport, String>>,
    ) -> Result<PaymentReport, CassisError> {
        let update = |status| PaymentUpdate {
            payment_hash: invoice.body.payment_hash.to_string(),
            amount_msat: invoice.body.amount_msat,
            network: from.0.clone(),
            status,
        };
        self.listener.payment_update(update(PaymentStatus::Pending));
        let report = match payment.await {
            Ok(report) => PaymentReport::of(invoice.body.payment_hash, &report),
            Err(error) => {
                self.listener.payment_update(update(PaymentStatus::Failed {
                    reason: error.clone(),
                }));
                return Err(CassisError::payment(error));
            }
        };
        self.listener.payment_update(update(report.status.clone()));
        Ok(report)
    }
}

/// Where the plugin is in its lifecycle.
#[derive(Default)]
struct Lifecycle {
    /// The node while started and not suspended.
    running: Option<cassis_node::Node>,
    /// After `shutdown`: nothing starts again.
    closed: bool,
}

#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct Cassis {
    inner: Arc<Inner>,
    /// What answers the portal's flows, once the host serves one.
    portal: Mutex<Option<Arc<dyn PortalListener>>>,
    lifecycle: tokio::sync::Mutex<Lifecycle>,
}

/// For Rust hosts.
impl Cassis {
    /// [`Cassis::new`] with the database on `backend` instead of a data
    /// directory, for hosts with no file system of their own, as a web
    /// wallet on the browser's. Keep it across restarts, for one seed
    /// phrase only: payments in flight are settled from it.
    pub fn with_storage(
        mnemonic: &str,
        nostr_relays: Vec<String>,
        backend: impl cassis_node::StorageBackend,
    ) -> Result<Arc<Self>, CassisError> {
        let keys = NodeKeys::from_mnemonic(mnemonic.trim()).map_err(CassisError::invalid)?;
        let db = open_db_on(backend).map_err(CassisError::storage)?;
        Ok(Self::opened(keys, db, nostr_relays))
    }

    /// Pay and be paid on the network of `adapter` through it, as
    /// [`Cassis::add_wallet`] through hooks.
    pub async fn add_network(&self, adapter: Arc<dyn Network>) {
        self.host(adapter.id(), Hosted::Network(adapter)).await;
    }

    /// [`Cassis::remove_wallet`], for either kind.
    pub async fn remove_network(&self, network: &NetworkId) {
        let lifecycle = self.lifecycle.lock().await;
        if let Some(node) = &lifecycle.running {
            node.remove_network(network);
            node.remove_funder(network);
            node.remove_receiver(network);
        }
        lock(&self.inner.wallets).remove(network);
        self.inner.offline.removed(network);
    }

    async fn host(&self, network: NetworkId, hosted: Hosted) {
        // Under the lifecycle lock, so a `start` under way sees it.
        let lifecycle = self.lifecycle.lock().await;
        if let Some(node) = &lifecycle.running {
            hosted.attach(node, &network);
        }
        self.inner.offline.added(&network);
        lock(&self.inner.wallets).insert(network, hosted);
    }

    fn opened(keys: NodeKeys, db: Arc<Db>, nostr_relays: Vec<String>) -> Arc<Self> {
        #[cfg(not(target_arch = "wasm32"))]
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let relays = if nostr_relays.is_empty() {
            DEFAULT_NOSTR_RELAYS.iter().map(|r| r.to_string()).collect()
        } else {
            nostr_relays
        };
        Arc::new(Self {
            inner: Arc::new(Inner {
                keys,
                db,
                relays,
                span: info_span!("node", node = "plugin"),
                listener: Listener::default(),
                wallets: Default::default(),
                offline: Default::default(),
            }),
            portal: Default::default(),
            lifecycle: Default::default(),
        })
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export(async_runtime = "tokio"))]
impl Cassis {
    /// Open (or create) the data directory. Nothing runs until
    /// [`Cassis::start`].
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new(config: CassisConfig) -> Result<Arc<Self>, CassisError> {
        let keys = NodeKeys::from_mnemonic(config.mnemonic.trim()).map_err(CassisError::invalid)?;
        let dir = PathBuf::from(&config.data_dir);
        claim_dir(&dir, &keys)?;
        let db = open_db(&dir).map_err(CassisError::storage)?;
        Ok(Self::opened(keys, db, config.nostr_relays))
    }

    /// Where payments are reported; replaces the one set before.
    pub fn set_listener(&self, listener: Arc<dyn CassisListener>) {
        self.inner.listener.set(listener);
    }

    /// Pay and be paid on `network` (`cashu::mint.example`, `arkade`,
    /// `lightning`, ...) through `wallet`. Replaces the one registered
    /// before; takes effect at once if running. Register every wallet
    /// payments are in flight on before starting, so they settle.
    ///
    /// `incoming_delta_secs`: how long before an incoming HTLC's expiry
    /// the host must have claimed it; the network's default when
    /// `None` (see `default_incoming_delta`).
    pub async fn add_wallet(
        &self,
        network: String,
        wallet: Arc<dyn HtlcWallet>,
        incoming_delta_secs: Option<u64>,
    ) -> Result<(), CassisError> {
        let network = parse_network(&network)?;
        let hosted = Arc::new(HostWallet {
            incoming_delta_secs: incoming_delta_secs
                .unwrap_or_else(|| network.default_incoming_delta()),
            network: network.clone(),
            wallet,
        });
        self.host(network, Hosted::Wallet(hosted)).await;
        Ok(())
    }

    /// Stop paying and being paid on `network`: what is in flight there
    /// waits for its wallet to be added again. A gateway stops paying
    /// there too, once told, while running (see `gateway_account`). A
    /// wallet merely not added yet stays registered with it.
    pub async fn remove_wallet(&self, network: String) -> Result<(), CassisError> {
        self.remove_network(&parse_network(&network)?).await;
        Ok(())
    }

    /// Bind the iroh endpoint and serve: answer payers, settle what was
    /// funded, claim what a gateway took meanwhile, serve the portal if
    /// there is one, report through the listener. Does nothing if running.
    pub async fn start(&self) -> Result<(), CassisError> {
        let mut lifecycle = self.lifecycle.lock().await;
        if lifecycle.closed {
            return Err(CassisError::state("cassis was shut down"));
        }
        if lifecycle.running.is_some() {
            return Ok(());
        }
        let inner = &self.inner;
        let node = cassis_node::Node::start(
            cassis_node::NodeConfig {
                keys: inner.keys.clone(),
                db: inner.db.clone(),
                span: inner.span.clone(),
                serve: true,
                settle_interval: DEFAULT_SETTLE_INTERVAL,
            },
            Vec::new(),
        )
        .await
        .map_err(CassisError::network)?;
        for (network, hosted) in lock(&inner.wallets).iter() {
            hosted.attach(&node, network);
        }
        node.spawn(watch(inner.db.clone(), inner.listener.clone()));
        node.spawn(gateway::upkeep(inner.clone(), node.clone()));
        if let Some(listener) = lock(&self.portal).clone() {
            serve(inner, &node, listener);
        }
        lifecycle.running = Some(node);
        Ok(())
    }

    /// Stop serving and close the iroh endpoints, as mobile hosts must
    /// when backgrounded: order and portal flows end too. Payments in
    /// flight stay in the database: [`Cassis::resume`] picks up where
    /// it stopped. Desktop hosts may never call it.
    pub async fn suspend(&self) {
        let running = self.lifecycle.lock().await.running.take();
        if let Some(node) = running {
            node.shutdown().await;
        }
    }

    /// Serve again after [`Cassis::suspend`].
    pub async fn resume(&self) -> Result<(), CassisError> {
        self.start().await
    }

    /// Stop for good. The data directory keeps everything: a new
    /// instance on it resumes settling.
    pub async fn shutdown(&self) {
        let running = {
            let mut lifecycle = self.lifecycle.lock().await;
            lifecycle.closed = true;
            lifecycle.running.take()
        };
        if let Some(node) = running {
            node.shutdown().await;
        }
    }

    pub async fn info(&self) -> CassisInfo {
        let inner = &self.inner;
        CassisInfo {
            node_pubkey: inner.keys.node.pubkey().to_hex(),
            payee_key: cassis_core::offline::endpoint_public_key(&inner.keys.iroh).to_string(),
            networks: inner.network_ids().iter().map(|id| id.0.clone()).collect(),
            running: self.lifecycle.lock().await.running.is_some(),
        }
    }

    /// Issue an invoice; it is paid while running.
    pub async fn create_invoice(
        &self,
        request: InvoiceRequest,
    ) -> Result<InvoiceSummary, CassisError> {
        let node = self.running().await?;
        Ok(self.inner.create_invoice(&node, request).await?.1)
    }

    /// The best way to pay `invoice` from `from`, without paying.
    pub async fn find_route(
        &self,
        invoice: String,
        from: String,
    ) -> Result<RouteChoice, CassisError> {
        let invoice = wallet_api::parse_invoice(&invoice).map_err(CassisError::invalid)?;
        let from = parse_network(&from)?;
        let route = self
            .running()
            .await?
            .route_finder(&invoice, &from, &self.inner.relays)
            .next()
            .await
            .map_err(CassisError::network)?;
        RouteChoice::of(&route, &invoice)
    }

    /// Up to `max_routes` ways (three by default) to pay `invoice` from
    /// `from`, best first, for the user to pick one for
    /// `pay_with_route`. Fails only when there is none.
    pub async fn find_routes(
        &self,
        invoice: String,
        from: String,
        max_routes: Option<u32>,
    ) -> Result<Vec<RouteChoice>, CassisError> {
        let invoice = wallet_api::parse_invoice(&invoice).map_err(CassisError::invalid)?;
        let from = parse_network(&from)?;
        let max_routes = max_routes.map_or(DEFAULT_MAX_ROUTES, |n| n as usize).max(1);
        let mut finder = self
            .running()
            .await?
            .route_finder(&invoice, &from, &self.inner.relays);
        let mut routes = Vec::new();
        while routes.len() < max_routes {
            match finder.next().await {
                Ok(route) => routes.push(RouteChoice::of(&route, &invoice)?),
                Err(error) if routes.is_empty() => return Err(CassisError::network(error)),
                Err(error) => {
                    debug!("no more routes: {error}");
                    break;
                }
            }
        }
        Ok(routes)
    }

    /// Pay `invoice` from the wallet on `from`, trying up to
    /// `max_routes` routes (three by default) while hops refuse before
    /// anything is funded. Returns once paid or failed; a payment that
    /// failed after funding is `Pending`, and its end comes through
    /// `on_payment_update`.
    pub async fn pay(
        &self,
        invoice: String,
        from: String,
        max_routes: Option<u32>,
    ) -> Result<PaymentReport, CassisError> {
        let invoice = wallet_api::parse_invoice(&invoice).map_err(CassisError::invalid)?;
        let from = parse_network(&from)?;
        let node = self.running().await?;
        let payment = node.pay_retrying(
            &invoice,
            &from,
            &self.inner.relays,
            max_routes.map_or(DEFAULT_MAX_ROUTES, |n| n as usize),
        );
        self.inner.report_payment(&invoice, &from, payment).await
    }

    /// [`Cassis::pay`] over one route only: `route` is the
    /// [`RouteChoice::json`] the user picked from `find_routes`, for the
    /// same `invoice` and `from`.
    pub async fn pay_with_route(
        &self,
        invoice: String,
        from: String,
        route: String,
    ) -> Result<PaymentReport, CassisError> {
        let invoice = wallet_api::parse_invoice(&invoice).map_err(CassisError::invalid)?;
        let from = parse_network(&from)?;
        let hops = serde_json::from_str(&route)
            .map_err(|e| CassisError::invalid(format!("invalid route: {e}")))?;
        let route = PayRoute::over(hops, &invoice, &from).map_err(CassisError::invalid)?;
        let node = self.running().await?;
        let payment = node.pay_with_route(&invoice, &from, &self.inner.relays, &route);
        self.inner.report_payment(&invoice, &from, payment).await
    }

    /// Claim what payees claimed, refund what expired, and claim what a
    /// gateway took, now, instead of at the next round in the background.
    pub async fn sync(&self) -> Result<(), CassisError> {
        let node = self.running().await?;
        node.settle_once().await;
        gateway::redeem(&self.inner, &node, true).await
    }

    /// Be paid through a gateway while the host is closed or suspended, in
    /// place of the one before: it takes the payments and locks each one
    /// to the host, and the preimage servers check that it did before it
    /// can keep the payer's money. Covers every network with a wallet but
    /// those that need the payee online (`lightning`, `licash`, `spark`).
    ///
    /// `max_offline_secs`: how long the host may stay closed before a
    /// payment may go back; 30 days when `None`, less if the gateway
    /// allows less.
    pub async fn register_gateway(
        &self,
        providers: GatewayProviders,
        max_offline_secs: Option<u64>,
        profile: Option<GatewayProfile>,
    ) -> Result<GatewayAccount, CassisError> {
        let node = self.running().await?;
        gateway::register(&self.inner, &node, providers, max_offline_secs, profile).await
    }

    /// Stop being paid through the gateway. What it took already is still
    /// claimed. Fails, and stays registered, if the gateway or a preimage
    /// server could not be told, unless `force`.
    pub async fn leave_gateway(&self, force: bool) -> Result<(), CassisError> {
        gateway::leave(&self.inner, &self.running().await?, force).await
    }

    /// The registration with a gateway, if there is one.
    pub fn gateway_account(&self) -> Result<Option<GatewayAccount>, CassisError> {
        gateway::account(&self.inner.db)
    }

    /// Ask the gateway whether it can take a payment now: worth doing
    /// before showing its link.
    pub async fn check_gateway(&self) -> Result<GatewayStatus, CassisError> {
        gateway::check(&self.inner, &self.running().await?).await
    }

    /// The `cop://` link payers open to pay through the gateway, any
    /// number of times.
    pub fn gateway_link(&self, link: GatewayLink) -> Result<String, CassisError> {
        gateway::payment_link(&self.inner.db, link)
    }

    /// [`Cassis::create_invoice`], paid to the gateway: the host may be
    /// closed when it is.
    pub async fn create_gateway_invoice(
        &self,
        request: InvoiceRequest,
    ) -> Result<InvoiceSummary, CassisError> {
        gateway::create_invoice(&self.inner, &self.running().await?, request).await
    }

    /// Money that moved in and out, and outgoing payments still
    /// pending, newest first.
    pub fn payments(&self) -> Result<Vec<PaymentRecord>, CassisError> {
        let db = &self.inner.db;
        let mut records: Vec<PaymentRecord> = db
            .transactions()
            .all()
            .map_err(CassisError::storage)?
            .into_iter()
            .map(|transaction| PaymentRecord {
                payment_hash: hex(&transaction.payment_hash.0),
                direction: match transaction.direction {
                    db::Direction::Incoming => Direction::Incoming,
                    db::Direction::Outgoing => Direction::Outgoing,
                },
                amount_msat: transaction.amount_msat,
                network: transaction.network,
                at: transaction.at,
                status: PaymentStatus::Succeeded {
                    preimage: hex(&transaction.preimage),
                },
            })
            .collect();
        for payment in db.pending_payments().all().map_err(CassisError::storage)? {
            records.push(PaymentRecord {
                payment_hash: hex(&payment.payment_hash.0),
                direction: Direction::Outgoing,
                amount_msat: payment.htlc.amount_msat,
                network: payment.network,
                at: payment.created_at,
                status: PaymentStatus::Pending,
            });
        }
        records.sort_by_key(|record| std::cmp::Reverse(record.at));
        Ok(records)
    }

    /// The invoices issued, newest first.
    pub fn invoices(&self) -> Result<Vec<InvoiceRecord>, CassisError> {
        let mut records: Vec<_> = self
            .inner
            .db
            .invoices()
            .all()
            .map_err(CassisError::storage)?
            .into_iter()
            .map(|invoice| InvoiceRecord {
                payment_hash: hex(&invoice.payment_hash.0),
                amount_msat: invoice.amount_msat,
                expires_at: invoice.expires_at,
                description: invoice.description,
                networks: invoice
                    .networks
                    .iter()
                    .map(|entry| entry.target.network().to_string())
                    .collect(),
                state: match invoice.state {
                    db::InvoiceState::Waiting => InvoiceState::Waiting,
                    db::InvoiceState::Settled => InvoiceState::Settled,
                    db::InvoiceState::Expired => InvoiceState::Expired,
                },
                created_at: invoice.created_at,
                settled_at: invoice.settled_at,
            })
            .collect();
        records.sort_by_key(|record| std::cmp::Reverse(record.created_at));
        Ok(records)
    }

    /// Open the order portal at `uri` (`cop://...`, or a `bitcoin:` URI
    /// carrying one) and keep its page for the host to draw, through
    /// `listener`. `resume` names the session of an earlier flow with
    /// the same portal, to reopen it: the portal resumes it or closes
    /// with `session_not_found`. The portal sees a key of the plugin's
    /// for it alone, the same every time.
    pub async fn open_order(
        &self,
        uri: String,
        resume: Option<String>,
        listener: Arc<dyn OrderListener>,
    ) -> Result<Arc<OrderSession>, CassisError> {
        let uri = CopUri::parse_any(&uri).map_err(CassisError::invalid)?;
        let node = self.running().await?;
        let server = PublicKey::from_str(&uri.endpoint).map_err(CassisError::invalid)?;
        let transport = node
            .peer_endpoint(&server)
            .await
            .map_err(CassisError::network)?;
        let view = Arc::new(View::new(listener, uri.payee()));
        let flow = OrderFlow::open(transport.endpoint(), uri, resume, view.clone())
            .await
            .map_err(CassisError::network)?;
        Ok(Arc::new(OrderSession::new(
            flow,
            view,
            self.inner.clone(),
            node,
        )))
    }

    /// Serve an order portal of the host's own (a payment link, a
    /// shop) on the plugin's endpoint, with `listener` answering every
    /// flow. Replaces the one served before; kept across `suspend`.
    pub async fn serve_portal(&self, listener: Arc<dyn PortalListener>) {
        let lifecycle = self.lifecycle.lock().await;
        if let Some(node) = &lifecycle.running {
            serve(&self.inner, node, listener.clone());
        }
        *lock(&self.portal) = Some(listener);
    }

    /// The `cop://` URI that opens the portal, with `params` (what the
    /// flows it opens get in `PortalHello::params`).
    pub async fn portal_uri(&self, params: HashMap<String, String>) -> Result<String, CassisError> {
        let node = self.running().await?;
        let transport = node.transport();
        let mut uri =
            CopUri::new(&transport.public_key().to_string()).map_err(CassisError::invalid)?;
        uri.relay = transport.home_relay().await;
        uri.params = params.into_iter().collect::<BTreeMap<_, _>>();
        Ok(uri.to_string())
    }
}

impl Cassis {
    /// The running node, or why there is none.
    async fn running(&self) -> Result<cassis_node::Node, CassisError> {
        let lifecycle = self.lifecycle.lock().await;
        if lifecycle.closed {
            return Err(CassisError::state("cassis was shut down"));
        }
        lifecycle
            .running
            .clone()
            .ok_or_else(|| CassisError::state("cassis is not running: start or resume it"))
    }
}

/// Serve the portal `listener` answers on `node`'s endpoint.
fn serve(inner: &Arc<Inner>, node: &cassis_node::Node, listener: Arc<dyn PortalListener>) {
    let portal = Portal::new(listener, inner.clone(), node.clone());
    cassis_cop::serve_portal(node.transport(), Arc::new(portal));
}

/// Make `dir` the data directory of `keys`, refusing one of others.
fn claim_dir(dir: &Path, keys: &NodeKeys) -> Result<(), CassisError> {
    std::fs::create_dir_all(dir)
        .map_err(|e| CassisError::storage(format!("create {}: {e}", dir.display())))?;
    let path = dir.join(IDENTITY_FILE);
    let identity = keys.node.pubkey().to_hex();
    match std::fs::read_to_string(&path) {
        Ok(existing) if existing.trim() == identity => Ok(()),
        Ok(_) => Err(CassisError::invalid(
            "the data directory belongs to another seed phrase",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::write(&path, format!("{identity}\n"))
                .map_err(|e| CassisError::storage(format!("write {}: {e}", path.display())))
        }
        Err(error) => Err(CassisError::storage(format!(
            "read {}: {error}",
            path.display()
        ))),
    }
}

/// The relays for test money, for hosts on test networks.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn test_nostr_relays() -> Vec<String> {
    TEST_NOSTR_RELAYS.iter().map(|r| r.to_string()).collect()
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}
