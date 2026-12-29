//! Payer -> gateway -> offline payee, with a preimage server, over real
//! iroh endpoints and an in-memory mock chain every party shares: the
//! payee issues an invoice through the gateway (or lets the gateway
//! issue one alone) and goes offline, the payer pays the gateway, the
//! gateway pays the payee on and the preimage server releases the
//! preimage, and the payee comes back to redeem.
//!
//! Needs internet access (iroh relays), so it is ignored by default:
//! `cargo test -p cassis-gateway --test e2e -- --ignored`

use async_trait::async_trait;
use cassis_admin::networks::{Daemon, NetworkConfig, Networks, Opened, Opener, Status};
use cassis_admin::{App, Args, ConfigFile, Refresh};
use cassis_cop::{CopUri, OrderFlow, OrderView, Page, PaymentOffer, Value};
use cassis_core::keys::{NodeKeys, generate_mnemonic};
use cassis_core::offline::{
    DEFAULT_MIN_FINAL_TIMEOUT_SECS, GatewayMetadata, GatewayTerms,
    PayeeGatewayReceiveAuthorization, PreimageGroup, endpoint_public_key,
};
use cassis_core::protocol::{Invoice, InvoiceReceiver, Metadata};
use cassis_core::receive::{
    GatewayRequest, GatewayResponse, GatewayService, PayeeProfile, PreimageRelease,
    PreimageRequest, PreimageResponse, PreimageService, ReceivedPayment,
};
use cassis_core::transport::{PeerAddr, Transport};
use cassis_core::{
    Bytes32, Htlc, HtlcDescriptor, InvoiceTarget, Network, NetworkError, NetworkId, OutgoingState,
    XOnlyPubKey, unix_now,
};
use cassis_gateway::admin::GatewayAdmin;
use cassis_gateway::config as gateway_config;
use cassis_gateway::{Gateway, GatewayConfig, GatewayPolicy};
use cassis_node::db::{Db as WalletDb, DelegationLinkKind, InvoiceHash, InvoiceState};
use cassis_node::node::{
    ConfigLink, FixedProviders, OfflineEndpoints, RedeemReport, authorize_gateway,
    create_gateway_invoice, redeem_offline_payments, revoke_delegation,
};
use cassis_node::{DEFAULT_SETTLE_INTERVAL, Node, NodeConfig, open_db};
use cassis_plugin::{
    Cassis, CassisConfig, CassisError, CassisListener, FundRequest, GatewayLink, GatewayProviders,
    HtlcInfo, HtlcWallet, InMemoryBackend, IncomingPayment, InvoiceRequest, OutgoingStatus,
    PaymentUpdate,
};
use cassis_preimage_server::admin::PreimageAdmin;
use cassis_preimage_server::config as server_config;
use cassis_preimage_server::{Db, PreimageServer, ServerConfig, Stats};
use futures::future::BoxFuture;
use hyperb_cassis_wallet::{Host, WalletAdmin};
use hypereffect::json;
use hypereffect::vtree::text;
use iroh_base::PublicKey;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tracing::Span;

const NETWORK: &str = "cashu::mock.chain";

#[derive(Clone, Debug, PartialEq)]
enum LockState {
    Locked,
    Claimed(Bytes32),
    Refunded,
}

#[derive(Clone)]
struct Lock {
    payment_hash: Bytes32,
    amount_msat: u64,
    expiry: u64,
    target: XOnlyPubKey,
    state: LockState,
}

/// One mock chain shared by every party on it.
#[derive(Clone, Default)]
struct Ledger(Arc<Mutex<HashMap<String, Lock>>>);

impl Ledger {
    fn locks(&self) -> Vec<Lock> {
        self.0.lock().unwrap().values().cloned().collect()
    }
}

struct MockNetwork {
    key: XOnlyPubKey,
    ledger: Ledger,
}

impl MockNetwork {
    fn new(key: u8, ledger: &Ledger) -> Arc<Self> {
        Arc::new(Self {
            key: ritualistic::SecretKey::from_bytes([key; 32])
                .unwrap()
                .pubkey(),
            ledger: ledger.clone(),
        })
    }

    fn lock_id(htlc: &Htlc) -> Result<String, NetworkError> {
        match &htlc.descriptor {
            HtlcDescriptor::Cashu { proofs_b64, .. } if proofs_b64.len() == 1 => {
                Ok(proofs_b64[0].clone())
            }
            _ => Err(NetworkError::invalid("not a mock HTLC")),
        }
    }
}

#[async_trait]
impl Network for MockNetwork {
    fn id(&self) -> NetworkId {
        NetworkId(NETWORK.into())
    }

    fn incoming_delta_secs(&self) -> u64 {
        5
    }

    async fn receive_target(
        &self,
        _: Bytes32,
        _: u64,
        _: u64,
    ) -> Result<InvoiceTarget, NetworkError> {
        Ok(InvoiceTarget::Cashu {
            network: self.id(),
            target: self.key,
        })
    }

    async fn cancel_receive(&self, _: Bytes32) -> Result<(), NetworkError> {
        Ok(())
    }

    async fn verify_incoming_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        if !htlc
            .descriptor
            .pays(&self.receive_target(htlc.payment_hash, 0, 0).await?)
        {
            return Err(NetworkError::invalid("HTLC is not addressed to this node"));
        }
        self.verify_htlc(htlc).await
    }

    async fn verify_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        let ledger = self.ledger.0.lock().unwrap();
        let lock = ledger
            .get(&Self::lock_id(htlc)?)
            .ok_or_else(|| NetworkError::invalid("no such lock"))?;
        let paid: InvoiceTarget = InvoiceTarget::Cashu {
            network: self.id(),
            target: lock.target,
        };
        let ok = htlc.descriptor.pays(&paid)
            && lock.payment_hash == htlc.payment_hash
            && lock.amount_msat >= htlc.amount_msat
            && lock.expiry >= htlc.expiry
            && lock.state == LockState::Locked;
        ok.then_some(())
            .ok_or_else(|| NetworkError::invalid("lock does not match"))
    }

    async fn claim_incoming_htlc(
        &self,
        htlc: &Htlc,
        preimage: Bytes32,
    ) -> Result<(), NetworkError> {
        let mut ledger = self.ledger.0.lock().unwrap();
        let lock = ledger.get_mut(&Self::lock_id(htlc)?).unwrap();
        assert!(lock.payment_hash.matches_preimage(&preimage));
        assert_eq!(lock.target, self.key);
        lock.state = LockState::Claimed(preimage);
        Ok(())
    }

    async fn create_outgoing_htlc(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
        target: &InvoiceTarget,
    ) -> Result<HtlcDescriptor, NetworkError> {
        let InvoiceTarget::Cashu { target: key, .. } = target else {
            return Err(NetworkError::invalid(
                "mock HTLCs are locked to an x-only key",
            ));
        };
        let id = Bytes32::random().to_string();
        self.ledger.0.lock().unwrap().insert(
            id.clone(),
            Lock {
                payment_hash,
                amount_msat,
                expiry,
                target: *key,
                state: LockState::Locked,
            },
        );
        Ok(HtlcDescriptor::Cashu {
            proofs_b64: vec![id],
            target: *key,
        })
    }

    async fn check_outgoing_htlc(&self, htlc: &Htlc) -> Result<OutgoingState, NetworkError> {
        let ledger = self.ledger.0.lock().unwrap();
        Ok(match ledger[&Self::lock_id(htlc)?].state {
            LockState::Locked => OutgoingState::Pending,
            LockState::Claimed(preimage) => OutgoingState::Claimed(preimage),
            LockState::Refunded => OutgoingState::Refunded,
        })
    }

    async fn refund_outgoing_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        let mut ledger = self.ledger.0.lock().unwrap();
        ledger.get_mut(&Self::lock_id(htlc)?).unwrap().state = LockState::Refunded;
        Ok(())
    }

    async fn can_send(&self, _: u64) -> Result<(), NetworkError> {
        Ok(())
    }

    async fn can_receive(&self, _: u64) -> Result<(), NetworkError> {
        Ok(())
    }
}

/// Opens the gateway's side of the mock chain.
struct MockOpener(Ledger);

impl Opener<NetworkConfig> for MockOpener {
    fn open<'a>(
        &'a self,
        _: &'a NetworkId,
        _: &'a NetworkConfig,
    ) -> BoxFuture<'a, Result<Opened, String>> {
        Box::pin(async move {
            let network: Arc<dyn Network> = MockNetwork::new(8, &self.0);
            Ok(Opened { network })
        })
    }
}

/// The gateway as what keeps its networks: its wallets do it the way
/// [`Networks`] does, which opens the mock chain.
struct AsDaemon(Gateway);

impl Daemon for AsDaemon {
    fn in_flight(&self, id: &NetworkId) -> usize {
        Host::in_flight(&self.0, id)
    }

    fn add_network(&self, network: Arc<dyn Network>) {
        self.0.opened(network);
    }

    fn remove_network(&self, id: &NetworkId) {
        self.0.closed(id);
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cassis-gateway-{name}-{}",
        Bytes32::random().short()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Payee {
    keys: NodeKeys,
    db: Arc<WalletDb>,
    network: Arc<dyn Network>,
    /// Client endpoint with the payee's identity, its iroh key.
    transport: Transport,
}

impl Payee {
    async fn new(key: u8, ledger: &Ledger) -> Self {
        let keys = NodeKeys::from_mnemonic(&generate_mnemonic()).unwrap();
        let transport = Transport::bind_client(keys.iroh).await.unwrap();
        Self {
            keys,
            db: open_db(&temp_dir("payee")).unwrap(),
            network: MockNetwork::new(key, ledger),
            transport,
        }
    }

    fn key(&self) -> PublicKey {
        endpoint_public_key(&self.keys.iroh)
    }

    async fn invoice(
        &self,
        endpoints: &OfflineEndpoints,
        amount_msat: u64,
        min_final_timeout_secs: u64,
    ) -> Result<Invoice, String> {
        create_gateway_invoice(
            &self.db,
            &self.keys,
            &self.transport,
            endpoints.clone(),
            std::slice::from_ref(&self.network),
            amount_msat,
            unix_now() + 600,
            Some("coffee".into()),
            Some(metadata("order 42")),
            min_final_timeout_secs,
        )
        .await
    }

    async fn redeem(&self, servers: &PreimageGroup) -> RedeemReport {
        redeem_offline_payments(
            &self.db,
            &self.keys,
            &self.transport,
            &servers.servers,
            std::slice::from_ref(&self.network),
            0,
        )
        .await
        .unwrap()
    }
}

fn gateway_db(name: &str) -> Arc<cassis_gateway::db::Db> {
    Arc::new(cassis_gateway::db::Db::open(temp_dir(name).join("gateway.redb")).unwrap())
}

/// What a gateway's invoice carries in its metadata, opened.
fn carried(invoice: &Invoice, secret: &[u8; 32]) -> (GatewayMetadata, GatewayTerms) {
    let metadata = GatewayMetadata::from_metadata(invoice.body.metadata.as_ref().unwrap()).unwrap();
    let terms = metadata.open(secret, &invoice.body.payment_hash).unwrap();
    (metadata, terms)
}

fn metadata(text: &str) -> Metadata {
    Metadata::new(text.as_bytes().to_vec()).unwrap()
}

async fn ask_gateway(
    transport: &Transport,
    peer: &PeerAddr,
    request: GatewayRequest,
) -> GatewayResponse {
    transport
        .call::<GatewayService>(peer, &request)
        .await
        .unwrap()
}

async fn ask_server(
    transport: &Transport,
    peer: &PeerAddr,
    request: PreimageRequest,
) -> PreimageResponse {
    transport
        .call::<PreimageService>(peer, &request)
        .await
        .unwrap()
}

struct Setup {
    ledger: Ledger,
    server: PreimageServer,
    gateway: Gateway,
    gateway_secret: [u8; 32],
    endpoints: OfflineEndpoints,
    payer: Node,
}

async fn setup() -> Setup {
    let ledger = Ledger::default();
    let server_keys = NodeKeys::from_mnemonic(&generate_mnemonic()).unwrap();
    let server = PreimageServer::start(ServerConfig {
        endpoint_secret: server_keys.iroh,
        preimage_secret: server_keys.preimage_server_secret(),
        db: Arc::new(Db::open(temp_dir("server").join("releases.redb")).unwrap()),
        networks: vec![MockNetwork::new(9, &ledger)],
        span: Span::none(),
    })
    .await
    .unwrap();
    let gateway_keys = NodeKeys::from_mnemonic(&generate_mnemonic()).unwrap();
    let gateway_secret = gateway_keys.iroh;
    let gateway = Gateway::start(GatewayConfig {
        endpoint_secret: gateway_secret,
        db: gateway_db("gateway"),
        networks: vec![MockNetwork::new(8, &ledger)],
        policy: GatewayPolicy {
            forward_slack_secs: 60,
            final_slack_secs: 60,
            ..GatewayPolicy::default()
        },
        span: Span::none(),
    })
    .await
    .unwrap();
    let endpoints = OfflineEndpoints {
        gateway: PeerAddr {
            id: gateway.peer_id().parse().unwrap(),
            relay: gateway.home_relay().await,
        },
        preimage_servers: PreimageGroup::single(PeerAddr {
            id: server.peer_id().parse().unwrap(),
            relay: server.home_relay().await,
        }),
    };
    let payer = Node::start(
        NodeConfig {
            keys: NodeKeys::from_mnemonic(&generate_mnemonic()).unwrap(),
            db: open_db(&temp_dir("payer")).unwrap(),
            span: Span::none(),
            serve: false,
            settle_interval: DEFAULT_SETTLE_INTERVAL,
        },
        vec![MockNetwork::new(1, &ledger)],
    )
    .await
    .unwrap();
    Setup {
        ledger,
        server,
        gateway,
        gateway_secret,
        endpoints,
        payer,
    }
}

impl Setup {
    async fn shutdown(self) {
        self.payer.shutdown().await;
        self.gateway.shutdown().await;
        self.server.shutdown().await;
    }

    fn networks(&self) -> Arc<Networks<NetworkConfig>> {
        let networks = Networks::new(MockOpener(self.ledger.clone()), Span::none(), false);
        networks.attach(Arc::new(AsDaemon(self.gateway.clone())));
        networks
    }

    /// The gateway's admin page, with wallets on no network: the mock
    /// chain is not one they open.
    async fn gateway_admin(&self) -> Arc<GatewayAdmin> {
        let dir = temp_dir("gateway-wallets");
        let file = hyperb_cassis_wallet::ConfigFile::new(dir.join("config.toml"), "networks");
        let (wallets, _) = WalletAdmin::open(file, dir, Span::none()).await.unwrap();
        let template = format!(
            "mnemonic = \"{}\"\n[networks.\"{NETWORK}\"]\n",
            generate_mnemonic()
        );
        let file = ConfigFile::<gateway_config::Config>::load_or_create(
            &temp_dir("gateway-admin"),
            &template,
        );
        GatewayAdmin::new(self.gateway.clone(), file.unwrap(), wallets, None)
    }

    /// The tabs of the admin pages of the gateway and the server.
    async fn pages(&self) -> (String, String) {
        let gateway = self.gateway_admin().await;
        let file = ConfigFile::load_or_create(&temp_dir("server-admin"), server_config::TEMPLATE);
        let server = PreimageAdmin::new(
            self.server.clone(),
            file.unwrap(),
            self.networks(),
            None,
            Refresh::default(),
        );
        (
            format!("{:?}", gateway.tabs(text("access"))),
            format!("{:?}", server.tabs(text("access"))),
        )
    }

    /// The locks paying `hash`: the payer's to the gateway, and the
    /// gateway's to `payee`.
    fn locks(&self, hash: Bytes32, payee: u8) -> (Lock, Lock) {
        let payee = MockNetwork::new(payee, &self.ledger).key;
        let locks: Vec<Lock> = self
            .ledger
            .locks()
            .into_iter()
            .filter(|lock| lock.payment_hash == hash)
            .collect();
        assert_eq!(locks.len(), 2, "one lock to the gateway, one to the payee");
        let (to_payee, to_gateway): (Vec<Lock>, Vec<Lock>) =
            locks.into_iter().partition(|lock| lock.target == payee);
        (to_gateway[0].clone(), to_payee[0].clone())
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs internet access for iroh relays"]
async fn payee_offline_behind_a_gateway() {
    let setup = setup().await;
    let network = NetworkId(NETWORK.into());

    // The payee has the gateway issue an invoice and goes offline.
    let payee = Payee::new(2, &setup.ledger).await;
    let invoice = payee
        .invoice(&setup.endpoints, 50_000, DEFAULT_MIN_FINAL_TIMEOUT_SECS)
        .await
        .unwrap();
    invoice.verify().unwrap();
    assert!(matches!(invoice.receiver, InvoiceReceiver::Gateway(_)));
    assert_eq!(*invoice.receiver.payee(), payee.key());
    // The gateway carries the invoice's terms in its metadata, signed,
    // around the payee's.
    let (carried, terms) = carried(&invoice, &setup.gateway_secret);
    carried.verify(&setup.gateway.key()).unwrap();
    assert_eq!(terms.payee_metadata, Some(metadata("order 42")));
    assert_eq!(terms.payment_hash, invoice.body.payment_hash);
    assert_eq!(
        invoice.receiver.gateway().copied(),
        Some(setup.gateway.key())
    );
    assert_eq!(
        invoice.receiver.iroh_peer_id().to_string(),
        setup.gateway.peer_id()
    );

    let preimage = setup
        .payer
        .pay(&invoice, &network, &[], &Default::default())
        .await
        .and_then(|report| report.into_result())
        .unwrap();
    assert!(invoice.body.payment_hash.matches_preimage(&preimage));

    // The payer's HTLC runs as for any payee and the gateway claimed it;
    // the gateway's own to the payee runs a week, still unclaimed.
    let (to_gateway, to_payee) = setup.locks(invoice.body.payment_hash, 2);
    assert_eq!(to_gateway.state, LockState::Claimed(preimage));
    assert!(to_gateway.expiry < unix_now() + 3600);
    assert_eq!(to_payee.state, LockState::Locked);
    assert!(to_payee.expiry >= unix_now() + DEFAULT_MIN_FINAL_TIMEOUT_SECS);
    assert!(to_payee.amount_msat >= 50_000);

    // Paying again gets the same preimage without new HTLCs.
    assert_eq!(
        setup
            .payer
            .pay(&invoice, &network, &[], &Default::default())
            .await
            .and_then(|report| report.into_result())
            .unwrap(),
        preimage
    );
    setup.locks(invoice.body.payment_hash, 2);

    // The payee comes back and redeems, once.
    let report = payee.redeem(&setup.endpoints.preimage_servers).await;
    assert_eq!(
        report.claimed,
        vec![(
            invoice.body.payment_hash,
            network.clone(),
            to_payee.amount_msat
        )]
    );
    assert_eq!(
        report.metadata,
        vec![(invoice.body.payment_hash, metadata("order 42"))]
    );
    assert!(report.pending.is_empty() && report.failed.is_empty());
    assert_eq!(
        setup.locks(invoice.body.payment_hash, 2).1.state,
        LockState::Claimed(preimage)
    );
    let record = payee
        .db
        .invoices()
        .get(InvoiceHash(invoice.body.payment_hash.0))
        .unwrap()
        .unwrap();
    assert_eq!(record.state, InvoiceState::Settled);
    let again = payee.redeem(&setup.endpoints.preimage_servers).await;
    assert!(again.claimed.is_empty() && again.failed.is_empty());

    // The gateway refuses to lock its funds longer than it wants to.
    let error = payee
        .invoice(&setup.endpoints, 1_000, 60 * 24 * 3600)
        .await
        .unwrap_err();
    assert!(error.contains("gateway refused"), "{error}");

    // Nobody but the gateway gets preimages released, and nobody but
    // the payee sees its log.
    let intruder = Transport::bind_client([7; 32]).await.unwrap();
    let release = PreimageRequest::PreimageRelease(PreimageRelease {
        authorization: terms.authorization,
        issuances: carried.issuances,
        metadata: terms.payee_metadata,
        network: network.clone(),
        htlc: Htlc {
            payment_hash: invoice.body.payment_hash,
            amount_msat: to_payee.amount_msat,
            expiry: to_payee.expiry,
            descriptor: HtlcDescriptor::Cashu {
                proofs_b64: vec!["none".into()],
                target: to_payee.target,
            },
        },
    });
    let server = &setup.endpoints.preimage_servers.servers[0];
    assert!(matches!(
        ask_server(&intruder, server, release).await,
        PreimageResponse::PreimageReleased(Err(reason)) if reason.contains("only the authorized gateway")
    ));
    let PreimageResponse::PreimagePayments(Ok(payments)) = ask_server(
        &intruder,
        server,
        PreimageRequest::PreimagePayments { since: 0 },
    )
    .await
    else {
        panic!("expected a payment log");
    };
    assert!(payments.is_empty());
    let PreimageResponse::PreimagePayments(Ok(payments)) = ask_server(
        &payee.transport,
        server,
        PreimageRequest::PreimagePayments { since: 0 },
    )
    .await
    else {
        panic!("expected a payment log");
    };
    assert!(matches!(
        payments.as_slice(),
        [ReceivedPayment::Received { payment_hash, .. }] if *payment_hash == invoice.body.payment_hash
    ));

    intruder.close().await;
    payee.transport.close().await;
    setup.shutdown().await;
}

struct Asker(tokio::sync::mpsc::UnboundedSender<Result<Value, String>>);

impl OrderView for Asker {
    fn on_page(&self, _: Page) {}

    fn on_payment_request(&self, invoice: Value) {
        let _ = self.0.send(Ok(invoice));
    }

    fn on_payment_offer(&self, _: PaymentOffer) {}

    fn on_closed(&self, reason: Option<String>) {
        let _ = self.0.send(Err(reason.unwrap_or_default()));
    }
}

/// The invoice the portal at `uri` sends, or why it closed.
async fn ask_portal(transport: &Transport, uri: CopUri) -> Result<Invoice, String> {
    let (sender, mut answers) = tokio::sync::mpsc::unbounded_channel();
    let _flow = OrderFlow::open(transport.endpoint(), uri, None, Arc::new(Asker(sender))).await?;
    let invoice = answers.recv().await.unwrap()?;
    Ok(serde_json::from_value(invoice).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs internet access for iroh relays"]
async fn gateway_issues_invoices_for_an_offline_payee() {
    let setup = setup().await;
    let network = NetworkId(NETWORK.into());
    let payee = Payee::new(3, &setup.ledger).await;
    let now = unix_now();
    let providers = FixedProviders {
        endpoints: setup.endpoints.clone(),
        gateway_link: Some(ConfigLink::parse("https://gateway.example/setup?token=t").unwrap()),
        preimage_servers_link: Some(ConfigLink::parse("cop://servers#payee=p").unwrap()),
    };
    let authorized = authorize_gateway(
        &payee.db,
        &payee.keys,
        &payee.transport,
        &providers,
        std::slice::from_ref(&payee.network),
        now,
        now + 24 * 3600,
        1_000,
        100_000,
        DEFAULT_MIN_FINAL_TIMEOUT_SECS,
        Some("tip".into()),
        Some(PayeeProfile {
            name: Some("Ana".into()),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    let portal = authorized.portal.as_ref().unwrap().as_str().to_string();
    // The providers' links are kept with the delegation; this gateway
    // hands out no management link.
    let delegation = payee.db.full_delegations().all().unwrap().remove(0);
    assert_eq!(
        delegation
            .links
            .iter()
            .map(|link| (link.kind, link.url.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (
                DelegationLinkKind::Gateway,
                "https://gateway.example/setup?token=t"
            ),
            (DelegationLinkKind::PreimageServers, "cop://servers#payee=p"),
            (DelegationLinkKind::Portal, portal.as_str()),
        ]
    );
    assert_eq!(authorized.links.len(), 2);

    // Anyone opens the payee's portal for an invoice paying it, while
    // it stays offline.
    let asker = Transport::bind_client([9; 32]).await.unwrap();
    let ask = |amount_msat: u64| {
        let mut uri = CopUri::parse(&portal).unwrap();
        uri.params
            .insert("amount_msat".into(), amount_msat.to_string());
        uri
    };
    let invoice = ask_portal(&asker, ask(20_000)).await.unwrap();
    invoice.verify().unwrap();
    assert!(matches!(invoice.receiver, InvoiceReceiver::Delegated(_)));
    assert_eq!(*invoice.receiver.payee(), payee.key());
    assert_eq!(invoice.body.description.as_deref(), Some("tip"));

    // Outside the authorized amounts, or for a payee that authorized
    // nothing, there is none.
    assert!(ask_portal(&asker, ask(200_000)).await.is_err());
    let mut stranger = ask(20_000);
    let key = endpoint_public_key(&[5; 32]).to_string();
    stranger.params.insert("payee".into(), key);
    assert!(ask_portal(&asker, stranger).await.is_err());
    // The payee pinned what its invoices say: another description is
    // refused.
    let mut misdescribed = ask(20_000);
    misdescribed
        .params
        .insert("description".into(), "tea".into());
    assert!(ask_portal(&asker, misdescribed).await.is_err());
    // Anyone sees the payee's public terms.
    match ask_gateway(
        &asker,
        &setup.endpoints.gateway,
        GatewayRequest::GatewayPayee { payee: payee.key() },
    )
    .await
    {
        GatewayResponse::GatewayPayee(Ok(known)) => {
            assert!(known.accepting);
            assert_eq!(known.authorizations.len(), 1);
            assert_eq!(known.authorizations[0].max_amount_msat, 100_000);
            assert_eq!(known.profile.unwrap().name.as_deref(), Some("Ana"));
            let known = CopUri::parse(&known.portal.unwrap()).unwrap();
            assert_eq!(known.payee(), Some(payee.key()));
        }
        other => panic!("expected the payee, got {other:?}"),
    }

    let preimage = setup
        .payer
        .pay(&invoice, &network, &[], &Default::default())
        .await
        .and_then(|report| report.into_result())
        .unwrap();
    assert!(invoice.body.payment_hash.matches_preimage(&preimage));
    let (to_gateway, to_payee) = setup.locks(invoice.body.payment_hash, 3);
    assert_eq!(to_gateway.state, LockState::Claimed(preimage));
    assert_eq!(to_payee.state, LockState::Locked);
    assert!(to_payee.expiry >= unix_now() + DEFAULT_MIN_FINAL_TIMEOUT_SECS);

    let report = payee.redeem(&setup.endpoints.preimage_servers).await;
    assert_eq!(
        report.claimed,
        vec![(invoice.body.payment_hash, network, to_payee.amount_msat)]
    );
    assert_eq!(
        setup.locks(invoice.body.payment_hash, 3).1.state,
        LockState::Claimed(preimage)
    );

    // The admin pages show the payment, and neither gives its preimage
    // away.
    let (gateway_page, server_page) = setup.pages().await;
    for page in [&gateway_page, &server_page] {
        assert!(page.contains(&invoice.body.payment_hash.to_string()));
        assert!(page.contains(&payee.key().to_string()));
        assert!(page.contains("20 sat"), "{page}");
        assert!(!page.contains(&preimage.to_string()));
    }
    assert!(gateway_page.contains("1 settled"), "{gateway_page}");
    assert!(
        gateway_page.contains("payee claimed") || gateway_page.contains("waiting for the payee")
    );
    assert_eq!(
        setup.server.stats(),
        Stats {
            issued: 1,
            released: 1,
            refused: 0
        }
    );

    // The gateway reports the HTLC it funded to the payee, to the payee
    // alone.
    let htlcs = GatewayRequest::GatewayHtlcs { since: 0 };
    match ask_gateway(&payee.transport, &setup.endpoints.gateway, htlcs.clone()).await {
        GatewayResponse::GatewayHtlcs(Ok(htlcs)) => {
            assert_eq!(htlcs.len(), 1);
            assert_eq!(htlcs[0].payment_hash, invoice.body.payment_hash);
        }
        other => panic!("expected the HTLCs, got {other:?}"),
    }
    assert!(matches!(
        ask_gateway(&asker, &setup.endpoints.gateway, htlcs).await,
        GatewayResponse::GatewayHtlcs(Ok(htlcs)) if htlcs.is_empty()
    ));

    // A revoked authorization gives no more invoices: the preimage
    // server issues no more hashes under it, whatever the gateway does,
    // and the gateway forgets it.
    let delegations = setup.gateway.delegations().unwrap();
    assert_eq!(delegations.len(), 1);
    let id = PayeeGatewayReceiveAuthorization::try_from(&delegations[0].authorization)
        .unwrap()
        .id()
        .unwrap();
    revoke_delegation(&payee.keys, &payee.transport, &delegation)
        .await
        .unwrap();
    assert_eq!(Bytes32(delegation.authorization_id.0), id);
    assert!(setup.gateway.delegations().unwrap().is_empty());
    assert!(ask_portal(&asker, ask(20_000)).await.is_err());
    // Registered at the gateway again, it still gets no hash.
    let register = GatewayRequest::GatewayAuthorize {
        authorization: authorized.authorization.clone(),
        preimage_server_addrs: setup.endpoints.preimage_servers.servers.clone(),
        profile: None,
    };
    assert!(matches!(
        ask_gateway(&payee.transport, &setup.endpoints.gateway, register).await,
        GatewayResponse::GatewayAuthorized(Ok(_))
    ));
    let error = ask_portal(&asker, ask(20_000)).await.unwrap_err();
    assert!(error.contains("revoked"), "{error}");

    asker.close().await;
    payee.transport.close().await;
    setup.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs internet access for iroh relays"]
async fn networks_and_terms_change_while_running() {
    let setup = setup().await;
    let network = NetworkId(NETWORK.into());
    let payee = Payee::new(2, &setup.ledger).await;
    let networks = setup.networks();
    let wanted = BTreeMap::from([(NETWORK.to_string(), NetworkConfig::default())]);
    let none = BTreeMap::new();
    let timeout = DEFAULT_MIN_FINAL_TIMEOUT_SECS;

    // A network removed takes effect at once, and comes back.
    assert!(networks.sync(&wanted, None, &|| {}).await);
    assert!(networks.sync(&none, None, &|| {}).await);
    assert!(setup.gateway.network_ids().is_empty());
    let error = payee.invoice(&setup.endpoints, 50_000, timeout).await;
    assert!(error.is_err());
    assert!(networks.sync(&wanted, None, &|| {}).await);
    assert_eq!(setup.gateway.network_ids(), [network.clone()]);

    // Terms apply to what comes next, through the file, which refuses
    // nonsense.
    let admin = setup.gateway_admin().await;
    let set = |payload: hypereffect::Value| {
        admin
            .clone()
            .act("terms.set", &Args(payload.as_object().unwrap().clone()))
    };
    assert!(set(json!({"forward_slack_secs": 0})).is_err());
    set(json!({"max_final_timeout_secs": 60})).unwrap();
    assert_eq!(setup.gateway.policy().max_final_timeout_secs, 60);
    let error = payee.invoice(&setup.endpoints, 50_000, timeout).await;
    assert!(error.unwrap_err().contains("gateway refused"));
    // Back to the default, and the slacks of this setup.
    set(json!({"max_final_timeout_secs": "", "forward_slack_secs": 60, "final_slack_secs": 60}))
        .unwrap();

    // A network paying a payee who has not claimed yet stays open, for
    // the refund, until the payee does.
    let invoice = payee
        .invoice(&setup.endpoints, 50_000, timeout)
        .await
        .unwrap();
    setup
        .payer
        .pay(&invoice, &network, &[], &Default::default())
        .await
        .and_then(|report| report.into_result())
        .unwrap();
    assert_eq!(setup.gateway.in_flight(&network), 1);
    assert!(!networks.sync(&none, None, &|| {}).await);
    assert_eq!(setup.gateway.network_ids(), [network.clone()]);
    assert_eq!(networks.slots()[NETWORK].status, Status::Waiting(1));
    let report = payee.redeem(&setup.endpoints.preimage_servers).await;
    assert_eq!(report.claimed.len(), 1);
    setup.gateway.settle_once().await;
    assert_eq!(setup.gateway.in_flight(&network), 0);
    assert!(networks.sync(&none, None, &|| {}).await);
    assert!(setup.gateway.network_ids().is_empty());

    // A forward whose network is not open waits for it instead of giving
    // up on the money: here, one claiming as a gateway starts on nothing.
    let db = gateway_db("resumed");
    let mut htlc = setup.gateway.payee_htlcs().unwrap().remove(0);
    assert!(htlc.settled && htlc.preimage.is_some());
    htlc.settled = false;
    db.payee_htlcs().insert(&htlc).unwrap();
    let resumed = Gateway::start(GatewayConfig {
        endpoint_secret: [33; 32],
        db,
        networks: Vec::new(),
        policy: GatewayPolicy::default(),
        span: Span::none(),
    })
    .await
    .unwrap();
    let settled = || resumed.payee_htlcs().unwrap().remove(0).settled;
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(!settled());
    resumed.add_network(MockNetwork::new(8, &setup.ledger));
    for _ in 0..100 {
        if settled() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(settled());

    resumed.shutdown().await;
    payee.transport.close().await;
    setup.shutdown().await;
}

/// The mock chain as a host wallet of cassis-plugin.
struct HostHooks(Arc<MockNetwork>);

fn hooked(htlc: HtlcInfo) -> Htlc {
    Htlc {
        payment_hash: htlc.payment_hash.parse().unwrap(),
        amount_msat: htlc.amount_msat,
        expiry: htlc.expiry,
        descriptor: serde_json::from_str(&htlc.descriptor).unwrap(),
    }
}

fn hook_error(error: NetworkError) -> CassisError {
    CassisError::Invalid {
        message: error.to_string(),
    }
}

#[async_trait]
impl HtlcWallet for HostHooks {
    async fn receive_target(&self, _: String, _: u64, _: u64) -> Result<String, CassisError> {
        Ok(self.0.key.to_hex())
    }

    async fn cancel_receive(&self, _: String) -> Result<(), CassisError> {
        Ok(())
    }

    async fn verify_incoming(&self, htlc: HtlcInfo) -> Result<(), CassisError> {
        let verified = self.0.verify_incoming_htlc(&hooked(htlc)).await;
        verified.map_err(hook_error)
    }

    async fn claim_incoming(&self, htlc: HtlcInfo, preimage: String) -> Result<(), CassisError> {
        let preimage = preimage.parse().unwrap();
        let claimed = self.0.claim_incoming_htlc(&hooked(htlc), preimage).await;
        claimed.map_err(hook_error)
    }

    async fn fund(&self, _: FundRequest) -> Result<String, CassisError> {
        unreachable!("it only receives")
    }

    async fn check_outgoing(&self, _: HtlcInfo) -> Result<OutgoingStatus, CassisError> {
        unreachable!("it only receives")
    }

    async fn refund_outgoing(&self, _: HtlcInfo) -> Result<(), CassisError> {
        unreachable!("it only receives")
    }
}

struct Received(tokio::sync::mpsc::UnboundedSender<IncomingPayment>);

impl CassisListener for Received {
    fn on_payment_update(&self, _: PaymentUpdate) {}

    fn on_incoming(&self, payment: IncomingPayment) {
        let _ = self.0.send(payment);
    }
}

/// `peer`, as a user gives it.
fn role_uri(role: &str, peer: &PeerAddr) -> String {
    let mut uri = CopUri::new(&peer.id.to_string()).unwrap();
    uri.relay = peer.relay.clone();
    uri.to_string().replacen("cop", role, 1)
}

/// A host wallet registers through cassis-plugin, is paid while
/// suspended, by link and by invoice, and claims both when back.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs internet access"]
async fn plugin_is_paid_while_suspended() {
    let setup = setup().await;
    let network = NetworkId(NETWORK.into());
    let backend = InMemoryBackend::new();
    let host = Cassis::with_storage(&generate_mnemonic(), Vec::new(), backend).unwrap();
    let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
    host.set_listener(Arc::new(Received(sender)));
    let hooks = HostHooks(MockNetwork::new(5, &setup.ledger));
    host.add_wallet(NETWORK.into(), Arc::new(hooks), None)
        .await
        .unwrap();
    host.start().await.unwrap();
    assert!(host.gateway_account().unwrap().is_none());
    assert!(host.gateway_link(GatewayLink::default()).is_err());

    let gateway = role_uri("cassis-gateway", &setup.endpoints.gateway);
    let server = &setup.endpoints.preimage_servers.servers[0];
    let server = role_uri("cassis-preimage-server", server);
    let register = |gateway: &str, servers: &[&str]| {
        let providers = GatewayProviders {
            gateway: gateway.into(),
            preimage_servers: servers.iter().map(|server| server.to_string()).collect(),
        };
        host.register_gateway(providers, None, None)
    };
    assert!(register(&server, &[&server]).await.is_err());
    assert!(register(&gateway, &[]).await.is_err());
    assert!(register(&gateway, &[&server, &server]).await.is_err());
    let first = register(&gateway, &[&server]).await.unwrap();
    assert_eq!(first.providers.gateway, gateway);
    assert_eq!(first.providers.preimage_servers, [server.clone()]);
    assert_eq!(first.networks, [NETWORK]);
    let account = register(&gateway, &[&server]).await.unwrap();
    assert_eq!(account.portal, first.portal);
    host.check_gateway().await.unwrap();

    let link = host
        .gateway_link(GatewayLink {
            amount_msat: Some(21_000),
            description: Some("Two coffees".into()),
            ..Default::default()
        })
        .unwrap();
    let request = InvoiceRequest {
        amount_msat: 34_000,
        networks: Vec::new(),
        expires_in_secs: 600,
        description: None,
    };
    let own = host.create_gateway_invoice(request).await.unwrap();
    host.suspend().await;

    let asker = Transport::bind_client([7; 32]).await.unwrap();
    let from_link = ask_portal(&asker, CopUri::parse(&link).unwrap())
        .await
        .unwrap();
    assert_eq!(from_link.body.amount_msat, 21_000);
    assert_eq!(from_link.body.description.as_deref(), Some("Two coffees"));
    let own: Invoice = serde_json::from_str(&own.json).unwrap();
    let mut paid = Vec::new();
    for invoice in [&from_link, &own] {
        let payer = &setup.payer;
        let report = payer.pay(invoice, &network, &[], &Default::default()).await;
        report.unwrap().into_result().unwrap();
        paid.push(invoice.body.payment_hash.to_string());
    }
    assert!(received.try_recv().is_err());

    host.resume().await.unwrap();
    host.sync().await.unwrap();
    host.sync().await.unwrap();
    let mut claimed = Vec::new();
    for _ in &paid {
        let payment = received.recv().await.unwrap();
        assert_eq!(payment.network, NETWORK);
        claimed.push(payment.payment_hash);
    }
    paid.sort();
    claimed.sort();
    assert_eq!(claimed, paid);
    assert_eq!(host.payments().unwrap().len(), 2);

    host.leave_gateway(false).await.unwrap();
    assert!(host.gateway_account().unwrap().is_none());
    assert!(host.check_gateway().await.is_err());
    let link = CopUri::parse(&link).unwrap();
    assert!(ask_portal(&asker, link).await.is_err());
    host.shutdown().await;
    setup.shutdown().await;
}

/// The networks of the registration, once they are `wanted`.
async fn wait_for_networks(host: &Cassis, wanted: &[&str]) {
    let mut networks = Vec::new();
    for _ in 0..100 {
        networks = host.gateway_account().unwrap().unwrap().networks;
        networks.sort();
        if networks == wanted {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("registered for {networks:?}, not {wanted:?}");
}

/// A wallet not added after a restart stays registered with the gateway,
/// also when another is added; one removed does not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs internet access"]
async fn plugin_registration_follows_the_wallets() {
    let setup = setup().await;
    let (second, third) = ("cashu::second.chain", "cashu::third.chain");
    let config = CassisConfig {
        data_dir: temp_dir("plugin").to_str().unwrap().into(),
        mnemonic: generate_mnemonic(),
        nostr_relays: Vec::new(),
    };
    let open = |networks: &'static [&'static str]| {
        let host = Cassis::new(config.clone()).unwrap();
        let ledger = setup.ledger.clone();
        async move {
            for network in networks {
                let hooks = Arc::new(HostHooks(MockNetwork::new(5, &ledger)));
                host.add_wallet(network.to_string(), hooks, None)
                    .await
                    .unwrap();
            }
            host.start().await.unwrap();
            host
        }
    };
    let host = open(&[NETWORK, "cashu::second.chain"]).await;
    let server = &setup.endpoints.preimage_servers.servers[0];
    let providers = GatewayProviders {
        gateway: role_uri("cassis-gateway", &setup.endpoints.gateway),
        preimage_servers: vec![role_uri("cassis-preimage-server", server)],
    };
    host.register_gateway(providers, None, None).await.unwrap();
    wait_for_networks(&host, &[NETWORK, second]).await;
    host.shutdown().await;
    drop(host);

    let host = open(&[NETWORK, "cashu::third.chain"]).await;
    wait_for_networks(&host, &[NETWORK, second, third]).await;
    host.remove_wallet(second.into()).await.unwrap();
    wait_for_networks(&host, &[NETWORK, third]).await;
    host.check_gateway().await.unwrap();
    host.shutdown().await;
    setup.shutdown().await;
}
