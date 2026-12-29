//! Being paid while the host is closed, through a gateway and preimage
//! servers (`SPEC.md`, section 5): registering with them, keeping the
//! registration good, and claiming what they took.
//!
//! The registration is the newest of the node's delegations that still
//! has a portal link: one left behind loses its links, and stays only to
//! look for payments made under it.

use crate::cassis::{Inner, lock};
use crate::error::CassisError;
use crate::types::{
    GatewayAccount, GatewayLink, GatewayProfile, GatewayProviders, GatewayStatus, InvoiceRequest,
    InvoiceSummary, parse_network,
};
use async_trait::async_trait;
use cassis_cop::CopUri;
use cassis_cop::provider::{GATEWAY, PREIMAGE_SERVER, resolve, role_uri};
use cassis_core::network::{
    Htlc, HtlcDescriptor, HtlcReceiver, InvoiceTarget, Network, NetworkError, NetworkId,
    OutgoingState,
};
use cassis_core::offline::{
    GatewayDestination, ONLINE_ONLY_KINDS, PayeeGatewayReceiveAuthorization, PreimageGroup,
    endpoint_public_key,
};
use cassis_core::receive::{
    GatewayInfo, GatewayRequest, GatewayResponse, GatewayService, PayeeProfile, PreimageRequest,
    PreimageResponse, PreimageService,
};
use cassis_core::rt::timeout;
use cassis_core::transport::PeerAddr;
use cassis_core::{Bytes32, unix_now};
use cassis_node::Node;
use cassis_node::db::{Db, DelegationLinkKind, FullDelegation};
use cassis_node::node::{
    FixedProviders, OfflineEndpoints, authorize_gateway, create_gateway_invoice,
    redeem_offline_payments, revoke_delegation,
};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{debug, warn};

const CALL_TIMEOUT: Duration = Duration::from_secs(12);
const UPKEEP_INTERVAL: Duration = Duration::from_secs(30);
/// How often payments that expired are looked for too.
const EXPIRED_INTERVAL_SECS: u64 = 3600;
const DEFAULT_MAX_OFFLINE_SECS: u64 = 30 * 24 * 3600;
const YEAR: u64 = 365 * 24 * 3600;
/// The payee's clock may be ahead of the servers'.
const CLOCK_SLACK: u64 = 5 * 60;
/// One bitcoin: the most a single invoice may ask for.
const MAX_AMOUNT_MSAT: u64 = 100_000_000_000;

#[derive(Default)]
pub(crate) struct Offline {
    /// Held while the registration changes.
    changing: tokio::sync::Mutex<()>,
    /// Held while payments are claimed, with when those that expired
    /// were last looked for.
    claiming: tokio::sync::Mutex<u64>,
    /// Networks the host removed: the registration is to drop them.
    removed: Mutex<HashSet<NetworkId>>,
    /// Starts the next round of [`upkeep`] at once.
    wake: tokio::sync::Notify,
}

impl Offline {
    pub fn added(&self, network: &NetworkId) {
        lock(&self.removed).remove(network);
    }

    pub fn removed(&self, network: &NetworkId) {
        lock(&self.removed).insert(network.clone());
        self.wake.notify_one();
    }
}

/// What receives on one network, as the [`Network`] the offline flows
/// ask for.
struct Receiver(Arc<dyn HtlcReceiver>);

/// A network the registration has whose wallet the host has not added
/// yet: only good to register it again.
struct Listed {
    destination: GatewayDestination,
    min_htlc_msat: u64,
}

fn not_added() -> NetworkError {
    NetworkError::NotYet("the host has not added its wallet".into())
}

#[async_trait]
impl HtlcReceiver for Listed {
    fn network_id(&self) -> NetworkId {
        self.destination.network().clone()
    }

    fn incoming_delta_secs(&self) -> u64 {
        self.network_id().default_incoming_delta()
    }

    fn min_htlc_msat(&self) -> u64 {
        self.min_htlc_msat
    }

    async fn incoming_target(
        &self,
        _: Bytes32,
        _: u64,
        _: u64,
    ) -> Result<InvoiceTarget, NetworkError> {
        Ok(self.destination.clone().into())
    }

    async fn cancel_incoming(&self, _: Bytes32) -> Result<(), NetworkError> {
        Err(not_added())
    }

    async fn verify_incoming(&self, _: &Htlc) -> Result<(), NetworkError> {
        Err(not_added())
    }

    async fn claim_incoming(&self, _: &Htlc, _: Bytes32) -> Result<(), NetworkError> {
        Err(not_added())
    }
}

fn receives_only() -> NetworkError {
    NetworkError::invalid("this wallet only receives through a gateway")
}

#[async_trait]
impl Network for Receiver {
    fn id(&self) -> NetworkId {
        self.0.network_id()
    }

    fn min_htlc_msat(&self) -> u64 {
        self.0.min_htlc_msat()
    }

    async fn receive_target(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
    ) -> Result<InvoiceTarget, NetworkError> {
        self.0
            .incoming_target(payment_hash, amount_msat, expiry)
            .await
    }

    async fn cancel_receive(&self, payment_hash: Bytes32) -> Result<(), NetworkError> {
        self.0.cancel_incoming(payment_hash).await
    }

    /// The preimage servers checked the expiry when it was locked. It
    /// may have passed since, and the HTLC still be there to claim.
    async fn verify_incoming_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        let now = Htlc {
            expiry: htlc.expiry.min(unix_now()),
            ..htlc.clone()
        };
        self.0.verify_incoming(&now).await
    }

    async fn claim_incoming_htlc(
        &self,
        htlc: &Htlc,
        preimage: Bytes32,
    ) -> Result<(), NetworkError> {
        self.0.claim_incoming(htlc, preimage).await
    }

    async fn create_outgoing_htlc(
        &self,
        _: Bytes32,
        _: u64,
        _: u64,
        _: &InvoiceTarget,
    ) -> Result<HtlcDescriptor, NetworkError> {
        Err(receives_only())
    }

    async fn check_outgoing_htlc(&self, _: &Htlc) -> Result<OutgoingState, NetworkError> {
        Err(receives_only())
    }

    async fn refund_outgoing_htlc(&self, _: &Htlc) -> Result<(), NetworkError> {
        Err(receives_only())
    }

    async fn can_send(&self, _: u64) -> Result<(), NetworkError> {
        Err(receives_only())
    }

    async fn can_receive(&self, _: u64) -> Result<(), NetworkError> {
        Ok(())
    }
}

fn receivers(node: &Node, networks: &[NetworkId]) -> Vec<Arc<dyn Network>> {
    networks
        .iter()
        .filter_map(|id| node.receiver(id).ok())
        .map(|receiver| Arc::new(Receiver(receiver)) as Arc<dyn Network>)
        .collect()
}

/// The host's networks a gateway can pay it on while it is closed.
fn offline_networks(inner: &Inner) -> Vec<NetworkId> {
    let mut networks = inner.network_ids();
    networks.retain(|id| !ONLINE_ONLY_KINDS.contains(&id.kind()));
    networks
}

/// What to register: every wallet the host added, and the networks of
/// `old` whose wallet it neither added yet nor removed.
fn to_register(
    inner: &Inner,
    node: &Node,
    old: Option<&PayeeGatewayReceiveAuthorization>,
) -> Vec<Arc<dyn Network>> {
    let hosted = offline_networks(inner);
    let mut networks = receivers(node, &hosted);
    let Some(old) = old else {
        return networks;
    };
    let removed = lock(&inner.offline.removed);
    for destination in &old.destinations {
        let network = destination.network();
        if !hosted.contains(network) && !removed.contains(network) {
            networks.push(Arc::new(Receiver(Arc::new(Listed {
                destination: destination.clone(),
                min_htlc_msat: old.min_amount_msat,
            }))));
        }
    }
    networks
}

fn link(delegation: &FullDelegation, kind: DelegationLinkKind) -> Option<String> {
    let mut links = delegation.links.iter();
    links.find(|link| link.kind == kind).map(|l| l.url.clone())
}

fn delegations(db: &Db) -> Result<Vec<FullDelegation>, CassisError> {
    db.full_delegations().all().map_err(CassisError::storage)
}

/// The delegations not left behind, newest first.
fn linked(db: &Db) -> Result<Vec<FullDelegation>, CassisError> {
    let mut linked = delegations(db)?;
    linked.retain(|delegation| link(delegation, DelegationLinkKind::Portal).is_some());
    linked.sort_by_key(|delegation| {
        std::cmp::Reverse((delegation.created_at, delegation.authorization.valid_until))
    });
    Ok(linked)
}

fn registration(db: &Db) -> Result<FullDelegation, CassisError> {
    linked(db)?
        .into_iter()
        .next()
        .ok_or_else(|| CassisError::state("not registered with a gateway"))
}

fn authorization(
    delegation: &FullDelegation,
) -> Result<PayeeGatewayReceiveAuthorization, CassisError> {
    PayeeGatewayReceiveAuthorization::try_from(&delegation.authorization)
        .map_err(CassisError::storage)
}

fn endpoints(delegation: &FullDelegation) -> Result<OfflineEndpoints, CassisError> {
    let authorization = authorization(delegation)?;
    Ok(OfflineEndpoints {
        gateway: PeerAddr {
            id: authorization.gateway,
            relay: delegation.gateway_relay.clone(),
        },
        preimage_servers: PreimageGroup {
            threshold: authorization.preimage_threshold,
            servers: delegation
                .preimage_servers
                .iter()
                .map(PeerAddr::try_from)
                .collect::<Result<_, _>>()
                .map_err(CassisError::storage)?,
        },
    })
}

pub(crate) fn account(db: &Db) -> Result<Option<GatewayAccount>, CassisError> {
    let Some(delegation) = linked(db)?.into_iter().next() else {
        return Ok(None);
    };
    let Some(portal) = link(&delegation, DelegationLinkKind::Portal) else {
        return Ok(None);
    };
    let authorization = authorization(&delegation)?;
    let endpoints = endpoints(&delegation)?;
    let servers = &endpoints.preimage_servers.servers;
    Ok(Some(GatewayAccount {
        providers: GatewayProviders {
            gateway: role_uri(GATEWAY, &endpoints.gateway).map_err(CassisError::storage)?,
            preimage_servers: servers
                .iter()
                .map(|server| role_uri(PREIMAGE_SERVER, server))
                .collect::<Result<_, _>>()
                .map_err(CassisError::storage)?,
        },
        portal,
        management: link(&delegation, DelegationLinkKind::Management),
        networks: authorization
            .destinations
            .iter()
            .map(|destination| destination.network().to_string())
            .collect(),
        valid_until: authorization.valid_until,
        max_offline_secs: authorization.min_final_timeout_secs,
    }))
}

async fn ask_gateway(
    node: &Node,
    gateway: &PeerAddr,
    request: GatewayRequest,
) -> Result<GatewayResponse, CassisError> {
    let call = node.transport().call::<GatewayService>(gateway, &request);
    match timeout(CALL_TIMEOUT, call).await {
        Ok(Ok(GatewayResponse::Error(reason))) => Err(CassisError::network(format!(
            "the gateway refused: {reason}"
        ))),
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(error)) => Err(CassisError::network(format!(
            "the gateway is not answering: {error}"
        ))),
        Err(_) => Err(CassisError::network("the gateway is not answering")),
    }
}

async fn gateway_info(node: &Node, gateway: &PeerAddr) -> Result<GatewayInfo, CassisError> {
    match ask_gateway(node, gateway, GatewayRequest::Info {}).await? {
        GatewayResponse::Info(info) => Ok(info),
        _ => Err(CassisError::network("the gateway answered something else")),
    }
}

/// The group `servers` form, if every one of them must agree to each
/// payment.
async fn group_of(node: &Node, servers: &[PeerAddr]) -> Result<PreimageGroup, CassisError> {
    let mut found: Option<PreimageGroup> = None;
    for server in servers {
        let failed = |why: String| {
            CassisError::network(format!(
                "the preimage server {}: {why}",
                server.id.fmt_short()
            ))
        };
        let request = PreimageRequest::Info {};
        let call = node.transport().call::<PreimageService>(server, &request);
        let group = match timeout(CALL_TIMEOUT, call).await {
            Ok(Ok(PreimageResponse::Info(info))) => info.group,
            Ok(Ok(PreimageResponse::Error(reason))) => {
                return Err(failed(format!("refused: {reason}")));
            }
            Ok(Ok(_)) => return Err(failed("answered something else".into())),
            Ok(Err(error)) => return Err(failed(format!("not answering: {error}"))),
            Err(_) => return Err(failed("not answering".into())),
        };
        check_group(&group, servers).map_err(CassisError::invalid)?;
        if found.as_ref().is_some_and(|f| f.keys() != group.keys()) {
            return Err(CassisError::invalid(
                "the preimage servers disagree on their group",
            ));
        }
        found = Some(group);
    }
    found.ok_or_else(|| CassisError::invalid("a gateway needs at least one preimage server"))
}

fn check_group(group: &PreimageGroup, servers: &[PeerAddr]) -> Result<(), String> {
    let theirs: HashSet<_> = group.keys().into_iter().collect();
    let named: HashSet<_> = servers.iter().map(|server| server.id).collect();
    if theirs != named {
        return Err(if named.is_subset(&theirs) {
            format!(
                "the preimage server works along with others: name all {}",
                theirs.len()
            )
        } else {
            "the preimage servers do not work together".into()
        });
    }
    if usize::from(group.threshold) != named.len() {
        return Err("the preimage servers do not need each other's agreement".into());
    }
    Ok(())
}

pub(crate) async fn register(
    inner: &Inner,
    node: &Node,
    providers: GatewayProviders,
    max_offline_secs: Option<u64>,
    profile: Option<GatewayProfile>,
) -> Result<GatewayAccount, CassisError> {
    let _changing = inner.offline.changing.lock().await;
    let gateway = resolve(&providers.gateway, GATEWAY).await?;
    let mut servers: Vec<PeerAddr> = Vec::new();
    for named in &providers.preimage_servers {
        let server = resolve(named, PREIMAGE_SERVER).await?;
        if servers.iter().any(|other| other.id == server.id) {
            return Err(CassisError::invalid("a preimage server is named twice"));
        }
        servers.push(server);
    }
    if servers.iter().any(|server| server.id == gateway.id) {
        return Err(CassisError::invalid(
            "the gateway cannot be its own preimage server",
        ));
    }
    let endpoints = OfflineEndpoints {
        gateway,
        preimage_servers: group_of(node, &servers).await?,
    };
    let old = linked(&inner.db)?;
    let max_offline_secs = max_offline_secs.unwrap_or(DEFAULT_MAX_OFFLINE_SECS);
    let profile = profile.map(PayeeProfile::from);
    let listed = old.first().map(authorization).transpose()?;
    let networks = to_register(inner, node, listed.as_ref());
    let new = authorize(inner, node, endpoints, networks, max_offline_secs, profile).await?;
    replace(inner, node, old, new).await?;
    account(&inner.db)?.ok_or_else(|| CassisError::storage("the registration was not recorded"))
}

async fn authorize(
    inner: &Inner,
    node: &Node,
    endpoints: OfflineEndpoints,
    networks: Vec<Arc<dyn Network>>,
    max_offline_secs: u64,
    profile: Option<PayeeProfile>,
) -> Result<Bytes32, CassisError> {
    if networks.is_empty() {
        return Err(CassisError::state(
            "no wallet a gateway can pay while the host is closed: add one",
        ));
    }
    let info = gateway_info(node, &endpoints.gateway).await?;
    let accepted = &info.preimage_servers;
    let takes = |server: &PeerAddr| accepted.accepted.iter().any(|a| a.id == server.id);
    if !accepted.accept_any && !endpoints.preimage_servers.servers.iter().all(takes) {
        return Err(CassisError::invalid(
            "the gateway does not work with these preimage servers",
        ));
    }
    let min_msat = networks.iter().map(|n| n.min_htlc_msat()).min();
    let from = unix_now() - CLOCK_SLACK;
    let authorized = authorize_gateway(
        &inner.db,
        &inner.keys,
        node.transport(),
        &FixedProviders::new(endpoints),
        &networks,
        from,
        from + info.terms.max_authorization_secs.min(YEAR),
        min_msat.unwrap_or_default().max(1000),
        MAX_AMOUNT_MSAT,
        info.terms.max_final_timeout_secs.min(max_offline_secs),
        None,
        profile,
    )
    .await
    .map_err(CassisError::network)?;
    let id = authorized
        .authorization
        .id()
        .map_err(CassisError::network)?;
    if authorized.portal.is_some() {
        return Ok(id);
    }
    for delegation in delegations(&inner.db)? {
        if delegation.authorization_id.0 == id.0 {
            let _ = revoke_delegation(&inner.keys, node.transport(), &delegation).await;
        }
    }
    Err(CassisError::network(
        "the gateway gives no link to be paid with",
    ))
}

/// Leave `old` behind, now that `new` took its place: the same one, if
/// signed for the same terms within a second.
async fn replace(
    inner: &Inner,
    node: &Node,
    old: Vec<FullDelegation>,
    new: Bytes32,
) -> Result<(), CassisError> {
    for delegation in old {
        if delegation.authorization_id.0 == new.0 {
            continue;
        }
        if let Err(error) = revoke_delegation(&inner.keys, node.transport(), &delegation).await {
            warn!("revoking the authorization replaced: {error}");
        }
        unlink(&inner.db, delegation)?;
    }
    Ok(())
}

fn unlink(db: &Db, mut delegation: FullDelegation) -> Result<(), CassisError> {
    delegation.links.clear();
    db.full_delegations()
        .upsert(&delegation)
        .map_err(CassisError::storage)?;
    Ok(())
}

pub(crate) async fn leave(inner: &Inner, node: &Node, force: bool) -> Result<(), CassisError> {
    let _changing = inner.offline.changing.lock().await;
    for delegation in linked(&inner.db)? {
        match revoke_delegation(&inner.keys, node.transport(), &delegation).await {
            Err(error) if !force => return Err(CassisError::network(error)),
            Err(error) => warn!("leaving the gateway: {error}"),
            Ok(()) => {}
        }
        unlink(&inner.db, delegation)?;
    }
    Ok(())
}

pub(crate) async fn check(inner: &Inner, node: &Node) -> Result<GatewayStatus, CassisError> {
    let gateway = endpoints(&registration(&inner.db)?)?.gateway;
    let request = GatewayRequest::GatewayPayee {
        payee: endpoint_public_key(&inner.keys.iroh),
    };
    match ask_gateway(node, &gateway, request).await? {
        GatewayResponse::GatewayPayee(Ok(payee)) if payee.accepting => {}
        GatewayResponse::GatewayPayee(Ok(_)) => {
            return Err(CassisError::network(
                "the gateway is not taking payments for this wallet now",
            ));
        }
        GatewayResponse::GatewayPayee(Err(reason)) => {
            return Err(CassisError::network(format!(
                "the gateway refused: {reason}"
            )));
        }
        _ => return Err(CassisError::network("the gateway answered something else")),
    }
    let info = gateway_info(node, &gateway).await?;
    Ok(GatewayStatus {
        fiat: info.fiat,
        fees: info.fees,
    })
}

/// The registration's portal, asking for what `asked` says.
pub(crate) fn payment_link(db: &Db, asked: GatewayLink) -> Result<String, CassisError> {
    let portal = link(&registration(db)?, DelegationLinkKind::Portal);
    let portal = portal.ok_or_else(|| CassisError::state("not registered with a gateway"))?;
    asking(&portal, asked).map_err(CassisError::invalid)
}

fn asking(portal: &str, asked: GatewayLink) -> Result<String, String> {
    let mut uri = CopUri::parse(portal)?;
    let mut set = |name: &str, value: String| uri.params.insert(name.into(), value);
    if let Some(amount_msat) = asked.amount_msat {
        if asked.fiat.is_some() || asked.amount_fiat.is_some() {
            return Err("a link asks for an amount in msat or in fiat, not both".into());
        }
        if amount_msat == 0 {
            return Err("the amount must be positive".into());
        }
        set("amount_msat", amount_msat.to_string());
    }
    if asked.amount_fiat.is_some() && asked.fiat.is_none() {
        return Err("an amount in fiat needs its currency".into());
    }
    if let Some(fiat) = asked.fiat {
        let code = fiat.trim().to_ascii_uppercase();
        if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(format!("{fiat} is not a currency code"));
        }
        set("fiat", code);
    }
    if let Some(amount) = asked.amount_fiat {
        let decimal = |c: char| c.is_ascii_digit() || c == '.';
        let positive = amount.parse::<f64>().is_ok_and(|value| value > 0.0);
        if !positive || !amount.chars().all(decimal) {
            return Err(format!("{amount} is not an amount"));
        }
        set("amount_fiat", amount);
    }
    if let Some(description) = asked.description.filter(|text| !text.is_empty()) {
        set("description", description);
    }
    Ok(uri.to_string())
}

pub(crate) async fn create_invoice(
    inner: &Inner,
    node: &Node,
    request: InvoiceRequest,
) -> Result<InvoiceSummary, CassisError> {
    let delegation = registration(&inner.db)?;
    let networks = if request.networks.is_empty() {
        offline_networks(inner)
    } else {
        request
            .networks
            .iter()
            .map(|spec| parse_network(spec))
            .collect::<Result<_, _>>()?
    };
    let receivers = receivers(node, &networks);
    if receivers.is_empty() || receivers.len() < networks.len() {
        return Err(CassisError::state(
            "no wallet to be paid on for every network: add it",
        ));
    }
    let invoice = create_gateway_invoice(
        &inner.db,
        &inner.keys,
        node.transport(),
        endpoints(&delegation)?,
        &receivers,
        request.amount_msat,
        unix_now() + request.expires_in_secs,
        request.description,
        None,
        delegation.authorization.min_final_timeout_secs,
    )
    .await
    .map_err(CassisError::network)?;
    InvoiceSummary::of(&invoice)
}

/// Whether an authorization should be made again: it leaves out one of
/// `hosted` or has one of `removed`, or is in the last quarter of its
/// time.
fn stale(
    covered: &[&NetworkId],
    hosted: &[NetworkId],
    removed: &HashSet<NetworkId>,
    from: u64,
    until: u64,
    now: u64,
) -> bool {
    hosted.iter().any(|network| !covered.contains(&network))
        || covered.iter().any(|network| removed.contains(*network))
        || now >= until - until.saturating_sub(from) / 4
}

async fn renew(inner: &Inner, node: &Node) -> Result<(), CassisError> {
    let _changing = inner.offline.changing.lock().await;
    let old = linked(&inner.db)?;
    let Some(delegation) = old.first() else {
        return Ok(());
    };
    let authorization = authorization(delegation)?;
    let covered: Vec<&NetworkId> = authorization
        .destinations
        .iter()
        .map(|destination| destination.network())
        .collect();
    let hosted = offline_networks(inner);
    let (from, until) = (authorization.valid_from, authorization.valid_until);
    let removed = lock(&inner.offline.removed).clone();
    if !stale(&covered, &hosted, &removed, from, until, unix_now()) {
        return Ok(());
    }
    // An authorization names a network at least: the last one stays
    // until the host adds another, or leaves the gateway.
    let networks = to_register(inner, node, Some(&authorization));
    if networks.is_empty() {
        return Ok(());
    }
    let max_offline_secs = authorization.min_final_timeout_secs;
    let endpoints = endpoints(delegation)?;
    let new = authorize(inner, node, endpoints, networks, max_offline_secs, None).await?;
    replace(inner, node, old, new).await
}

/// When the payments to look for start: with the delegation, or else
/// with the oldest that may not have expired.
fn search_from(created_at: u64, timeout_secs: u64, expired: bool, now: u64) -> u64 {
    let first = created_at.saturating_sub(CLOCK_SLACK);
    match expired {
        true => first,
        false => first.max(now.saturating_sub(2 * timeout_secs)),
    }
}

/// Claim what gateways locked while the host was closed, through every
/// group it ever registered with. Payments that expired are looked for
/// too every [`EXPIRED_INTERVAL_SECS`], or now with `expired`: most
/// networks let them be claimed until the gateway takes them back.
pub(crate) async fn redeem(inner: &Inner, node: &Node, expired: bool) -> Result<(), CassisError> {
    let mut expired_at = inner.offline.claiming.lock().await;
    let networks = receivers(node, &offline_networks(inner));
    if networks.is_empty() {
        return Ok(());
    }
    let now = unix_now();
    let expired = expired || now >= *expired_at + EXPIRED_INTERVAL_SECS;
    let mut groups: Vec<(Vec<PeerAddr>, u64)> = Vec::new();
    for delegation in delegations(&inner.db)? {
        let servers = endpoints(&delegation)?.preimage_servers.servers;
        let timeout_secs = delegation.authorization.min_final_timeout_secs;
        let since = search_from(delegation.created_at, timeout_secs, expired, now);
        match groups.iter_mut().find(|(other, _)| *other == servers) {
            Some((_, earliest)) => *earliest = since.min(*earliest),
            None => groups.push((servers, since)),
        }
    }
    let mut failures = Vec::new();
    for (servers, since) in groups {
        let (db, keys) = (&inner.db, &inner.keys);
        match redeem_offline_payments(db, keys, node.transport(), &servers, &networks, since).await
        {
            Ok(report) => {
                for (hash, reason) in report.pending.iter().chain(&report.failed) {
                    match expired {
                        true => warn!("offline payment {hash}: {reason}"),
                        false => debug!("offline payment {hash}: {reason}"),
                    }
                }
            }
            Err(error) => failures.push(error),
        }
    }
    if !failures.is_empty() {
        return Err(CassisError::network(failures.join("; ")));
    }
    if expired {
        *expired_at = now;
    }
    Ok(())
}

/// Claim what the gateway takes and keep the registration good, until
/// the node stops.
pub(crate) async fn upkeep(inner: Arc<Inner>, node: Node) {
    loop {
        if let Err(error) = redeem(&inner, &node, false).await {
            warn!("claiming offline payments: {error}");
        }
        if let Err(error) = renew(&inner, &node).await {
            warn!("renewing the registration at the gateway: {error}");
        }
        let _ = timeout(UPKEEP_INTERVAL, inner.offline.wake.notified()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_ask_for_one_amount() {
        let portal = format!(
            "cop://{}?_relay=r#payee={}",
            "ab".repeat(32),
            "cd".repeat(32)
        );
        let ask = |amount_msat, fiat: Option<&str>, amount_fiat: Option<&str>| {
            asking(
                &portal,
                GatewayLink {
                    amount_msat,
                    fiat: fiat.map(Into::into),
                    amount_fiat: amount_fiat.map(Into::into),
                    description: Some("2 cafés".into()),
                },
            )
        };
        let sats = CopUri::parse(&ask(Some(21_000), None, None).unwrap()).unwrap();
        assert_eq!(sats.params["amount_msat"], "21000");
        assert_eq!(sats.params["description"], "2 cafés");
        assert_eq!(sats.params["payee"], "cd".repeat(32));
        let fiat = CopUri::parse(&ask(None, Some("eur"), Some("4.50")).unwrap()).unwrap();
        assert_eq!(fiat.params["fiat"], "EUR");
        assert_eq!(fiat.params["amount_fiat"], "4.50");
        assert!(ask(None, Some("EUR"), None).is_ok());
        assert!(ask(None, None, None).is_ok());
        for (msat, fiat, amount) in [
            (Some(0), None, None),
            (Some(1000), Some("EUR"), None),
            (None, None, Some("4.50")),
            (None, Some("euro"), None),
            (None, Some("EUR"), Some("0")),
            (None, Some("EUR"), Some("1e3")),
            (None, Some("EUR"), Some("4,50")),
        ] {
            assert!(
                ask(msat, fiat, amount).is_err(),
                "{msat:?} {fiat:?} {amount:?}"
            );
        }
    }

    #[test]
    fn takes_only_groups_that_need_every_server_named() {
        let peer = |byte: u8| PeerAddr {
            id: endpoint_public_key(&[byte; 32]),
            relay: None,
        };
        let group = |threshold, servers: &[u8]| PreimageGroup {
            threshold,
            servers: servers.iter().map(|byte| peer(*byte)).collect(),
        };
        assert!(check_group(&group(1, &[1]), &[peer(1)]).is_ok());
        assert!(check_group(&group(2, &[1, 2]), &[peer(2), peer(1)]).is_ok());
        assert!(check_group(&group(1, &[1, 2]), &[peer(1), peer(2)]).is_err());
        assert!(check_group(&group(2, &[1, 2]), &[peer(1)]).is_err());
        assert!(check_group(&group(1, &[1]), &[peer(1), peer(2)]).is_err());
    }

    #[test]
    fn renews_for_added_and_removed_networks_or_near_the_end() {
        let id = |name: &str| NetworkId(name.into());
        let (a, b) = (id("cashu::a.example"), id("cashu::b.example"));
        let (none, gone) = (HashSet::new(), HashSet::from([b.clone()]));
        let hosted = std::slice::from_ref(&a);
        assert!(!stale(&[&a], hosted, &none, 0, 100, 74));
        assert!(stale(&[&a], hosted, &none, 0, 100, 75));
        assert!(stale(&[&a], &[a.clone(), b.clone()], &none, 0, 100, 1));
        assert!(!stale(&[&a, &b], hosted, &none, 0, 100, 1));
        assert!(stale(&[&a, &b], hosted, &gone, 0, 100, 1));
        assert!(!stale(&[&a], hosted, &gone, 0, 100, 1));
    }

    #[test]
    fn looks_for_expired_payments_from_the_start() {
        assert_eq!(search_from(1000, 50, true, 100_000), 700);
        assert_eq!(search_from(1000, 50, false, 100_000), 99_900);
        assert_eq!(search_from(99_990, 5000, false, 100_000), 99_690);
    }
}
