//! Receiving offline, the payee's side (see [`cassis_core::offline`] and
//! [`cassis_core::receive`]): issue invoices through a gateway and a
//! preimage server group, or let the gateway issue them alone, and later
//! claim what the group logged.
//!
//! None of this needs a running node, only an endpoint with the node's
//! identity, [`NodeKeys::iroh`]: the key its invoices and authorizations
//! are signed with and its payments are logged under, which the servers
//! check the payee talks from. A serving node passes its own
//! ([`super::Node::transport`]); otherwise bind a client one with
//! [`Transport::bind_client`].
//!
//! Which gateway and preimage servers a standing authorization names is
//! the app's to pick: an app embedding the wallet implements
//! [`OfflineProviders`], whose picks may come with [`ConfigLink`]s to
//! configure them further, which the wallet keeps with the delegation.

use super::db_error;
use super::payee::settle_invoice;
use crate::db::{
    Db, Delegation, DelegationLink, DelegationLinkKind, Direction, FullDelegation,
    FullDelegationId, Invoice as StoredInvoice, InvoiceHash, InvoiceState, Transaction,
    TransactionHash,
};
use crate::stored::{StoredPeerAddr, stored_metadata};
use async_trait::async_trait;
use cassis_core::keys::NodeKeys;
use cassis_core::network::{Htlc, Network, NetworkError, NetworkId};
use cassis_core::offline::{
    GatewayDestination, PayeeGatewayReceiveAuthorization, PayeeGatewayReceiveAuthorizationKind,
    PreimageGroup, endpoint_public_key,
};
use cassis_core::protocol::{Invoice, InvoiceReceiver, Metadata};
use cassis_core::receive::{
    GatewayInvoiceRequest, GatewayRequest, GatewayResponse, GatewayService, IssuedHash,
    PayeeProfile, PreimageRequest, PreimageResponse, PreimageServerInfo, PreimageService,
    ReceivedPayment,
};
use cassis_core::transport::{PeerAddr, Transport};
use cassis_core::{Bytes32, unix_now};
use iroh_base::PublicKey;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use tracing::{info, warn};

/// The gateway and preimage server group a payee receives through.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OfflineEndpoints {
    pub gateway: PeerAddr,
    pub preimage_servers: PreimageGroup,
}

/// A link to configure a gateway or a preimage server group further, in
/// ways the protocol does not cover: an `http:` or `https:` URL carrying
/// its own authorization token, for the user to open, or a `cop:` or
/// `hyperb:` URL the wallet opens itself. Whoever holds it may change
/// the party's settings, never where the payee's payments go.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ConfigLink(String);

/// Who opens a [`ConfigLink`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigLinkKind {
    /// `http:` or `https:`: a web page, for the user to open.
    Web,
    /// `cop:`: a Cassis Order Protocol portal, the wallet opens.
    Cop,
    /// `hyperb:`: a hyperb app over iroh, the wallet opens.
    Hyperb,
}

impl ConfigLink {
    /// `url`, if it is one of the kinds of [`ConfigLinkKind`].
    pub fn parse(url: &str) -> Result<Self, String> {
        let url = url.trim();
        let link = Self(url.to_string());
        link.scheme_kind()
            .ok_or_else(|| format!("{url} is not an http, https, cop or hyperb link"))?;
        Ok(link)
    }

    fn scheme_kind(&self) -> Option<ConfigLinkKind> {
        let (scheme, rest) = self.0.split_once(':')?;
        if rest.is_empty() {
            return None;
        }
        match scheme.to_ascii_lowercase().as_str() {
            "http" | "https" => Some(ConfigLinkKind::Web),
            "cop" => Some(ConfigLinkKind::Cop),
            "hyperb" => Some(ConfigLinkKind::Hyperb),
            _ => None,
        }
    }

    pub fn kind(&self) -> ConfigLinkKind {
        self.scheme_kind().expect("checked when parsed")
    }

    /// Whether the wallet opens it itself, rather than the user in a
    /// browser.
    pub fn opens_in_wallet(&self) -> bool {
        self.kind() != ConfigLinkKind::Web
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ConfigLink {
    type Error = String;

    fn try_from(url: String) -> Result<Self, String> {
        Self::parse(&url)
    }
}

impl From<ConfigLink> for String {
    fn from(link: ConfigLink) -> String {
        link.0
    }
}

/// Bearer links are not logged whole.
impl fmt::Debug for ConfigLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scheme, _) = self.0.split_once(':').unwrap_or((&self.0, ""));
        write!(f, "ConfigLink({scheme}:…)")
    }
}

impl fmt::Display for ConfigLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a new standing authorization is to cover, for
/// [`OfflineProviders`] to pick its gateway and preimage servers by.
#[derive(Clone, Debug)]
pub struct DelegationRequest {
    pub payee: PublicKey,
    /// The networks the payee is to be paid on.
    pub networks: Vec<NetworkId>,
    pub valid_from: u64,
    pub valid_until: u64,
    pub min_amount_msat: u64,
    pub max_amount_msat: u64,
    pub description: Option<String>,
}

/// The preimage server group an app picked, and where to configure it.
#[derive(Clone, Debug)]
pub struct PreimageChoice {
    pub group: PreimageGroup,
    pub link: Option<ConfigLink>,
}

/// The gateway an app picked, and where to configure it.
#[derive(Clone, Debug)]
pub struct GatewayChoice {
    pub gateway: PeerAddr,
    pub link: Option<ConfigLink>,
}

/// Hooks for an app embedding the wallet to pick the preimage servers
/// and the gateway of each standing authorization it makes (see
/// [`authorize_gateway`]): its own, or ones it signed the user up with.
/// Either pick may come with a [`ConfigLink`] the user may need to open
/// to configure the party further; the wallet stores it with the
/// delegation.
#[async_trait]
pub trait OfflineProviders: Send + Sync {
    /// The preimage server group to receive through.
    async fn preimage_servers(&self, request: &DelegationRequest)
    -> Result<PreimageChoice, String>;

    /// The gateway to be paid in the payee's place, working with
    /// `preimage_servers`.
    async fn gateway(
        &self,
        request: &DelegationRequest,
        preimage_servers: &PreimageChoice,
    ) -> Result<GatewayChoice, String>;
}

/// Providers that always pick the same gateway and preimage servers,
/// as given on a command line.
#[derive(Clone, Debug)]
pub struct FixedProviders {
    pub endpoints: OfflineEndpoints,
    pub gateway_link: Option<ConfigLink>,
    pub preimage_servers_link: Option<ConfigLink>,
}

impl FixedProviders {
    pub fn new(endpoints: OfflineEndpoints) -> Self {
        Self {
            endpoints,
            gateway_link: None,
            preimage_servers_link: None,
        }
    }
}

#[async_trait]
impl OfflineProviders for FixedProviders {
    async fn preimage_servers(&self, _: &DelegationRequest) -> Result<PreimageChoice, String> {
        Ok(PreimageChoice {
            group: self.endpoints.preimage_servers.clone(),
            link: self.preimage_servers_link.clone(),
        })
    }

    async fn gateway(
        &self,
        _: &DelegationRequest,
        _: &PreimageChoice,
    ) -> Result<GatewayChoice, String> {
        Ok(GatewayChoice {
            gateway: self.endpoints.gateway.clone(),
            link: self.gateway_link.clone(),
        })
    }
}

/// Where the gateway may pay this node: its claim key on each of
/// `networks`. Lightning is refused: its hold invoices need this node
/// online. So is Spark, where only the payee can tell that it will be able
/// to claim an HTLC.
async fn destinations(networks: &[Arc<dyn Network>]) -> Result<Vec<GatewayDestination>, String> {
    if networks.is_empty() {
        return Err("receiving offline needs at least one network".into());
    }
    let mut destinations = Vec::with_capacity(networks.len());
    for network in networks {
        let id = network.id();
        if id.kind() == "lightning" {
            return Err(format!(
                "{id} cannot be paid to an offline payee: its hold invoices need it online"
            ));
        }
        if id.kind() == "spark" {
            return Err(format!(
                "{id} cannot be paid to an offline payee: only the payee can verify its HTLCs"
            ));
        }
        // Claim-key networks give the same target whatever the hash.
        let target = network
            .receive_target(Bytes32([0; 32]), 0, 0)
            .await
            .map_err(|e| format!("cannot receive on {id}: {e}"))?;
        destinations.push(target.destination().map_err(|(id, _)| {
            format!("{id} cannot be paid to an offline payee: its hold invoices need it online")
        })?);
    }
    Ok(destinations)
}

/// Check `transport` speaks as this node, whose payee key is the
/// identity the servers expect, and return that key's secret.
fn payee_secret(keys: &NodeKeys, transport: &Transport) -> Result<[u8; 32], String> {
    if transport.peer_id() != endpoint_public_key(&keys.iroh).to_string() {
        return Err("the endpoint does not have this node's identity".into());
    }
    Ok(keys.iroh)
}

/// Send `request` to the servers of a group in turn, until one answers
/// it: any of them answers for the group. `answered` reads an answer,
/// an error meaning another server should be asked.
async fn ask_group<T>(
    transport: &Transport,
    servers: &[PeerAddr],
    request: &PreimageRequest,
    answered: impl Fn(PreimageResponse) -> Result<T, String>,
) -> Result<T, String> {
    let mut reasons = Vec::new();
    for server in servers {
        let answer = transport
            .call::<PreimageService>(server, request)
            .await
            .and_then(&answered);
        match answer {
            Ok(answer) => return Ok(answer),
            Err(reason) => {
                warn!("preimage server {}: {reason}", server.id);
                reasons.push(format!("{}: {reason}", server.id));
            }
        }
    }
    Err(format!(
        "no preimage server answered: {}",
        reasons.join("; ")
    ))
}

/// What the servers of `group` say of their group, checked to be the
/// one the payee is about to name: asked of any of them.
async fn check_group(
    transport: &Transport,
    group: &PreimageGroup,
) -> Result<PreimageServerInfo, String> {
    let info = ask_group(
        transport,
        &group.servers,
        &PreimageRequest::Info {},
        |answer| match answer {
            PreimageResponse::Info(info) => Ok(info),
            PreimageResponse::Error(reason) => Err(reason),
            other => Err(format!("unexpected answer: {other:?}")),
        },
    )
    .await?;
    if info.group.threshold != group.threshold || info.group.keys() != group.keys() {
        return Err(format!(
            "the preimage servers form another group: {} of {:?}",
            info.group.threshold,
            info.group.keys()
        ));
    }
    Ok(info)
}

/// The stored addresses of `group`'s servers.
fn stored_servers(group: &PreimageGroup) -> Vec<StoredPeerAddr> {
    group.servers.iter().map(StoredPeerAddr::from).collect()
}

/// Create and record an invoice that payers pay to `endpoints.gateway`,
/// for a hash `endpoints.preimage_servers` issue, signed by both the
/// gateway and this node.
///
/// The gateway forwards each payment as an HTLC to this node on one of
/// `networks`, refundable no earlier than `min_final_timeout_secs`
/// after the preimage is released: how long this node may stay offline
/// before [`redeem_offline_payments`]. Payers lock no longer than for a
/// direct payment: only the gateway's HTLC runs that long.
#[allow(clippy::too_many_arguments)]
pub async fn create_gateway_invoice(
    db: &Db,
    keys: &NodeKeys,
    transport: &Transport,
    endpoints: OfflineEndpoints,
    networks: &[Arc<dyn Network>],
    amount_msat: u64,
    expires_at: u64,
    description: Option<String>,
    metadata: Option<Metadata>,
    min_final_timeout_secs: u64,
) -> Result<Invoice, String> {
    let now = unix_now();
    if amount_msat == 0 {
        return Err("invoice amount must be positive".into());
    }
    if expires_at <= now {
        return Err("invoice expiry must be in the future".into());
    }
    let secret = payee_secret(keys, transport)?;
    let group = &endpoints.preimage_servers;
    let authorization = PayeeGatewayReceiveAuthorization::sign(
        &secret,
        PayeeGatewayReceiveAuthorizationKind::Single,
        endpoints.gateway.id,
        group.threshold,
        group.keys(),
        description.clone(),
        now,
        expires_at,
        amount_msat,
        amount_msat,
        min_final_timeout_secs,
        destinations(networks).await?,
    )?;
    let mut invoice = issue(
        transport,
        &endpoints,
        &authorization,
        expires_at,
        description,
        metadata,
    )
    .await?;
    invoice.sign_as_payee(&secret)?;
    invoice.verify()?;
    if !matches!(invoice.receiver, InvoiceReceiver::Gateway(_)) {
        return Err("the gateway's invoice is not a gateway invoice".into());
    }
    db.invoices()
        .insert(&StoredInvoice {
            payment_hash: InvoiceHash(invoice.body.payment_hash.0),
            amount_msat,
            expires_at,
            networks: invoice.body.networks.iter().map(Into::into).collect(),
            description: invoice.body.description.clone(),
            metadata: stored_metadata(&invoice.body.metadata),
            preimage: None,
            delegation: Some(Delegation {
                gateway: *endpoints.gateway.id.as_bytes(),
                gateway_relay: endpoints.gateway.relay.clone(),
                preimage_servers: stored_servers(group),
                authorization: (&authorization).into(),
            }),
            state: InvoiceState::Waiting,
            created_at: now,
            settled_at: None,
        })
        .map_err(db_error)?;
    Ok(invoice)
}

/// Get a hash from the preimage server group and the gateway's invoice
/// for it, checked to be exactly what was asked for.
async fn issue(
    transport: &Transport,
    endpoints: &OfflineEndpoints,
    authorization: &PayeeGatewayReceiveAuthorization,
    expires_at: u64,
    description: Option<String>,
    metadata: Option<Metadata>,
) -> Result<Invoice, String> {
    let amount_msat = authorization.min_amount_msat;
    let request = PreimageRequest::PreimageIssue {
        authorization: authorization.clone(),
        amount_msat,
        metadata: metadata.clone(),
    };
    let issued: IssuedHash = ask_group(
        transport,
        &endpoints.preimage_servers.servers,
        &request,
        |answer| match answer {
            PreimageResponse::PreimageIssued(Ok(issued)) => {
                authorization.check_issuances(
                    &issued.issuances,
                    &issued.payment_hash,
                    amount_msat,
                )?;
                if !issued
                    .issuances
                    .iter()
                    .all(|issuance| issuance.matches_metadata(metadata.as_ref()))
                {
                    return Err("the hash was issued for other metadata".into());
                }
                Ok(issued)
            }
            PreimageResponse::PreimageIssued(Err(reason)) | PreimageResponse::Error(reason) => {
                Err(format!("refused: {reason}"))
            }
            other => Err(format!("unexpected answer: {other:?}")),
        },
    )
    .await?;
    let request = GatewayRequest::GatewayInvoice(GatewayInvoiceRequest {
        authorization: authorization.clone(),
        preimage_server_addrs: endpoints.preimage_servers.servers.clone(),
        issuances: issued.issuances,
        expires_at,
        description: description.clone(),
        metadata: metadata.clone(),
    });
    let invoice = match transport
        .call::<GatewayService>(&endpoints.gateway, &request)
        .await?
    {
        GatewayResponse::GatewayInvoice(Ok(invoice)) => invoice,
        GatewayResponse::GatewayInvoice(Err(reason)) | GatewayResponse::Error(reason) => {
            return Err(format!("gateway refused: {reason}"));
        }
        other => return Err(format!("unexpected answer from gateway: {other:?}")),
    };
    // The gateway's metadata is opaque to the payee: the invoice's
    // signatures cover it, and the preimage servers check what the hash
    // was issued for when they release.
    let asked = match &invoice {
        Invoice {
            body,
            receiver: InvoiceReceiver::Gateway(receiver),
        } => {
            body.payment_hash == issued.payment_hash
                && body.amount_msat == amount_msat
                && body.expires_at == expires_at
                && body.description == description
                && body.metadata.is_some()
                && receiver.gateway == authorization.gateway
                && receiver.payee == authorization.payee
                && receiver.gateway_signature.is_some()
                && receiver.payee_signature.is_none()
                && !body.networks.is_empty()
        }
        _ => false,
    };
    if !asked {
        return Err("the gateway's invoice is not the one asked for".into());
    }
    Ok(invoice)
}

/// A standing authorization a gateway took, as [`authorize_gateway`]
/// recorded it.
#[derive(Clone, Debug)]
pub struct AuthorizedGateway {
    pub authorization: PayeeGatewayReceiveAuthorization,
    pub endpoints: OfflineEndpoints,
    /// Where to configure the gateway and the preimage servers further:
    /// the providers' links, and the gateway's management link.
    pub links: Vec<(DelegationLinkKind, ConfigLink)>,
    /// The `cop:` link to give payers, if the gateway serves one.
    pub portal: Option<ConfigLink>,
}

/// Let a gateway issue invoices in this node's name while it is
/// offline: between `valid_from` and `valid_until`, for amounts between
/// `min_amount_msat` and `max_amount_msat`, paid on to this node on one
/// of `networks` as for [`create_gateway_invoice`]. With a
/// `description`, every invoice it issues must say exactly that.
/// `profile` is what its portal shows of this node.
///
/// `providers` pick the preimage server group, which is asked to
/// confirm it is one, then the gateway, which may refuse the terms.
/// Records the authorization, with the links to configure the gateway
/// and the servers, so [`redeem_offline_payments`] knows where to look.
#[allow(clippy::too_many_arguments)]
pub async fn authorize_gateway(
    db: &Db,
    keys: &NodeKeys,
    transport: &Transport,
    providers: &dyn OfflineProviders,
    networks: &[Arc<dyn Network>],
    valid_from: u64,
    valid_until: u64,
    min_amount_msat: u64,
    max_amount_msat: u64,
    min_final_timeout_secs: u64,
    description: Option<String>,
    profile: Option<PayeeProfile>,
) -> Result<AuthorizedGateway, String> {
    if valid_until <= unix_now() {
        return Err("the authorization must end in the future".into());
    }
    let secret = payee_secret(keys, transport)?;
    let request = DelegationRequest {
        payee: endpoint_public_key(&secret),
        networks: networks.iter().map(|network| network.id()).collect(),
        valid_from,
        valid_until,
        min_amount_msat,
        max_amount_msat,
        description: description.clone(),
    };
    let preimage = providers.preimage_servers(&request).await?;
    let info = check_group(transport, &preimage.group).await?;
    if !networks
        .iter()
        .any(|network| info.networks.contains(&network.id()))
    {
        return Err("the preimage servers verify HTLCs on none of these networks".into());
    }
    let gateway = providers.gateway(&request, &preimage).await?;
    let authorization = PayeeGatewayReceiveAuthorization::sign(
        &secret,
        PayeeGatewayReceiveAuthorizationKind::Standing,
        gateway.gateway.id,
        preimage.group.threshold,
        preimage.group.keys(),
        description,
        valid_from,
        valid_until,
        min_amount_msat,
        max_amount_msat,
        min_final_timeout_secs,
        destinations(networks).await?,
    )?;
    let answer = transport
        .call::<GatewayService>(
            &gateway.gateway,
            &GatewayRequest::GatewayAuthorize {
                authorization: authorization.clone(),
                preimage_server_addrs: preimage.group.servers.clone(),
                profile,
            },
        )
        .await?;
    let registration = match answer {
        GatewayResponse::GatewayAuthorized(Ok(registration)) => registration,
        GatewayResponse::GatewayAuthorized(Err(reason)) | GatewayResponse::Error(reason) => {
            return Err(format!("gateway refused: {reason}"));
        }
        other => return Err(format!("unexpected answer from gateway: {other:?}")),
    };
    let id = authorization.id()?;
    if registration.authorization != id {
        return Err("the gateway registered another authorization".into());
    }
    let mut links = Vec::new();
    if let Some(link) = gateway.link {
        links.push((DelegationLinkKind::Gateway, link));
    }
    if let Some(link) = preimage.link {
        links.push((DelegationLinkKind::PreimageServers, link));
    }
    if let Some(url) = registration.management {
        match ConfigLink::parse(&url) {
            Ok(link) => links.push((DelegationLinkKind::Management, link)),
            Err(error) => warn!("the gateway's management link is unusable: {error}"),
        }
    }
    let portal = registration.portal.and_then(|url| {
        portal_link(&url, &gateway.gateway.id, &request.payee)
            .inspect_err(|error| warn!("the gateway's portal is unusable: {error}"))
            .ok()
    });
    db.full_delegations()
        .upsert(&FullDelegation {
            authorization_id: FullDelegationId(id.0),
            gateway: *gateway.gateway.id.as_bytes(),
            gateway_relay: gateway.gateway.relay.clone(),
            preimage_servers: stored_servers(&preimage.group),
            authorization: (&authorization).into(),
            links: links
                .iter()
                .map(|(kind, link)| (*kind, link))
                .chain(portal.iter().map(|link| (DelegationLinkKind::Portal, link)))
                .map(|(kind, link)| DelegationLink {
                    kind,
                    url: link.as_str().to_string(),
                })
                .collect(),
            created_at: unix_now(),
        })
        .map_err(db_error)?;
    info!(
        "gateway {} issues invoices for this node until {valid_until}",
        gateway.gateway.id
    );
    Ok(AuthorizedGateway {
        authorization,
        endpoints: OfflineEndpoints {
            gateway: gateway.gateway,
            preimage_servers: preimage.group,
        },
        links,
        portal,
    })
}

/// `url`, if it is the portal of `payee` at `gateway`.
fn portal_link(url: &str, gateway: &PublicKey, payee: &PublicKey) -> Result<ConfigLink, String> {
    let link = ConfigLink::parse(url)?;
    let (address, fragment) = link.as_str().split_once('#').ok_or("it names no payee")?;
    let (scheme, address) = address.split_once("://").ok_or("not a cop: link")?;
    let endpoint = address.split('?').next().unwrap_or_default();
    if !scheme.eq_ignore_ascii_case("cop") || endpoint != gateway.to_string() {
        return Err("it is not at the gateway".into());
    }
    let named = format!("payee={payee}");
    if !fragment.split('&').any(|param| param == named) {
        return Err("it is not for this payee".into());
    }
    Ok(link)
}

/// Stop `delegation`'s gateway from issuing invoices under it: revoked
/// at every server of its group, so no hash is issued under it anymore
/// whatever the gateway does, and at the gateway. Payments made before
/// stay to be claimed with [`redeem_offline_payments`]. Fails if a server
/// or the gateway could not be told, after telling the others.
pub async fn revoke_delegation(
    keys: &NodeKeys,
    transport: &Transport,
    delegation: &FullDelegation,
) -> Result<(), String> {
    payee_secret(keys, transport)?;
    let id = Bytes32(delegation.authorization_id.0);
    let mut failures = Vec::new();
    for server in &delegation.preimage_servers {
        let server = PeerAddr::try_from(server)?;
        let request = PreimageRequest::PreimageRevoke { authorization: id };
        match transport.call::<PreimageService>(&server, &request).await {
            Ok(PreimageResponse::PreimageRevoked(Ok(()))) => {}
            Ok(
                PreimageResponse::PreimageRevoked(Err(reason)) | PreimageResponse::Error(reason),
            ) => failures.push(format!("preimage server {}: {reason}", server.id)),
            Ok(other) => failures.push(format!(
                "preimage server {}: unexpected answer: {other:?}",
                server.id
            )),
            Err(error) => failures.push(format!("preimage server {}: {error}", server.id)),
        }
    }
    let gateway = PeerAddr {
        id: crate::stored::endpoint_key(&delegation.gateway)?,
        relay: delegation.gateway_relay.clone(),
    };
    let request = GatewayRequest::GatewayRevoke { authorization: id };
    match transport.call::<GatewayService>(&gateway, &request).await {
        Ok(GatewayResponse::GatewayRevoked(Ok(()))) => {}
        Ok(GatewayResponse::GatewayRevoked(Err(reason)) | GatewayResponse::Error(reason)) => {
            failures.push(format!("gateway: {reason}"))
        }
        Ok(other) => failures.push(format!("gateway: unexpected answer: {other:?}")),
        Err(error) => failures.push(format!("gateway: {error}")),
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// What [`redeem_offline_payments`] did.
#[derive(Clone, Debug, Default)]
pub struct RedeemReport {
    /// Claimed now: payment hash, network, amount.
    pub claimed: Vec<(Bytes32, NetworkId, u64)>,
    /// Metadata of the invoices claimed now, by payment hash: how an
    /// offline payee learns what a gateway's invoice was for.
    pub metadata: Vec<(Bytes32, Metadata)>,
    /// Logged but not claimed yet (an HTLC not final, a backend down);
    /// a later call tries again.
    pub pending: Vec<(Bytes32, String)>,
    /// Failed payments the group logged, and HTLCs that could not be
    /// claimed.
    pub failed: Vec<(Bytes32, String)>,
}

/// Fetch from a preimage server group, through the first of
/// `preimage_servers` that answers, the HTLCs gateways funded to this
/// node since `since` (unix seconds), and claim them on `networks`
/// before they expire.
pub async fn redeem_offline_payments(
    db: &Db,
    keys: &NodeKeys,
    transport: &Transport,
    preimage_servers: &[PeerAddr],
    networks: &[Arc<dyn Network>],
    since: u64,
) -> Result<RedeemReport, String> {
    payee_secret(keys, transport)?;
    let payments = ask_group(
        transport,
        preimage_servers,
        &PreimageRequest::PreimagePayments { since },
        |answer| match answer {
            PreimageResponse::PreimagePayments(Ok(payments)) => Ok(payments),
            PreimageResponse::PreimagePayments(Err(reason)) | PreimageResponse::Error(reason) => {
                Err(reason)
            }
            other => Err(format!("unexpected answer: {other:?}")),
        },
    )
    .await?;
    let mut report = RedeemReport::default();
    for payment in payments {
        let (payment_hash, network, htlc, preimage, metadata) = match payment {
            ReceivedPayment::Failed {
                payment_hash,
                reason,
                ..
            } => {
                report.failed.push((payment_hash, reason));
                continue;
            }
            ReceivedPayment::Received {
                payment_hash,
                network,
                amount_msat,
                expiry,
                descriptor,
                preimage,
                metadata,
                ..
            } => (
                payment_hash,
                network,
                Htlc {
                    payment_hash,
                    amount_msat,
                    expiry,
                    descriptor,
                },
                preimage,
                metadata,
            ),
        };
        let key = payment_hash.0;
        if db
            .transactions()
            .contains(TransactionHash(key))
            .map_err(db_error)?
        {
            continue;
        }
        match redeem(networks, &network, &htlc, preimage).await {
            Ok(()) => {
                match db.invoices().get(InvoiceHash(key)).map_err(db_error)? {
                    Some(invoice) => {
                        settle_invoice(db, &invoice, &network, htlc.amount_msat, preimage)?
                    }
                    None => db
                        .transactions()
                        .insert(&Transaction {
                            payment_hash: TransactionHash(key),
                            direction: Direction::Incoming,
                            amount_msat: htlc.amount_msat,
                            network: network.0.clone(),
                            preimage: preimage.0,
                            at: unix_now(),
                        })
                        .map_err(db_error)?,
                }
                report
                    .claimed
                    .push((payment_hash, network, htlc.amount_msat));
                if let Some(metadata) = metadata {
                    report.metadata.push((payment_hash, metadata));
                }
            }
            Err(NetworkError::NotYet(reason) | NetworkError::Network(reason)) => {
                report.pending.push((payment_hash, reason))
            }
            Err(error) => report.failed.push((payment_hash, error.to_string())),
        }
    }
    Ok(report)
}

/// Verify `htlc` pays this node on `network_id` and claim it.
async fn redeem(
    networks: &[Arc<dyn Network>],
    network_id: &NetworkId,
    htlc: &Htlc,
    preimage: Bytes32,
) -> Result<(), NetworkError> {
    if !htlc.payment_hash.matches_preimage(&preimage) {
        return Err(NetworkError::invalid(
            "preimage server logged a wrong preimage",
        ));
    }
    let network = networks
        .iter()
        .find(|network| network.id() == *network_id)
        .ok_or_else(|| NetworkError::invalid(format!("network {network_id} is not open")))?;
    if let Err(error) = network.verify_incoming_htlc(htlc).await {
        warn!(
            "{} logged on {network_id} does not verify: {error}",
            htlc.payment_hash.short()
        );
        return Err(error);
    }
    info!(
        "claiming {} msat for {} on {network_id}",
        htlc.amount_msat, htlc.payment_hash
    );
    network.claim_incoming_htlc(htlc, preimage).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_links_are_web_or_opened_in_the_wallet() {
        let web = ConfigLink::parse("https://gateway.example/manage?token=secret").unwrap();
        assert_eq!(web.kind(), ConfigLinkKind::Web);
        assert!(!web.opens_in_wallet());
        assert!(!format!("{web:?}").contains("secret"));
        let cop = ConfigLink::parse("cop://gateway#payee=abc").unwrap();
        assert_eq!(cop.kind(), ConfigLinkKind::Cop);
        assert!(cop.opens_in_wallet());
        let hyperb = ConfigLink::parse("hyperb://endpoint#pair=secret").unwrap();
        assert_eq!(hyperb.kind(), ConfigLinkKind::Hyperb);
        for bad in ["", "https:", "ftp://x", "javascript:alert(1)", "no scheme"] {
            assert!(ConfigLink::parse(bad).is_err(), "{bad}");
        }
        let json = serde_json::to_string(&web).unwrap();
        assert_eq!(serde_json::from_str::<ConfigLink>(&json).unwrap(), web);
        assert!(serde_json::from_str::<ConfigLink>(r#""ftp://x""#).is_err());
    }

    #[test]
    fn portals_are_the_gateways_and_for_the_payee() {
        let key = |byte: u8| endpoint_public_key(&[byte; 32]);
        let (gateway, payee) = (key(1), key(2));
        let check = |url: String| portal_link(&url, &gateway, &payee);
        assert!(check(format!("cop://{gateway}?_relay=r#payee={payee}")).is_ok());
        assert!(check(format!("cop://{gateway}#payee={gateway}")).is_err());
        assert!(check(format!("cop://{payee}#payee={payee}")).is_err());
        assert!(check(format!("https://{gateway}#payee={payee}")).is_err());
        assert!(check(format!("cop://{gateway}")).is_err());
    }
}
