//! Receiving offline: the requests between payees, gateways and preimage
//! servers (`SPEC.md`, section 5), each role on an ALPN of its own.
//!
//! * [`PreimageService`], on [`PREIMAGE_SERVER_ALPN`]: a payee or its
//!   gateway asks any server of a preimage server group for a payment
//!   hash attested by enough of the group ([`PreimageRequest::PreimageIssue`]),
//!   the gateway has its preimage released once it paid the payee
//!   ([`PreimageRequest::PreimageRelease`]), and the payee fetches what
//!   was released for it ([`PreimageRequest::PreimagePayments`]).
//! * [`GatewayService`], on [`GATEWAY_ALPN`]: a payee registers a
//!   standing authorization ([`GatewayRequest::GatewayAuthorize`]), and
//!   gets the portal where anyone is issued invoices in its name
//!   ([`GatewayRegistration::portal`]).
//!
//! The sender of every request is the key its connection authenticates,
//! so none carries a signature of its own. The signed statements they
//! carry are in [`crate::offline`].

use crate::network::{Htlc, HtlcDescriptor, NetworkId};
use crate::offline::{PayeeGatewayReceiveAuthorization, PreimageGroup, PreimageIssuance};
use crate::primitives::Bytes32;
use crate::protocol::{Invoice, Metadata};
use crate::transport::{PeerAddr, Service};
use iroh_base::PublicKey;
use serde::{Deserialize, Serialize};

/// The ALPN preimage servers answer [`PreimageRequest`]s on.
pub const PREIMAGE_SERVER_ALPN: &[u8] = b"cassis-preimage-server/1";
/// The ALPN gateways answer [`GatewayRequest`]s on.
pub const GATEWAY_ALPN: &[u8] = b"cassis-gateway/1";

/// The requests of [`PREIMAGE_SERVER_ALPN`].
pub struct PreimageService;

impl Service for PreimageService {
    const ALPN: &'static [u8] = PREIMAGE_SERVER_ALPN;
    type Request = PreimageRequest;
    type Response = PreimageResponse;

    fn error(reason: String) -> PreimageResponse {
        PreimageResponse::Error(reason)
    }
}

/// The requests of [`GATEWAY_ALPN`].
pub struct GatewayService;

impl Service for GatewayService {
    const ALPN: &'static [u8] = GATEWAY_ALPN;
    type Request = GatewayRequest;
    type Response = GatewayResponse;

    fn error(reason: String) -> GatewayResponse {
        GatewayResponse::Error(reason)
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PreimageRequest {
    /// Anyone: the server's group and networks.
    Info {},
    /// Payee (single authorization) or gateway (standing): a fresh
    /// payment hash for an invoice of `amount_msat` carrying `metadata`,
    /// attested by enough servers of the group.
    PreimageIssue {
        authorization: PayeeGatewayReceiveAuthorization,
        amount_msat: u64,
        metadata: Option<Metadata>,
    },
    PreimageRelease(PreimageRelease),
    /// Payee: what the group released for it since unix time `since`.
    PreimagePayments {
        since: u64,
    },
    /// Payee: attest no more hashes under this authorization.
    PreimageRevoke {
        authorization: Bytes32,
    },
}

// One per request, so the size of its largest variant does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PreimageResponse {
    Info(PreimageServerInfo),
    PreimageIssued(Result<IssuedHash, String>),
    /// The preimage, or why the server refuses.
    PreimageReleased(Result<Bytes32, String>),
    PreimagePayments(Result<Vec<ReceivedPayment>, String>),
    PreimageRevoked(Result<(), String>),
    /// The release waits on an HTLC that is not final yet: ask again.
    Pending,
    Error(String),
}

/// What a preimage server answers [`PreimageRequest::Info`] with.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreimageServerInfo {
    /// The servers it acts with, itself included, and the threshold to
    /// put in authorizations naming them.
    pub group: PreimageGroup,
    /// The networks every server of the group verifies HTLCs on.
    pub networks: Vec<NetworkId>,
}

/// A payment hash, with the issuance of each server of the group that
/// attests it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IssuedHash {
    pub payment_hash: Bytes32,
    pub issuances: Vec<PreimageIssuance>,
}

/// Gateway to any server of the group: the HTLC it funded to the payee
/// for an invoice it is paid for. Answered with the preimage once the
/// HTLC checks out, [`PreimageResponse::Pending`] while it is not final
/// yet.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreimageRelease {
    pub authorization: PayeeGatewayReceiveAuthorization,
    /// Those the invoice carries, server data included.
    pub issuances: Vec<PreimageIssuance>,
    /// The invoice's metadata, which the issuances commit to; logged
    /// for the payee.
    pub metadata: Option<Metadata>,
    pub network: NetworkId,
    pub htlc: Htlc,
}

/// What the preimage server group logged for one of the payee's
/// invoices.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ReceivedPayment {
    /// An HTLC a gateway funded to the payee and the group verified
    /// before releasing its preimage: still to be claimed by the payee
    /// with `preimage`. `descriptor` is the network-specific part
    /// (its target, cashu proofs, a lockup output, ...).
    Received {
        payment_hash: Bytes32,
        network: NetworkId,
        amount_msat: u64,
        expiry: u64,
        descriptor: HtlcDescriptor,
        preimage: Bytes32,
        /// The paid invoice's metadata.
        metadata: Option<Metadata>,
        at: u64,
    },
    /// A payment the group refused or could not verify. Servers may not
    /// log these.
    Failed {
        payment_hash: Bytes32,
        reason: String,
        at: u64,
    },
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum GatewayRequest {
    /// Anyone: the gateway's networks and terms.
    Info {},
    /// Payee: let the gateway issue invoices under this standing
    /// authorization. The addresses are hints for reaching the preimage
    /// servers, which the signed authorization names by key only.
    GatewayAuthorize {
        authorization: PayeeGatewayReceiveAuthorization,
        preimage_server_addrs: Vec<PeerAddr>,
        /// Replaces the one the gateway has, which stays when absent.
        profile: Option<PayeeProfile>,
    },
    /// Anyone: the payee's standing authorizations here.
    GatewayPayee {
        payee: PublicKey,
    },
    GatewayInvoice(GatewayInvoiceRequest),
    /// Payee: issue no more invoices under this authorization.
    GatewayRevoke {
        authorization: Bytes32,
    },
    /// Payee: the HTLCs the gateway funded to it since unix time
    /// `since`.
    GatewayHtlcs {
        since: u64,
    },
    /// Payee: make a new management link, or revoke the current one.
    GatewayManagement {
        action: ManagementAction,
    },
}

// One per request, so the size of its largest variant does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum GatewayResponse {
    Info(GatewayInfo),
    GatewayAuthorized(Result<GatewayRegistration, String>),
    GatewayPayee(Result<GatewayPayee, String>),
    /// An invoice the gateway issued and signed, or why it refuses.
    GatewayInvoice(Result<Invoice, String>),
    GatewayRevoked(Result<(), String>),
    GatewayHtlcs(Result<Vec<GatewayHtlc>, String>),
    /// The management link, none once revoked.
    GatewayManagement(Result<Option<String>, String>),
    Error(String),
}

/// What a gateway answers [`GatewayRequest::Info`] with.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayInfo {
    /// Where payers can pay it.
    pub networks: Vec<NetworkId>,
    pub terms: GatewayInfoTerms,
    pub preimage_servers: AcceptedPreimageServers,
    /// Informational: how a gateway charges is its own business.
    pub fees: Option<String>,
    /// The ISO 4217 codes its portals convert amounts from.
    #[serde(default)]
    pub fiat: Vec<String>,
    /// Whether it hands out management links.
    pub management: bool,
}

/// The terms a gateway takes authorizations and issues invoices under.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayInfoTerms {
    pub max_final_timeout_secs: u64,
    pub max_authorization_secs: u64,
    pub default_invoice_expiry_secs: u64,
}

/// The preimage servers a gateway takes authorizations naming.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AcceptedPreimageServers {
    pub accept_any: bool,
    pub accepted: Vec<AcceptedPreimageServer>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AcceptedPreimageServer {
    pub id: PublicKey,
    pub relay: Option<String>,
    pub name: Option<String>,
}

/// How a payee asks to be shown to payers. Its own claims: only its key
/// is authenticated.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayeeProfile {
    pub name: Option<String>,
    /// An `https:` or `data:image/` URL.
    pub image: Option<String>,
    pub message: Option<String>,
}

impl PayeeProfile {
    pub const MAX_NAME_CHARS: usize = 80;
    pub const MAX_MESSAGE_CHARS: usize = 640;
    pub const MAX_IMAGE_BYTES: usize = 64 * 1024;

    /// Within the limits: texts cut, and an unusable image dropped.
    pub fn cleaned(self) -> Self {
        let cut = |text: Option<String>, max: usize| {
            text.map(|text| text.trim().chars().take(max).collect::<String>())
                .filter(|text| !text.is_empty())
        };
        Self {
            name: cut(self.name, Self::MAX_NAME_CHARS),
            image: self.image.filter(|url| Self::usable_image(url)),
            message: cut(self.message, Self::MAX_MESSAGE_CHARS),
        }
    }

    pub fn usable_image(url: &str) -> bool {
        (url.starts_with("https://") || url.starts_with("data:image/"))
            && url.len() <= Self::MAX_IMAGE_BYTES
    }
}

/// A standing authorization the gateway took.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayRegistration {
    /// Its id.
    pub authorization: Bytes32,
    /// A bearer link to the gateway's own settings for the payee, if it
    /// hands them out (see `SPEC.md`, 5.6).
    pub management: Option<String>,
    /// The payee's default portal, a `cop:` URI (see `SPEC.md`, 5.5.4),
    /// unless it is turned off.
    pub portal: Option<String>,
}

/// What a gateway answers [`GatewayRequest::GatewayPayee`] with.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayPayee {
    pub authorizations: Vec<AuthorizationSummary>,
    /// Whether an invoice can be made now.
    pub accepting: bool,
    /// As in [`GatewayRegistration::portal`].
    pub portal: Option<String>,
    pub profile: Option<PayeeProfile>,
}

/// The public terms of a standing authorization.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorizationSummary {
    pub id: Bytes32,
    pub valid_until: u64,
    pub min_amount_msat: u64,
    pub max_amount_msat: u64,
    pub description: Option<String>,
    pub networks: Vec<NetworkId>,
}

impl AuthorizationSummary {
    pub fn of(authorization: &PayeeGatewayReceiveAuthorization) -> Result<Self, String> {
        Ok(Self {
            id: authorization.id()?,
            valid_until: authorization.valid_until,
            min_amount_msat: authorization.min_amount_msat,
            max_amount_msat: authorization.max_amount_msat,
            description: authorization.description.clone(),
            networks: authorization
                .destinations
                .iter()
                .map(|destination| destination.network().clone())
                .collect(),
        })
    }
}

/// What [`GatewayRequest::GatewayManagement`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ManagementAction {
    Rotate,
    Revoke,
}

/// An HTLC a gateway funded to a payee, as it reports it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayHtlc {
    pub payment_hash: Bytes32,
    pub network: NetworkId,
    pub amount_msat: u64,
    /// Unknown while it is being funded.
    pub expiry: Option<u64>,
    pub descriptor: Option<HtlcDescriptor>,
    pub state: GatewayHtlcState,
    /// Why it failed, if so.
    pub reason: Option<String>,
    pub at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GatewayHtlcState {
    Funded,
    Released,
    Claimed,
    Refunded,
    Failed,
}

/// Payee to gateway: issue an invoice for the hash the preimage server
/// group issued it under `authorization`, which the payee then signs
/// too.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayInvoiceRequest {
    /// A single authorization.
    pub authorization: PayeeGatewayReceiveAuthorization,
    /// Hints for reaching the authorization's preimage servers.
    pub preimage_server_addrs: Vec<PeerAddr>,
    pub issuances: Vec<PreimageIssuance>,
    pub expires_at: u64,
    pub description: Option<String>,
    pub metadata: Option<Metadata>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_read_as_the_spec_writes_them() {
        let info: PreimageRequest = serde_json::from_str(r#"{"Info": {}}"#).unwrap();
        assert!(matches!(info, PreimageRequest::Info {}));
        assert_eq!(
            serde_json::to_string(&GatewayRequest::Info {}).unwrap(),
            r#"{"Info":{}}"#
        );
        let management: GatewayRequest =
            serde_json::from_str(r#"{"GatewayManagement": {"action": "rotate"}}"#).unwrap();
        assert!(matches!(
            management,
            GatewayRequest::GatewayManagement {
                action: ManagementAction::Rotate
            }
        ));
        let released =
            serde_json::to_value(PreimageResponse::PreimageReleased(Ok(Bytes32([1; 32])))).unwrap();
        assert_eq!(released["PreimageReleased"]["Ok"], "01".repeat(32));
    }

    #[test]
    fn profiles_are_cut_to_the_limits() {
        let profile = PayeeProfile {
            name: Some(format!("  {}", "é".repeat(100))),
            image: Some("http://example.com/me.png".into()),
            message: Some("  ".into()),
        }
        .cleaned();
        assert_eq!(profile.name.unwrap().chars().count(), 80);
        assert!(profile.image.is_none() && profile.message.is_none());
    }
}
