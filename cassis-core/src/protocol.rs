//! Wire messages exchanged between payer, routers and payee.
//!
//! A payment over a route of `n` routers runs:
//!
//! 1. **PREPARE** every router concurrently. Each checks the terms and
//!    its liquidity, and answers with the [`InvoiceTarget`] its incoming
//!    HTLC must be locked to. The payee gets a [`PreparePayee`] at the
//!    same time, announcing the HTLC it will be COMMITted, and may
//!    refuse the payment before anything is funded.
//! 2. The payer funds the first HTLC, then **EXECUTE**s the routers in
//!    order: each verifies its incoming HTLC, funds its outgoing one to
//!    the next target and returns that HTLC's descriptor.
//! 3. **COMMIT** to the payee with the last descriptor: the payee
//!    verifies and claims its HTLC and returns the preimage.
//! 4. **SETTLE** fans the preimage out to the routers so each can claim
//!    its incoming HTLC immediately (they also watch for it on-chain).
//!
//! **DISCARD** releases PREPARE reservations of an aborted attempt.
//!
//! A router may charge upfront fees (see
//! [`RouteAnnouncement::upfront_always_outgoing_fee_msat`](crate::routing::RouteAnnouncement::upfront_always_outgoing_fee_msat)
//! and
//! [`upfront_failure_fee_msat`](crate::routing::RouteAnnouncement::upfront_failure_fee_msat))
//! from credits the payer holds with it, for every hop it EXECUTEs
//! and funds an outgoing HTLC for, whether the payment then succeeds or
//! not (see [`FailReason::keeps_upfront_fee`]), less the failure fee
//! ([`UpfrontTerms::failure_fee_msat`]) and the part of the hold fee
//! ([`UpfrontTerms::hold_fee_msat`]) for the time left once the hop
//! settles.
//! PREPARE answers with the payer's credits ([`Prepared::upfront`]) and,
//! when they fall short, with what adding to them takes: the payer pays
//! the router an invoice it builds itself from an [`UpfrontMetadata`]
//! and its hash. The payer may also have a hop's incoming HTLC carry
//! more, [`Prepare::upfront_refueling_msat`], which the router adds to
//! the credits once the hop settles.
//!
//! Every request is one JSON message on its own stream, answered by
//! exactly one [`Response`]. EXECUTE and COMMIT may have to wait for
//! their incoming HTLC to become final (a confirmation, say): they then
//! answer [`Response::Pending`] and keep working, and the payer repeats
//! the same request until it gets the outcome.

use crate::network::{HtlcDescriptor, InvoiceTarget, NetworkId};
use crate::offline::{
    PayeeGatewayReceiveAuthorization, PayeeGatewayReceiveAuthorizationKind, PreimageIssuance,
    Signature, endpoint_public_key,
};
use crate::primitives::{Bytes32, OperationId};
use crate::signing::SigningMessage;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use iroh_base::PublicKey;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;

/// Protocol identifier of the payment requests (see [`Hop`]).
pub const ALPN: &[u8] = b"cassis-hop/13";

/// The payment requests between payers, routers and payees, on
/// [`ALPN`].
pub struct Hop;

impl crate::transport::Service for Hop {
    const ALPN: &'static [u8] = ALPN;
    type Request = Request;
    type Response = Response;

    fn error(reason: String) -> Response {
        Response::Error(reason)
    }
}

/// Most bytes [`Metadata`] may hold.
pub const MAX_METADATA_BYTES: usize = 128 * 1024;

/// Arbitrary payload the payee attaches to an invoice, handed back to it
/// with PREPARE and COMMIT. Base64 on the wire; at most
/// [`MAX_METADATA_BYTES`], checked when decoding too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata(Vec<u8>);

impl Metadata {
    pub fn new(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.len() > MAX_METADATA_BYTES {
            return Err(format!(
                "metadata is {} bytes, at most {MAX_METADATA_BYTES} allowed",
                bytes.len()
            ));
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// SHA-256 of the bytes: what a [`PreimageIssuance`] commits to.
    pub fn hash(&self) -> Bytes32 {
        use sha2::{Digest, Sha256};
        Bytes32(Sha256::digest(&self.0).into())
    }
}

impl Serialize for Metadata {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Metadata {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        // Refuse oversized payloads before decoding them.
        if encoded.len() > MAX_METADATA_BYTES.div_ceil(3) * 4 {
            return Err(serde::de::Error::custom(format!(
                "metadata exceeds {MAX_METADATA_BYTES} bytes"
            )));
        }
        let bytes = BASE64
            .decode(encoded)
            .map_err(|e| serde::de::Error::custom(format!("metadata: {e}")))?;
        Self::new(bytes).map_err(serde::de::Error::custom)
    }
}

/// Domain of the message a payee signs an invoice with (see
/// [`Invoice::sign_as_payee`]), so it cannot be mistaken for a
/// signature over anything else.
const PAYEE_SIGNATURE_DOMAIN: &str = "cassis/invoice/payee/v4";
/// Same for a gateway (see [`Invoice::sign_as_gateway`]).
const GATEWAY_SIGNATURE_DOMAIN: &str = "cassis/invoice/gateway/v4";

/// A payment request: the payment terms every invoice carries, plus the
/// [`InvoiceReceiver`] that issued it and carries its signatures.
#[derive(Clone, Debug)]
pub struct Invoice {
    pub body: InvoiceBody,
    pub receiver: InvoiceReceiver,
}

/// The payment terms every invoice carries, whatever its receiver.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InvoiceBody {
    pub payment_hash: Bytes32,
    pub amount_msat: u64,
    pub expires_at: u64,
    /// Networks this invoice can be paid on, each with the target the
    /// payer must lock to there.
    pub networks: Vec<InvoiceNetwork>,
    pub description: Option<String>,
    /// Handed back to the endpoint with PREPARE and COMMIT.
    pub metadata: Option<Metadata>,
    /// Relay the payer reaches the invoice's endpoint through, if known.
    pub iroh_relay: Option<String>,
}

/// The three kinds of invoices, by who issued them and how the payer
/// reaches the payee.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum InvoiceReceiver {
    /// Issued and signed by the payee, which is paid directly at its
    /// own endpoint.
    Direct(DirectReceiver),
    /// Issued by a gateway that is paid in the payee's place, for a
    /// hash the payee got from a preimage server, and signed by both.
    Gateway(GatewayReceiver),
    /// Issued by a gateway alone while the payee is offline, under the
    /// payee's standing [`PayeeGatewayReceiveAuthorization`] and for a hash its
    /// preimage servers vouch for.
    Delegated(DelegatedReceiver),
}

/// A direct invoice's receiver: the payee itself.
#[derive(Clone, Debug)]
pub struct DirectReceiver {
    /// Key of the final payee, which is also the endpoint the payer
    /// talks to.
    pub payee: PublicKey,
    /// By `payee`, over everything else.
    pub payee_signature: Option<Signature>,
}

/// A gateway invoice's receiver: the gateway the payer talks to, and
/// the payee behind it. The payee signs after the gateway, so its
/// signature is absent until it does.
#[derive(Clone, Debug)]
pub struct GatewayReceiver {
    /// Key of the final payee.
    pub payee: PublicKey,
    /// Key of the gateway that is paid in the payee's place, and the
    /// endpoint the payer talks to.
    pub gateway: PublicKey,
    /// By `gateway`, over everything but the signatures.
    pub gateway_signature: Option<Signature>,
    /// By `payee`, over everything but its own signature.
    pub payee_signature: Option<Signature>,
}

/// A delegated invoice's receiver: a gateway issuing alone under the
/// payee's standing authorization.
#[derive(Clone, Debug)]
pub struct DelegatedReceiver {
    /// Key of the final payee.
    pub payee: PublicKey,
    /// Key of the gateway that is paid in the payee's place, and the
    /// endpoint the payer talks to.
    pub gateway: PublicKey,
    /// By `gateway`, over everything but the signatures.
    pub gateway_signature: Option<Signature>,
    /// The word of each of at least the authorization's threshold of
    /// its preimage servers that their group issued `payment_hash` under
    /// `payee_authorization`.
    pub preimage_issuances: Vec<PreimageIssuance>,
    /// The payee's leave for the gateway to issue this invoice, in
    /// place of a payee signature.
    pub payee_authorization: PayeeGatewayReceiveAuthorization,
}

impl InvoiceReceiver {
    /// The iroh endpoint PREPARE and COMMIT are sent to: the payee's, or
    /// the gateway's when there is one.
    pub fn iroh_peer_id(&self) -> &PublicKey {
        match self {
            Self::Direct(receiver) => &receiver.payee,
            Self::Gateway(receiver) => &receiver.gateway,
            Self::Delegated(receiver) => &receiver.gateway,
        }
    }

    /// Key of the final payee, whoever the payer talks to.
    pub fn payee(&self) -> &PublicKey {
        match self {
            Self::Direct(receiver) => &receiver.payee,
            Self::Gateway(receiver) => &receiver.payee,
            Self::Delegated(receiver) => &receiver.payee,
        }
    }

    /// Key of the gateway paid in the payee's place, if any.
    pub fn gateway(&self) -> Option<&PublicKey> {
        match self {
            Self::Direct(_) => None,
            Self::Gateway(receiver) => Some(&receiver.gateway),
            Self::Delegated(receiver) => Some(&receiver.gateway),
        }
    }
}

/// One network an invoice can be paid on.
///
/// Crosses the wire as JSON: `network`, the target as a bare string in
/// that network's own key format (hex, base58, or a BOLT11 invoice),
/// then `incoming_delta_secs` when set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvoiceNetwork {
    pub target: InvoiceTarget,
    /// The receiver's minimum safety margin on this network (see
    /// [`crate::Network::incoming_delta_secs`]): its HTLC must expire at
    /// least this long after COMMIT, and payers give a little more.
    /// The network's default when absent.
    pub incoming_delta_secs: Option<u64>,
}

impl Serialize for InvoiceNetwork {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut entry = serializer.serialize_struct("InvoiceNetwork", 3)?;
        entry.serialize_field("network", self.target.network())?;
        entry.serialize_field("target", &self.target.target_string())?;
        optional_field(&mut entry, "incoming_delta_secs", &self.incoming_delta_secs)?;
        entry.end()
    }
}

impl<'de> Deserialize<'de> for InvoiceNetwork {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = InvoiceNetwork;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a network an invoice can be paid on")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut network = None;
                let mut target = None;
                let mut incoming_delta_secs = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "network" => network = Some(map.next_value()?),
                        "target" => target = Some(map.next_value::<String>()?),
                        "incoming_delta_secs" => incoming_delta_secs = map.next_value()?,
                        _ => {
                            map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                let network = network.ok_or_else(|| de::Error::missing_field("network"))?;
                let target = target.ok_or_else(|| de::Error::missing_field("target"))?;
                Ok(InvoiceNetwork {
                    target: InvoiceTarget::parse(network, &target).map_err(de::Error::custom)?,
                    incoming_delta_secs,
                })
            }
        }

        deserializer.deserialize_struct(
            "InvoiceNetwork",
            &["network", "target", "incoming_delta_secs"],
            Visitor,
        )
    }
}

/// Serialize `value` as field `key` of a struct, or skip it when absent.
fn optional_field<S: SerializeStruct, T: Serialize>(
    serializer: &mut S,
    key: &'static str,
    value: &Option<T>,
) -> Result<(), S::Error> {
    match value {
        Some(value) => serializer.serialize_field(key, value),
        None => serializer.skip_field(key),
    }
}

impl Invoice {
    /// A direct invoice: `body`, signed by `secret` as its payee and
    /// endpoint.
    pub fn direct(body: InvoiceBody, secret: &[u8; 32]) -> Self {
        let payee = endpoint_public_key(secret);
        let mut invoice = Self {
            body,
            receiver: InvoiceReceiver::Direct(DirectReceiver {
                payee,
                payee_signature: None,
            }),
        };
        invoice
            .sign_as_payee(secret)
            .expect("a direct invoice signs for its own payee");
        invoice
    }

    /// A gateway invoice for `payee`, signed by `secret` as the
    /// gateway. The payee signs it later.
    pub fn gateway_invoice(body: InvoiceBody, payee: PublicKey, secret: &[u8; 32]) -> Self {
        let gateway = endpoint_public_key(secret);
        let mut invoice = Self {
            body,
            receiver: InvoiceReceiver::Gateway(GatewayReceiver {
                payee,
                gateway,
                gateway_signature: None,
                payee_signature: None,
            }),
        };
        invoice
            .sign_as_gateway(secret)
            .expect("a gateway invoice signs for its own gateway");
        invoice
    }

    /// A delegated invoice for `payee`, issued and signed by `secret` as
    /// the gateway under `payee_authorization`.
    pub fn delegated(
        body: InvoiceBody,
        payee: PublicKey,
        secret: &[u8; 32],
        preimage_issuances: Vec<PreimageIssuance>,
        payee_authorization: PayeeGatewayReceiveAuthorization,
    ) -> Self {
        let gateway = endpoint_public_key(secret);
        let mut invoice = Self {
            body,
            receiver: InvoiceReceiver::Delegated(DelegatedReceiver {
                payee,
                gateway,
                gateway_signature: None,
                preimage_issuances,
                payee_authorization,
            }),
        };
        invoice
            .sign_as_gateway(secret)
            .expect("a delegated invoice signs for its own gateway");
        invoice
    }

    /// Sign as the payee whose secret is `secret`. A direct invoice must
    /// name that same key as its payee; a gateway's invoice must already
    /// name it as its payee, and the signature covers the gateway's.
    /// Delegated invoices carry no payee signature.
    pub fn sign_as_payee(&mut self, secret: &[u8; 32]) -> Result<(), String> {
        let payee = endpoint_public_key(secret);
        match &self.receiver {
            InvoiceReceiver::Direct(receiver) if receiver.payee != payee => {
                return Err("invoice names another payee than the signing key's".into());
            }
            InvoiceReceiver::Gateway(receiver) if receiver.payee != payee => {
                return Err("the gateway issued the invoice for another payee".into());
            }
            InvoiceReceiver::Delegated(_) => {
                return Err("a delegated invoice carries no payee signature".into());
            }
            _ => {}
        }
        let signature = Signature::sign(secret, &self.payee_message());
        match &mut self.receiver {
            InvoiceReceiver::Direct(receiver) => receiver.payee_signature = Some(signature),
            InvoiceReceiver::Gateway(receiver) => receiver.payee_signature = Some(signature),
            InvoiceReceiver::Delegated(_) => unreachable!(),
        }
        Ok(())
    }

    /// Sign as the gateway whose secret is `secret`. The invoice must
    /// already name that key as its gateway; the signature covers the
    /// payee too.
    pub fn sign_as_gateway(&mut self, secret: &[u8; 32]) -> Result<(), String> {
        let gateway = endpoint_public_key(secret);
        match &self.receiver {
            InvoiceReceiver::Direct(_) => {
                return Err("a direct invoice has no gateway".into());
            }
            InvoiceReceiver::Gateway(receiver) if receiver.gateway != gateway => {
                return Err("invoice names another gateway than the signing key's".into());
            }
            InvoiceReceiver::Delegated(receiver) if receiver.gateway != gateway => {
                return Err("invoice names another gateway than the signing key's".into());
            }
            _ => {}
        }
        let signature = Signature::sign(secret, &self.gateway_message());
        match &mut self.receiver {
            InvoiceReceiver::Direct(_) => unreachable!(),
            InvoiceReceiver::Gateway(receiver) => receiver.gateway_signature = Some(signature),
            InvoiceReceiver::Delegated(receiver) => receiver.gateway_signature = Some(signature),
        }
        Ok(())
    }

    /// Check the invoice is signed as its receiver requires:
    ///
    /// * [`InvoiceReceiver::Direct`]: signed by the payee.
    /// * [`InvoiceReceiver::Gateway`]: signed by the gateway (over the
    ///   payee too) and by the payee (over the gateway's signature).
    /// * [`InvoiceReceiver::Delegated`]: signed by the gateway; the
    ///   payee signed no invoice but a standing authorization naming
    ///   this gateway and a preimage server group, whose terms the
    ///   invoice meets, and enough servers of the group each vouch for
    ///   its hash and amount.
    ///
    /// Decoding drops unknown fields, and the signatures cover every
    /// field of a version that knew them, so an invoice carrying fields
    /// this version does not know fails to verify.
    pub fn verify(&self) -> Result<(), String> {
        match &self.receiver {
            InvoiceReceiver::Direct(receiver) => {
                let signature = receiver
                    .payee_signature
                    .ok_or("invoice is not signed by its payee")?;
                signature
                    .verify(&receiver.payee, &self.payee_message())
                    .map_err(|_| "invalid invoice signature by the payee".to_string())
            }
            InvoiceReceiver::Gateway(receiver) => {
                if receiver.payee == receiver.gateway {
                    return Err("the payee cannot be its own gateway".into());
                }
                let signature = receiver
                    .gateway_signature
                    .ok_or("invoice is not signed by its gateway")?;
                signature
                    .verify(&receiver.gateway, &self.gateway_message())
                    .map_err(|_| "invalid invoice signature by the gateway".to_string())?;
                let signature = receiver
                    .payee_signature
                    .ok_or("invoice is not signed by its payee")?;
                signature
                    .verify(&receiver.payee, &self.payee_message())
                    .map_err(|_| "invalid invoice signature by the payee".to_string())
            }
            InvoiceReceiver::Delegated(receiver) => {
                if receiver.payee == receiver.gateway {
                    return Err("the payee cannot be its own gateway".into());
                }
                let signature = receiver
                    .gateway_signature
                    .ok_or("invoice is not signed by its gateway")?;
                signature
                    .verify(&receiver.gateway, &self.gateway_message())
                    .map_err(|_| "invalid invoice signature by the gateway".to_string())?;
                let authorization = &receiver.payee_authorization;
                authorization.verify()?;
                if authorization.kind != PayeeGatewayReceiveAuthorizationKind::Standing {
                    return Err(
                        "the payee's authorization does not let the gateway issue invoices".into(),
                    );
                }
                if authorization.payee != receiver.payee {
                    return Err("the payee's authorization is another payee's".into());
                }
                if authorization.gateway != receiver.gateway {
                    return Err("the payee's authorization names another gateway".into());
                }
                if !authorization.allows_amount(self.body.amount_msat) {
                    return Err("the payee did not authorize this amount".into());
                }
                if !authorization.allows_description(self.body.description.as_deref()) {
                    return Err(
                        "the invoice does not carry the description the payee authorized".into(),
                    );
                }
                if self.body.expires_at > authorization.valid_until
                    || self.body.expires_at <= authorization.valid_from
                {
                    return Err("invoice expires outside the payee's authorization".into());
                }
                // The metadata is for the gateway (or the payee): the
                // payer only carries it back, unread.
                authorization.check_issuances(
                    &receiver.preimage_issuances,
                    &self.body.payment_hash,
                    self.body.amount_msat,
                )
            }
        }
    }

    /// What the payee signs: the invoice's terms and, on a gateway
    /// invoice, the gateway's signature (as an option: the payee signs
    /// after the gateway). See [`Invoice::write_terms`].
    fn payee_message(&self) -> Vec<u8> {
        let mut message = SigningMessage::new(PAYEE_SIGNATURE_DOMAIN);
        self.write_terms(&mut message);
        if let InvoiceReceiver::Gateway(receiver) = &self.receiver {
            message.option(receiver.gateway_signature.as_ref(), |message, signature| {
                message.raw(&signature.0)
            });
        }
        message.into_bytes()
    }

    /// What the gateway signs: the invoice's terms. See
    /// [`Invoice::write_terms`].
    fn gateway_message(&self) -> Vec<u8> {
        let mut message = SigningMessage::new(GATEWAY_SIGNATURE_DOMAIN);
        self.write_terms(&mut message);
        message.into_bytes()
    }

    /// Every field but the signatures, in [`crate::signing`]'s encoding:
    ///
    /// ```text
    /// bytes32 payment hash
    /// u64     amount msat
    /// u64     expires at (unix seconds)
    /// count   networks, each:
    ///   str     network id
    ///   target  what the payer locks to there
    ///   option  u64  incoming delta secs
    /// option  str    description
    /// option  bytes  metadata
    /// option  str    iroh relay
    /// u8      receiver: 0 direct, 1 gateway, 2 delegated
    /// key     payee
    /// -- gateway and delegated:
    /// key     gateway
    /// -- delegated:
    /// u8      preimage threshold
    /// count   preimage servers, each: key
    /// bytes32 payee authorization id
    /// sig     payee authorization signature
    /// count   issuances, each:
    ///   key     preimage server
    ///   bytes32 authorization id
    ///   bytes32 payment hash
    ///   u64     amount msat
    ///   option  bytes32  metadata hash
    ///   option  bytes    server data
    ///   sig     signature
    /// ```
    fn write_terms(&self, message: &mut SigningMessage) {
        let body = &self.body;
        message
            .bytes32(&body.payment_hash)
            .u64(body.amount_msat)
            .u64(body.expires_at)
            .count(body.networks.len());
        for entry in &body.networks {
            message
                .invoice_target(&entry.target)
                .option(entry.incoming_delta_secs, SigningMessage::u64);
        }
        message
            .option(body.description.as_deref(), SigningMessage::str)
            .option(
                body.metadata.as_ref().map(Metadata::as_bytes),
                SigningMessage::bytes,
            )
            .option(body.iroh_relay.as_deref(), SigningMessage::str);
        match &self.receiver {
            InvoiceReceiver::Direct(receiver) => {
                message.u8(0).key(&receiver.payee);
            }
            InvoiceReceiver::Gateway(receiver) => {
                message.u8(1).key(&receiver.payee).key(&receiver.gateway);
            }
            InvoiceReceiver::Delegated(receiver) => {
                let authorization = &receiver.payee_authorization;
                message
                    .u8(2)
                    .key(&receiver.payee)
                    .key(&receiver.gateway)
                    .u8(authorization.preimage_threshold)
                    .count(authorization.preimage_servers.len());
                for server in &authorization.preimage_servers {
                    message.key(server);
                }
                message
                    .bytes32(&authorization.digest())
                    .raw(&authorization.signature.0)
                    .count(receiver.preimage_issuances.len());
                for issuance in &receiver.preimage_issuances {
                    message
                        .key(&issuance.preimage_server)
                        .bytes32(&issuance.authorization)
                        .bytes32(&issuance.payment_hash)
                        .u64(issuance.amount_msat)
                        .option(issuance.metadata_hash.as_ref(), SigningMessage::bytes32)
                        .option(
                            issuance.server_data.as_ref().map(Metadata::as_bytes),
                            SigningMessage::bytes,
                        )
                        .raw(&issuance.signature.0);
                }
            }
        }
    }

    /// Target the payer must lock to when paying on `network`.
    pub fn target_for(&self, network: &NetworkId) -> Option<&InvoiceTarget> {
        self.body
            .networks
            .iter()
            .find(|entry| entry.target.network() == network)
            .map(|entry| &entry.target)
    }

    /// The receiver's minimum safety margin when paid on `network`.
    pub fn incoming_delta_for(&self, network: &NetworkId) -> u64 {
        self.body
            .networks
            .iter()
            .find(|entry| entry.target.network() == network)
            .and_then(|entry| entry.incoming_delta_secs)
            .unwrap_or_else(|| network.default_incoming_delta())
    }
}

/// An [`Invoice`] crosses the wire as flat JSON, so its bytes do not
/// depend on how the Rust model is nested: the body's fields, then
/// `iroh_peer_id` (derived from the receiver, kept for compatibility)
/// and the receiver's fields, each present only when its kind has it.
impl Serialize for Invoice {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let body = &self.body;
        let (
            payee,
            payee_signature,
            gateway,
            gateway_signature,
            preimage_issuances,
            payee_authorization,
        ) = match &self.receiver {
            InvoiceReceiver::Direct(receiver) => (
                &receiver.payee,
                &receiver.payee_signature,
                None,
                &None,
                None,
                None,
            ),
            InvoiceReceiver::Gateway(receiver) => (
                &receiver.payee,
                &receiver.payee_signature,
                Some(&receiver.gateway),
                &receiver.gateway_signature,
                None,
                None,
            ),
            InvoiceReceiver::Delegated(receiver) => (
                &receiver.payee,
                &None,
                Some(&receiver.gateway),
                &receiver.gateway_signature,
                Some(&receiver.preimage_issuances),
                Some(&receiver.payee_authorization),
            ),
        };
        let mut invoice = serializer.serialize_struct("Invoice", 14)?;
        invoice.serialize_field("payment_hash", &body.payment_hash)?;
        invoice.serialize_field("amount_msat", &body.amount_msat)?;
        invoice.serialize_field("expires_at", &body.expires_at)?;
        invoice.serialize_field("networks", &body.networks)?;
        invoice.serialize_field("description", &body.description)?;
        optional_field(&mut invoice, "metadata", &body.metadata)?;
        invoice.serialize_field("iroh_peer_id", &self.receiver.iroh_peer_id().to_string())?;
        optional_field(&mut invoice, "iroh_relay", &body.iroh_relay)?;
        invoice.serialize_field("payee", payee)?;
        optional_field(&mut invoice, "payee_signature", payee_signature)?;
        optional_field(&mut invoice, "gateway", &gateway)?;
        optional_field(&mut invoice, "gateway_signature", gateway_signature)?;
        optional_field(&mut invoice, "preimage_issuances", &preimage_issuances)?;
        optional_field(&mut invoice, "payee_authorization", &payee_authorization)?;
        invoice.end()
    }
}

/// Reads what [`Invoice`]'s `Serialize` writes, classifying the receiver
/// by the fields present.
impl<'de> Deserialize<'de> for Invoice {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        const FIELDS: &[&str] = &[
            "payment_hash",
            "amount_msat",
            "expires_at",
            "networks",
            "description",
            "metadata",
            "iroh_peer_id",
            "iroh_relay",
            "payee",
            "payee_signature",
            "gateway",
            "gateway_signature",
            "preimage_issuances",
            "payee_authorization",
        ];

        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Invoice;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an invoice")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Invoice, A::Error> {
                let mut payment_hash = None;
                let mut amount_msat = None;
                let mut expires_at = None;
                let mut networks = None;
                let mut description = None;
                let mut metadata = None;
                let mut iroh_peer_id: Option<String> = None;
                let mut iroh_relay = None;
                let mut payee: Option<PublicKey> = None;
                let mut payee_signature = None;
                let mut gateway: Option<PublicKey> = None;
                let mut gateway_signature = None;
                let mut preimage_issuances = None;
                let mut payee_authorization = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "payment_hash" => payment_hash = Some(map.next_value()?),
                        "amount_msat" => amount_msat = Some(map.next_value()?),
                        "expires_at" => expires_at = Some(map.next_value()?),
                        "networks" => networks = Some(map.next_value()?),
                        "description" => description = map.next_value()?,
                        "metadata" => metadata = map.next_value()?,
                        "iroh_peer_id" => iroh_peer_id = map.next_value()?,
                        "iroh_relay" => iroh_relay = map.next_value()?,
                        "payee" => payee = map.next_value()?,
                        "payee_signature" => payee_signature = map.next_value()?,
                        "gateway" => gateway = map.next_value()?,
                        "gateway_signature" => gateway_signature = map.next_value()?,
                        "preimage_issuances" => preimage_issuances = map.next_value()?,
                        "payee_authorization" => payee_authorization = map.next_value()?,
                        _ => {
                            map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                let invalid = |reason: &str| de::Error::custom(reason);
                let body = InvoiceBody {
                    payment_hash: payment_hash
                        .ok_or_else(|| de::Error::missing_field("payment_hash"))?,
                    amount_msat: amount_msat
                        .ok_or_else(|| de::Error::missing_field("amount_msat"))?,
                    expires_at: expires_at.ok_or_else(|| de::Error::missing_field("expires_at"))?,
                    networks: networks.ok_or_else(|| de::Error::missing_field("networks"))?,
                    description,
                    metadata,
                    iroh_relay,
                };
                let payee = payee.ok_or_else(|| invalid("invoice names no payee"))?;
                let named = iroh_peer_id
                    .map(|named| {
                        named
                            .parse::<PublicKey>()
                            .map_err(|e| de::Error::custom(format!("invoice endpoint: {e}")))
                    })
                    .transpose()?;
                let receiver = if let Some(gateway) = gateway {
                    if gateway == payee {
                        return Err(invalid("the payee cannot be its own gateway"));
                    }
                    if named.is_some_and(|named| named != gateway) {
                        return Err(invalid("invoice names another endpoint than its gateway"));
                    }
                    if let Some(authorization) = payee_authorization {
                        if payee_signature.is_some() {
                            return Err(invalid(
                                "an invoice under a payee authorization carries a payee signature",
                            ));
                        }
                        InvoiceReceiver::Delegated(DelegatedReceiver {
                            payee,
                            gateway,
                            gateway_signature,
                            preimage_issuances: preimage_issuances.ok_or_else(|| {
                                invalid("invoice carries no issuance of its payment hash")
                            })?,
                            payee_authorization: authorization,
                        })
                    } else {
                        if preimage_issuances.is_some() {
                            return Err(invalid(
                                "a payee-signed gateway invoice carries preimage server fields",
                            ));
                        }
                        InvoiceReceiver::Gateway(GatewayReceiver {
                            payee,
                            gateway,
                            gateway_signature,
                            payee_signature,
                        })
                    }
                } else {
                    if gateway_signature.is_some()
                        || preimage_issuances.is_some()
                        || payee_authorization.is_some()
                    {
                        return Err(invalid(
                            "an invoice without a gateway carries gateway fields",
                        ));
                    }
                    if named.is_some_and(|named| named != payee) {
                        return Err(invalid("invoice names another endpoint than its payee"));
                    }
                    InvoiceReceiver::Direct(DirectReceiver {
                        payee,
                        payee_signature,
                    })
                };
                Ok(Invoice { body, receiver })
            }
        }

        deserializer.deserialize_struct("Invoice", FIELDS, Visitor)
    }
}

/// Ask a router to reserve a hop: receive `amount_msat` on
/// `incoming_network` locked until `incoming_expiry`, forward
/// `outgoing_amount_msat` on `outgoing_network` locked until
/// `outgoing_expiry`, and keep `upfront_refueling_msat` of what it
/// receives for the payer's upfront credits. The router's conditional
/// fees are `amount_msat` less both.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prepare {
    pub payment_hash: Bytes32,
    pub operation_id: OperationId,
    pub amount_msat: u64,
    pub outgoing_amount_msat: u64,
    pub incoming_network: NetworkId,
    pub outgoing_network: NetworkId,
    pub incoming_expiry: u64,
    pub outgoing_expiry: u64,
    /// Part of `amount_msat`, in msat, that the router adds to the
    /// payer's upfront credits once the hop settles, so only if the
    /// whole payment completes. It is neither forwarded nor a fee.
    #[serde(default)]
    pub upfront_refueling_msat: u64,
    /// What the payer does not know the outcome of yet, for the router
    /// to report on in [`UpfrontTerms`].
    #[serde(default)]
    pub upfront_pending: UpfrontPending,
}

/// Most entries of an [`UpfrontPending`].
pub const MAX_UPFRONT_PENDING: usize = 256;

/// Changes to its credits with a router a payer is not sure of.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpfrontPending {
    /// Payments made to buy credits, by payment hash.
    pub payments: Vec<Bytes32>,
    /// Hops EXECUTEd.
    pub operations: Vec<OperationId>,
}

impl UpfrontPending {
    pub fn len(&self) -> usize {
        self.payments.len() + self.operations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What a hop changed in the payer's credits so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpfrontCharge {
    pub operation_id: OperationId,
    pub charged_msat: u64,
    /// Fees given back, and the refueling once credited.
    pub given_back_msat: u64,
    /// Neither changes anymore.
    pub closed: bool,
}

/// A router's answer to a [`Prepare`] it accepts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prepared {
    /// What the hop's incoming HTLC must be locked to.
    pub target: InvoiceTarget,
    /// The margin the router needs to be paid upfront credits there, like
    /// [`InvoiceNetwork::incoming_delta_secs`].
    #[serde(default)]
    pub incoming_delta_secs: Option<u64>,
    /// What EXECUTE charges from the payer's upfront credits, and how
    /// they stand.
    pub upfront: UpfrontTerms,
}

/// The upfront payment parameters of a hop, from its router's answer
/// to a [`Prepare`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpfrontTerms {
    /// What EXECUTE charges for the hop whatever comes of it, in msat,
    /// at most the announced `upfront_always_outgoing_fee`.
    pub always_outgoing_fee_msat: u64,
    /// What EXECUTE charges on top, in msat, at most the announced
    /// `upfront_failure_fee`: it pays for refunding the outgoing HTLC,
    /// so it is given back to the credits as soon as the router learns
    /// the preimage, since a hop that settles never refunds.
    pub failure_fee_msat: u64,
    /// What EXECUTE charges on top, in msat, for locking the router's
    /// funds until the outgoing expiry, at most the announced
    /// `upfront_hold_fee` for that long. Once the router learns the
    /// preimage it gives back the part for the time left.
    #[serde(default)]
    pub hold_fee_msat: u64,
    /// Which of [`UpfrontPending::payments`] are part of
    /// [`UpfrontTerms::credits_msat`].
    #[serde(default)]
    pub credited: Vec<Bytes32>,
    /// What those of [`UpfrontPending::operations`] the router EXECUTEd
    /// changed in [`UpfrontTerms::credits_msat`].
    #[serde(default)]
    pub charges: Vec<UpfrontCharge>,
    /// The payer's credits with the router, in msat: what it bought,
    /// less what the hops it EXECUTEd were charged. The PREPAREs still
    /// waiting for their EXECUTE hold their upfront fee out of them
    /// without changing this figure.
    pub credits_msat: u64,
    /// When the credits left over by the other PREPAREs' holds do not
    /// cover [`UpfrontTerms::fee_msat`]: the hash to pay the router
    /// under to add to them, with [`UpfrontTerms::payment_metadata`].
    /// The hop is reserved anyway, but its EXECUTE fails unless the
    /// credits cover it by then.
    pub payment_hash: Option<Bytes32>,
    /// An [`UpfrontMetadata`] without its amount, whose preimage hashes
    /// to [`UpfrontTerms::payment_hash`].
    pub payment_metadata: Option<Metadata>,
}

impl UpfrontTerms {
    /// What EXECUTE charges from the credits: all three fees.
    pub fn fee_msat(&self) -> u64 {
        self.always_outgoing_fee_msat
            .saturating_add(self.failure_fee_msat)
            .saturating_add(self.hold_fee_msat)
    }

    /// What to pay the router to add `amount_msat` to the payer's
    /// credits: the payment hash, and the metadata of the invoice the
    /// payer builds for it.
    pub fn payment(&self, amount_msat: u64) -> Result<(Bytes32, Metadata), String> {
        let (Some(hash), Some(metadata)) = (self.payment_hash, &self.payment_metadata) else {
            return Err("the router named no upfront payment".into());
        };
        let issued = UpfrontMetadata::decode(metadata.as_bytes())
            .ok_or("the router's upfront payment metadata is not one")?;
        Ok((
            hash,
            UpfrontMetadata {
                amount_msat: Some(amount_msat),
                ..issued
            }
            .encode(),
        ))
    }
}

/// Bytes the metadata of an upfront payment starts with.
pub const UPFRONT_METADATA_MAGIC: &[u8; 16] = b"cassis/upfront/1";

/// The metadata of an invoice paying a router to add to the payer's
/// credits: [`UPFRONT_METADATA_MAGIC`], a random nonce, and the amount
/// the payer chose, as a big-endian `u64`, which the router hands out
/// without (see [`UpfrontTerms`]). The preimage is the SHA-256 of the magic,
/// the nonce and a secret only the router holds, so the router needs
/// no record of the hashes it hands out, and tells an upfront payment
/// from any other by its metadata alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpfrontMetadata {
    pub nonce: Bytes32,
    pub amount_msat: Option<u64>,
}

impl UpfrontMetadata {
    /// A fresh nonce, without an amount yet.
    pub fn random() -> Self {
        Self {
            nonce: Bytes32::random(),
            amount_msat: None,
        }
    }

    pub fn encode(&self) -> Metadata {
        let mut bytes = UPFRONT_METADATA_MAGIC.to_vec();
        bytes.extend_from_slice(&self.nonce.0);
        if let Some(amount) = self.amount_msat {
            bytes.extend_from_slice(&amount.to_be_bytes());
        }
        Metadata::new(bytes).expect("upfront metadata is short")
    }

    /// `None` when `bytes` are not upfront metadata.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(UPFRONT_METADATA_MAGIC.as_slice())?;
        let (nonce, amount) = rest.split_first_chunk::<32>()?;
        let amount_msat = match amount.len() {
            0 => None,
            8 => Some(u64::from_be_bytes(amount.try_into().expect("8 bytes"))),
            _ => return None,
        };
        Some(Self {
            nonce: Bytes32(*nonce),
            amount_msat,
        })
    }

    /// The preimage of the payment, which only the holder of `secret`
    /// can work out. The amount is not covered: the hash is handed out
    /// before the payer chooses it.
    pub fn preimage(&self, secret: &[u8; 32]) -> Bytes32 {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(UPFRONT_METADATA_MAGIC);
        hasher.update(self.nonce.0);
        hasher.update(secret);
        Bytes32(hasher.finalize().into())
    }
}

/// The incoming HTLC of a prepared hop is funded: verify it and fund
/// the outgoing HTLC to `outgoing_target` (the next hop's PREPARE
/// answer, or the payee's invoice target).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Execute {
    pub payment_hash: Bytes32,
    pub operation_id: OperationId,
    pub incoming_descriptor: HtlcDescriptor,
    pub outgoing_target: InvoiceTarget,
}

/// Release the reservation of a PREPARE that will not be executed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Discard {
    pub payment_hash: Bytes32,
    pub operation_id: OperationId,
}

/// Payer to payee, once a route reaching it is planned and before
/// anything is funded: its HTLC will be on `network`, expiring at
/// `expiry`. Informative: nothing is reserved, but the payee may refuse
/// the payment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreparePayee {
    pub payment_hash: Bytes32,
    pub network: NetworkId,
    pub expiry: u64,
    /// The invoice's [`InvoiceBody::metadata`].
    pub metadata: Option<Metadata>,
}

/// Payer to payee: the final HTLC is funded on `network`; claim it and
/// reveal the preimage.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Commit {
    pub payment_hash: Bytes32,
    pub network: NetworkId,
    pub expiry: u64,
    pub descriptor: HtlcDescriptor,
    /// The invoice's [`InvoiceBody::metadata`].
    pub metadata: Option<Metadata>,
}

/// Payer to router: the preimage of an executed hop, so the router can
/// claim its incoming HTLC without waiting to observe it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settle {
    pub operation_id: OperationId,
    pub preimage: Bytes32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Request {
    Prepare(Prepare),
    PreparePayee(PreparePayee),
    Execute(Execute),
    Discard(Discard),
    Commit(Commit),
    Settle(Settle),
}

/// Why a hop failed to forward a payment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailReason {
    /// A network of the hop is not open on the router.
    NetworkUnavailable,
    /// The incoming HTLC did not verify.
    IncomingRejected,
    /// The outgoing expiry passed before the incoming HTLC verified.
    ExpiredWhileVerifying,
    /// The target the router was to fund the outgoing HTLC to is not
    /// valid for its network.
    InvalidOutgoingTarget,
    /// The router could not journal the hop before funding it, so it
    /// did not fund it.
    JournalingFailed,
    /// The outgoing network refused to fund the outgoing HTLC, with this
    /// error (an empty wallet, an unreachable mint, ...).
    OutgoingFundingRefused(String),
    /// A restart interrupted funding the outgoing HTLC: whether it
    /// exists is unknown.
    InterruptedWhileFunding,
    /// The outgoing HTLC was refunded: no preimage came back.
    PreimageNotReceived,
    /// The incoming HTLC could not be claimed before it expired, so
    /// the outgoing one was paid for nothing.
    ClaimFailed,
}

impl std::fmt::Display for FailReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NetworkUnavailable => f.write_str("a network of the hop is not open"),
            Self::IncomingRejected => f.write_str("the incoming HTLC was rejected"),
            Self::ExpiredWhileVerifying => {
                f.write_str("the outgoing expiry passed while verifying the incoming HTLC")
            }
            Self::InvalidOutgoingTarget => {
                f.write_str("the outgoing target is not valid for its network")
            }
            Self::JournalingFailed => {
                f.write_str("the router could not journal the hop, so it did not fund it")
            }
            Self::OutgoingFundingRefused(error) => {
                write!(f, "the outgoing network refused to fund the HTLC: {error}")
            }
            Self::InterruptedWhileFunding => f.write_str("interrupted while funding"),
            Self::PreimageNotReceived => f.write_str("no preimage came back: refunded"),
            Self::ClaimFailed => f.write_str("the incoming HTLC could not be claimed in time"),
        }
    }
}

impl FailReason {
    /// Whether the router may have funded the outgoing HTLC, and so
    /// keeps the hop's upfront fee. A hop failing before it funds one
    /// gives the fee back to the payer's credits.
    pub fn keeps_upfront_fee(&self) -> bool {
        match self {
            Self::NetworkUnavailable
            | Self::IncomingRejected
            | Self::ExpiredWhileVerifying
            | Self::InvalidOutgoingTarget
            | Self::JournalingFailed
            | Self::OutgoingFundingRefused(_) => false,
            Self::InterruptedWhileFunding | Self::PreimageNotReceived | Self::ClaimFailed => true,
        }
    }
}

// One per request, so the size of its largest variant does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Response {
    /// Target to lock the hop's incoming HTLC to, with the payer's
    /// upfront credits, or why the hop refuses.
    Prepared(Result<Prepared, String>),
    /// The payee expects the announced HTLC, or why it refuses.
    PayeePrepared(Result<(), String>),
    /// Descriptor of the hop's freshly funded outgoing HTLC.
    Executed(HtlcDescriptor),
    Discarded,
    /// The preimage the payee claimed with.
    Committed(Bytes32),
    Settled,
    /// EXECUTE or COMMIT accepted and still in progress: repeat the
    /// request to learn its outcome.
    Pending,
    /// EXECUTE's hop is over without having forwarded the payment.
    HopFailed(FailReason),
    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offline::{GatewayMetadata, GatewayTerms};

    #[test]
    fn upfront_metadata_round_trips_with_and_without_its_amount() {
        let issued = UpfrontMetadata::random();
        let encoded = issued.encode();
        assert_eq!(UpfrontMetadata::decode(encoded.as_bytes()), Some(issued));
        let terms = UpfrontTerms {
            always_outgoing_fee_msat: 800,
            failure_fee_msat: 200,
            hold_fee_msat: 0,
            credited: Vec::new(),
            charges: Vec::new(),
            credits_msat: 0,
            payment_hash: Some(issued.preimage(&[9; 32]).sha256()),
            payment_metadata: Some(encoded),
        };
        assert_eq!(terms.fee_msat(), 1_000);
        let (hash, paid) = terms.payment(20_000).unwrap();
        let paid = UpfrontMetadata::decode(paid.as_bytes()).unwrap();
        assert_eq!(paid.amount_msat, Some(20_000));
        // The amount does not change the preimage.
        assert_eq!(paid.preimage(&[9; 32]).sha256(), hash);
        assert_ne!(paid.preimage(&[8; 32]).sha256(), hash);
        assert_eq!(UpfrontMetadata::decode(b"order 42"), None);
        assert_eq!(
            UpfrontMetadata::decode(&paid.encode().as_bytes()[..50]),
            None
        );
    }

    #[test]
    fn requests_round_trip_through_json() {
        let request = Request::Execute(Execute {
            payment_hash: Bytes32([0x42; 32]),
            operation_id: OperationId::random(),
            incoming_descriptor: HtlcDescriptor::Cashu {
                proofs_b64: vec!["eyJhbW91bnQiOjF9".into()],
                target: ritualistic::SecretKey::from_bytes([3; 32])
                    .unwrap()
                    .pubkey(),
            },
            outgoing_target: InvoiceTarget::Lightning {
                network: NetworkId("lightning".into()),
                invoice: "lnbc...".into(),
            },
        });
        let bytes = serde_json::to_vec(&request).unwrap();
        let Request::Execute(decoded) = serde_json::from_slice(&bytes).unwrap() else {
            panic!("expected execute");
        };
        assert_eq!(
            decoded.outgoing_target,
            InvoiceTarget::Lightning {
                network: NetworkId("lightning".into()),
                invoice: "lnbc...".into(),
            }
        );
        let response = Response::Prepared(Err("no liquidity".into()));
        let bytes = serde_json::to_vec(&response).unwrap();
        assert!(matches!(
            serde_json::from_slice(&bytes).unwrap(),
            Response::Prepared(Err(reason)) if reason == "no liquidity"
        ));
    }

    #[test]
    fn invoice_networks_cross_the_wire_flat() {
        let mut entry = body().networks.remove(0);
        let key = ritualistic::SecretKey::from_bytes([3; 32])
            .unwrap()
            .pubkey();
        assert_eq!(
            serde_json::to_string(&entry).unwrap(),
            format!(
                r#"{{"network":"cashu::localhost","target":"{}"}}"#,
                key.to_hex()
            )
        );
        entry.incoming_delta_secs = Some(60);
        assert_eq!(
            serde_json::to_string(&entry).unwrap(),
            format!(
                r#"{{"network":"cashu::localhost","target":"{}","incoming_delta_secs":60}}"#,
                key.to_hex()
            )
        );
        let lightning = r#"{"network":"lightning","target":"lnbc1"}"#;
        let decoded: InvoiceNetwork = serde_json::from_str(lightning).unwrap();
        assert_eq!(
            decoded.target,
            InvoiceTarget::Lightning {
                network: NetworkId("lightning".into()),
                invoice: "lnbc1".into(),
            }
        );
        assert_eq!(serde_json::to_string(&decoded).unwrap(), lightning);
    }

    #[test]
    fn invoice_networks_reject_tagged_targets() {
        let key = ritualistic::SecretKey::from_bytes([3; 32])
            .unwrap()
            .pubkey();
        let tagged = format!(
            r#"{{"network":"cashu::localhost","target":{{"XOnlyPubKey":"{}"}}}}"#,
            key.to_hex()
        );
        assert!(serde_json::from_str::<InvoiceNetwork>(&tagged).is_err());
    }

    #[test]
    fn invoice_decodes_without_optional_fields() {
        let payee = endpoint_public_key(&[1; 32]);
        let decoded: Invoice = serde_json::from_str(&format!(
            r#"{{
                "payment_hash": "0000000000000000000000000000000000000000000000000000000000000001",
                "amount_msat": 1000,
                "expires_at": 3000,
                "networks": [{{
                    "network": "cashu::localhost",
                    "target": "17162c921dc4d2518f9a101db33695df1afb56ab82f5ff3e5da6eec3ca5cd917"
                }}],
                "description": null,
                "payee": "{payee}"
            }}"#
        ))
        .unwrap();
        assert!(
            decoded
                .target_for(&NetworkId("cashu::localhost".into()))
                .is_some()
        );
        assert!(decoded.body.metadata.is_none());
        assert!(decoded.body.iroh_relay.is_none());
        assert!(matches!(decoded.receiver, InvoiceReceiver::Direct(_)));
    }

    fn body() -> InvoiceBody {
        InvoiceBody {
            payment_hash: Bytes32([1; 32]),
            amount_msat: 1000,
            expires_at: 3000,
            networks: vec![InvoiceNetwork {
                target: InvoiceTarget::Cashu {
                    network: NetworkId("cashu::localhost".into()),
                    target: ritualistic::SecretKey::from_bytes([3; 32])
                        .unwrap()
                        .pubkey(),
                },
                incoming_delta_secs: None,
            }],
            description: Some("coffee".into()),
            metadata: Some(Metadata::new(b"order 42".to_vec()).unwrap()),
            iroh_relay: None,
        }
    }

    fn signed_invoice(secret: &[u8; 32]) -> Invoice {
        Invoice::direct(body(), secret)
    }

    const PAYEE: [u8; 32] = [7; 32];
    const GATEWAY: [u8; 32] = [8; 32];
    const PREIMAGE_SERVER: [u8; 32] = [9; 32];

    fn authorization(
        kind: PayeeGatewayReceiveAuthorizationKind,
    ) -> PayeeGatewayReceiveAuthorization {
        PayeeGatewayReceiveAuthorization::sign(
            &PAYEE,
            kind,
            endpoint_public_key(&GATEWAY),
            1,
            vec![endpoint_public_key(&PREIMAGE_SERVER)],
            None,
            1000,
            5000,
            1000,
            1000,
            crate::offline::DEFAULT_MIN_FINAL_TIMEOUT_SECS,
            vec![crate::offline::GatewayDestination::Cashu {
                network: NetworkId("cashu::localhost".into()),
                target: ritualistic::SecretKey::from_bytes([4; 32])
                    .unwrap()
                    .pubkey(),
            }],
        )
        .unwrap()
    }

    fn issuance(authorization: &PayeeGatewayReceiveAuthorization) -> PreimageIssuance {
        let mut issuance = PreimageIssuance {
            preimage_server: endpoint_public_key(&PREIMAGE_SERVER),
            authorization: authorization.id().unwrap(),
            payment_hash: Bytes32([1; 32]),
            amount_msat: 1000,
            metadata_hash: Some(Metadata::new(b"order 42".to_vec()).unwrap().hash()),
            server_data: Some(Metadata::new(vec![0; 32]).unwrap()),
            signature: Signature([0; 64]),
        };
        issuance.sign(&PREIMAGE_SERVER);
        issuance
    }

    /// Issued by the gateway, then signed by the payee.
    fn gateway_invoice() -> Invoice {
        let mut invoice = Invoice::gateway_invoice(body(), endpoint_public_key(&PAYEE), &GATEWAY);
        assert!(invoice.clone().sign_as_payee(&[11; 32]).is_err());
        invoice.sign_as_payee(&PAYEE).unwrap();
        invoice
    }

    /// Issued by the gateway alone.
    fn delegated_invoice() -> Invoice {
        delegated_with(authorization(
            PayeeGatewayReceiveAuthorizationKind::Standing,
        ))
    }

    /// A standing authorization the payee pinned a description on,
    /// signed again over the changed terms.
    fn described_authorization(description: &str) -> PayeeGatewayReceiveAuthorization {
        let mut authorization = authorization(PayeeGatewayReceiveAuthorizationKind::Standing);
        authorization.description = Some(description.into());
        let message = authorization.message().unwrap();
        authorization.signature = Signature::sign(&PAYEE, &message);
        authorization
    }

    fn delegated_with(authorization: PayeeGatewayReceiveAuthorization) -> Invoice {
        let mut body = body();
        let carried = GatewayMetadata::sign(
            &GATEWAY,
            vec![issuance(&authorization)],
            GatewayTerms {
                payment_hash: body.payment_hash,
                amount_msat: body.amount_msat,
                authorization: authorization.clone(),
                preimage_server_addrs: Vec::new(),
                expires_at: body.expires_at,
                payee_metadata: body.metadata.take(),
            },
        )
        .unwrap();
        body.metadata = Some(carried.to_metadata().unwrap());
        Invoice::delegated(
            body,
            authorization.payee,
            &GATEWAY,
            vec![issuance(&authorization)],
            authorization,
        )
    }

    #[test]
    fn invoice_serializes_flat_and_derives_iroh_peer_id() {
        let payee = endpoint_public_key(&PAYEE).to_string();
        let gateway = endpoint_public_key(&GATEWAY).to_string();

        let json = serde_json::to_value(signed_invoice(&PAYEE)).unwrap();
        assert!(json.get("body").is_none() && json.get("receiver").is_none());
        assert_eq!(json["payee"].as_str(), Some(payee.as_str()));
        assert_eq!(json["iroh_peer_id"].as_str(), Some(payee.as_str()));
        assert!(json.get("gateway").is_none());

        let json = serde_json::to_value(gateway_invoice()).unwrap();
        assert_eq!(json["payee"].as_str(), Some(payee.as_str()));
        assert_eq!(json["gateway"].as_str(), Some(gateway.as_str()));
        assert_eq!(json["iroh_peer_id"].as_str(), Some(gateway.as_str()));
    }

    #[test]
    fn invoice_signature_covers_every_field() {
        let invoice = signed_invoice(&PAYEE);
        assert!(matches!(invoice.receiver, InvoiceReceiver::Direct(_)));
        invoice.verify().unwrap();
        let decoded: Invoice =
            serde_json::from_str(&serde_json::to_string(&invoice).unwrap()).unwrap();
        decoded.verify().unwrap();

        let mut tampered = invoice.clone();
        tampered.body.amount_msat += 1;
        assert!(tampered.verify().is_err());
        let mut tampered = invoice.clone();
        tampered.body.metadata = None;
        assert!(tampered.verify().is_err());
        // Changing the payee breaks the signature, and that key cannot
        // sign for the first one.
        let mut redirected = invoice.clone();
        if let InvoiceReceiver::Direct(receiver) = &mut redirected.receiver {
            receiver.payee = endpoint_public_key(&[8; 32]);
        }
        assert!(redirected.verify().is_err());
        assert!(invoice.clone().sign_as_payee(&[8; 32]).is_err());
        let mut unsigned = invoice;
        if let InvoiceReceiver::Direct(receiver) = &mut unsigned.receiver {
            receiver.payee_signature = None;
        }
        assert!(unsigned.verify().is_err());
        // A direct invoice has no gateway to sign as.
        let mut direct = signed_invoice(&PAYEE);
        assert!(direct.sign_as_gateway(&GATEWAY).is_err());
    }

    #[test]
    fn gateway_invoices_need_both_signatures() {
        let invoice = gateway_invoice();
        assert!(matches!(invoice.receiver, InvoiceReceiver::Gateway(_)));
        invoice.verify().unwrap();
        let decoded: Invoice =
            serde_json::from_str(&serde_json::to_string(&invoice).unwrap()).unwrap();
        assert!(matches!(decoded.receiver, InvoiceReceiver::Gateway(_)));
        decoded.verify().unwrap();

        let mut unsigned = invoice.clone();
        if let InvoiceReceiver::Gateway(receiver) = &mut unsigned.receiver {
            receiver.payee_signature = None;
        }
        assert!(unsigned.verify().is_err());
        // The payee signed over the gateway: another one cannot step in.
        let mut swapped = invoice.clone();
        if let InvoiceReceiver::Gateway(receiver) = &mut swapped.receiver {
            receiver.gateway = endpoint_public_key(&[10; 32]);
        }
        swapped.sign_as_gateway(&[10; 32]).unwrap();
        assert!(swapped.verify().is_err());
        // Both signatures cover the payee: a new payee cannot sign the
        // gateway's invoice over.
        let mut other_payee = invoice.clone();
        if let InvoiceReceiver::Gateway(receiver) = &mut other_payee.receiver {
            receiver.payee = endpoint_public_key(&[11; 32]);
        }
        assert!(other_payee.verify().is_err());
        other_payee.sign_as_payee(&[11; 32]).unwrap();
        assert!(
            other_payee
                .verify()
                .unwrap_err()
                .contains("signature by the gateway")
        );
        let mut tampered = invoice;
        tampered.body.amount_msat += 1;
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn delegated_invoices_follow_the_authorization() {
        let invoice = delegated_invoice();
        assert!(matches!(invoice.receiver, InvoiceReceiver::Delegated(_)));
        invoice.verify().unwrap();
        let decoded: Invoice =
            serde_json::from_str(&serde_json::to_string(&invoice).unwrap()).unwrap();
        assert!(matches!(decoded.receiver, InvoiceReceiver::Delegated(_)));
        decoded.verify().unwrap();

        // Outside the authorized amounts, even signed by the gateway.
        let mut more = invoice.clone();
        more.body.amount_msat = 2000;
        more.sign_as_gateway(&GATEWAY).unwrap();
        assert!(more.verify().is_err());
        // Expiring after the authorization does.
        let mut later = invoice.clone();
        later.body.expires_at = 6000;
        later.sign_as_gateway(&GATEWAY).unwrap();
        assert!(later.verify().unwrap_err().contains("outside"));
        // A description the payee pinned, which the invoice must say.
        delegated_with(described_authorization("coffee"))
            .verify()
            .unwrap();
        let misdescribed = delegated_with(described_authorization("tea"));
        assert!(misdescribed.verify().unwrap_err().contains("description"));
        // Another payee's name.
        let mut renamed = invoice.clone();
        if let InvoiceReceiver::Delegated(receiver) = &mut renamed.receiver {
            receiver.payee = endpoint_public_key(&[11; 32]);
        }
        assert!(renamed.verify().is_err());
        // Metadata is the receiver's: the payer carries it back without
        // reading it, so another payload under the gateway's signature
        // still passes here (the gateway itself rejects it on COMMIT).
        let mut relabeled = invoice.clone();
        let carried =
            GatewayMetadata::from_metadata(relabeled.body.metadata.as_ref().unwrap()).unwrap();
        let mut terms = carried
            .open(&GATEWAY, &relabeled.body.payment_hash)
            .unwrap();
        terms.payee_metadata = Some(Metadata::new(b"order 43".to_vec()).unwrap());
        let carried = GatewayMetadata::sign(&GATEWAY, carried.issuances.clone(), terms).unwrap();
        relabeled.body.metadata = Some(carried.to_metadata().unwrap());
        relabeled.sign_as_gateway(&GATEWAY).unwrap();
        relabeled.verify().unwrap();
        let mut opaque = invoice.clone();
        opaque.body.metadata = Some(Metadata::new(b"order 42".to_vec()).unwrap());
        opaque.sign_as_gateway(&GATEWAY).unwrap();
        opaque.verify().unwrap();
        // A hash the gateway made up.
        let mut made_up = invoice.clone();
        made_up.body.payment_hash = Bytes32([2; 32]);
        made_up.sign_as_gateway(&GATEWAY).unwrap();
        assert!(made_up.verify().is_err());
        // A single authorization does not let the gateway issue alone.
        let single = authorization(PayeeGatewayReceiveAuthorizationKind::Single);
        let mut unauthorized = invoice.clone();
        if let InvoiceReceiver::Delegated(receiver) = &mut unauthorized.receiver {
            receiver.preimage_issuances = vec![issuance(&single)];
            receiver.payee_authorization = single;
        }
        unauthorized.sign_as_gateway(&GATEWAY).unwrap();
        assert!(unauthorized.verify().unwrap_err().contains("does not let"));
        // Another gateway cannot reuse the authorization.
        let mut stolen = invoice;
        if let InvoiceReceiver::Delegated(receiver) = &mut stolen.receiver {
            receiver.gateway = endpoint_public_key(&[10; 32]);
        }
        stolen.sign_as_gateway(&[10; 32]).unwrap();
        assert!(stolen.verify().unwrap_err().contains("another gateway"));
    }

    #[test]
    fn metadata_is_base64_and_bounded() {
        let metadata = Metadata::new(b"order 42".to_vec()).unwrap();
        let json = serde_json::to_string(&metadata).unwrap();
        assert_eq!(json, r#""b3JkZXIgNDI=""#);
        assert_eq!(serde_json::from_str::<Metadata>(&json).unwrap(), metadata);

        assert!(Metadata::new(vec![0; MAX_METADATA_BYTES]).is_ok());
        assert!(Metadata::new(vec![0; MAX_METADATA_BYTES + 1]).is_err());
        let oversized = format!(r#""{}""#, BASE64.encode(vec![0; MAX_METADATA_BYTES + 1]));
        assert!(serde_json::from_str::<Metadata>(&oversized).is_err());
    }
}
