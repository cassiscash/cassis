//! Receiving while offline, through a gateway and a group of preimage
//! servers.
//!
//! The final payee picks a **preimage server group**, which chooses
//! payment hashes and keeps their preimages, and a **gateway**, another
//! party, which is paid by payers in its place. Payers lock to the
//! gateway; once the gateway locked an HTLC to the payee on a network
//! the payee named, with at least the timeout the payee asked for,
//! enough servers of the group check that HTLC, log it for the payee and
//! give the gateway the preimage to settle the incoming payment with.
//! When it comes back online the payee fetches the log from the group
//! and claims every HTLC on its networks. Neither the gateway nor the
//! group can take the payment alone: the gateway does not know the
//! preimage before paying the payee, and the group holds no funds.
//!
//! To the gateway, the group acts as one: it talks to any of its servers,
//! which talks to the others as it needs to. How the servers make and
//! hold their preimages is theirs to decide; what the gateway and payers
//! check is that each hash comes with an issuance signed by each of at
//! least the authorization's threshold of servers.
//!
//! Everything here is signed by Ed25519 keys, the iroh keys each party
//! talks to the others with:
//!
//! * [`PayeeGatewayReceiveAuthorization`]: the payee lets a gateway and a
//!   preimage server group act for it, within limits.
//! * [`PreimageIssuance`]: a preimage server attests that its group
//!   issued a payment hash under an authorization.
//! * [`GatewayMetadata`]: the gateway carries the issuances and its own
//!   sealed terms in the invoice metadata, signed, so payers hand it back
//!   with PREPARE and COMMIT and the gateway stores no invoice.
//!
//! Each signature covers the statement's canonical bytes, written as
//! [`crate::signing`] and `SPEC.md` lay out, never its JSON.
//!
//! Invoices come in three [`InvoiceReceiver`](crate::protocol::InvoiceReceiver)s
//! with their own signature rules (see
//! [`Invoice::verify`](crate::protocol::Invoice::verify)). The requests
//! between payees, gateways and preimage servers are in
//! [`crate::receive`].

use crate::network::InvoiceTarget;
use crate::network::NetworkId;
use crate::primitives::Bytes32;
use crate::protocol::Metadata;
use crate::signing::SigningMessage;
use crate::transport::PeerAddr;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::{ChaCha20, Key as ChachaKey, Nonce as ChachaNonce};
use hmac::{Hmac, Mac};
use iroh_base::PublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::convert::Infallible;
use std::fmt;

/// The kinds of network an offline payee cannot be paid on: only the payee
/// itself, online, can verify HTLCs to it there.
pub const ONLINE_ONLY_KINDS: [&str; 3] = ["licash", "lightning", "spark"];

/// Default of [`PayeeGatewayReceiveAuthorization::min_final_timeout_secs`]: how
/// long the payee may stay offline after a payment before it claims.
pub const DEFAULT_MIN_FINAL_TIMEOUT_SECS: u64 = 7 * 24 * 3600;

/// Domain of [`PayeeGatewayReceiveAuthorization::message`].
const AUTHORIZATION_DOMAIN: &str = "cassis/receive-authorization/v4";
/// Domain of [`PreimageIssuance::message`].
const ISSUANCE_DOMAIN: &str = "cassis/preimage-issuance/v3";
/// Domain of [`GatewayMetadata::message`].
const GATEWAY_METADATA_DOMAIN: &str = "cassis/gateway-metadata/v2";
/// Prefix of the key a gateway seals its [`GatewayTerms`] with.
const GATEWAY_METADATA_KEY_DOMAIN: &[u8] = b"cassis-gateway-metadata-key/v1\0";

/// The public key of the iroh endpoint whose secret is `secret`.
pub fn endpoint_public_key(secret: &[u8; 32]) -> PublicKey {
    iroh_base::SecretKey::from_bytes(secret).public()
}

/// Ed25519 signature by a [`PublicKey`]. Hex on the wire.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature(pub [u8; 64]);

impl Signature {
    pub fn sign(secret: &[u8; 32], message: &[u8]) -> Self {
        Self(
            iroh_base::SecretKey::from_bytes(secret)
                .sign(message)
                .to_bytes(),
        )
    }

    /// Check this signature over `message` by `key`.
    pub fn verify(&self, key: &PublicKey, message: &[u8]) -> Result<(), String> {
        key.verify(message, &iroh_base::Signature::from_bytes(&self.0))
            .map_err(|_| format!("invalid signature by {key}"))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", lowercase_hex::encode(self.0))
    }
}

impl Serialize for Signature {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&lowercase_hex::encode(self.0))
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut bytes = [0u8; 64];
        lowercase_hex::decode_to_slice(String::deserialize(deserializer)?, &mut bytes)
            .map_err(|e| serde::de::Error::custom(format!("signature: {e}")))?;
        Ok(Self(bytes))
    }
}

/// What a [`PayeeGatewayReceiveAuthorization`] lets its gateway do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PayeeGatewayReceiveAuthorizationKind {
    /// One invoice the payee builds and signs itself: the preimage
    /// servers issue hashes under it to the payee only, and the gateway
    /// cannot issue invoices with it.
    Single,
    /// Invoices the gateway issues in the payee's name while the payee
    /// is offline, with hashes the preimage servers issue to the
    /// gateway.
    Standing,
}

impl PayeeGatewayReceiveAuthorizationKind {
    /// Its tag in [`PayeeGatewayReceiveAuthorization::message`].
    fn tag(&self) -> u8 {
        match self {
            Self::Single => 0,
            Self::Standing => 1,
        }
    }
}

/// Where the gateway pays the payee: an [`InvoiceTarget`] without a
/// Lightning one, whose hold invoices need the payee online.
pub type GatewayDestination = InvoiceTarget<Infallible>;

/// A group of preimage servers acting as one, as a payee names it in its
/// authorizations: every server's address, and how many of them must
/// attest each payment hash.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PreimageGroup {
    pub threshold: u8,
    pub servers: Vec<PeerAddr>,
}

impl PreimageGroup {
    /// The group of a single server.
    pub fn single(server: PeerAddr) -> Self {
        Self {
            threshold: 1,
            servers: vec![server],
        }
    }

    /// The servers' keys, in order.
    pub fn keys(&self) -> Vec<PublicKey> {
        self.servers.iter().map(|server| server.id).collect()
    }

    /// Whether `authorization` names exactly this group.
    pub fn is_named_by(&self, authorization: &PayeeGatewayReceiveAuthorization) -> bool {
        authorization.preimage_threshold == self.threshold
            && authorization.preimage_servers == self.keys()
    }
}

/// The payee's signed statement: "I, `payee`, authorize `gateway` and
/// the `preimage_servers` to create invoices in my name, valid between
/// `valid_from` and `valid_until`, for amounts between
/// `min_amount_msat` and `max_amount_msat`, each for a hash at least
/// `preimage_threshold` of the servers attest; the gateway pays each one
/// with an HTLC to one of my `destinations` that cannot be refunded
/// before `min_final_timeout_secs` after its preimage is released, and
/// the invoices it issues say the `description` I pinned, if I pinned
/// one."
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayeeGatewayReceiveAuthorization {
    pub kind: PayeeGatewayReceiveAuthorizationKind,
    pub payee: PublicKey,
    pub gateway: PublicKey,
    /// How many distinct `preimage_servers` must each attest a payment
    /// hash, and verify the gateway's HTLC before its preimage is
    /// released.
    pub preimage_threshold: u8,
    /// The preimage server group, which acts as one.
    pub preimage_servers: Vec<PublicKey>,
    /// What every invoice issued under this authorization must say, if set.
    pub description: Option<String>,
    /// Unix seconds.
    pub valid_from: u64,
    /// Unix seconds; invoices made under it expire by then.
    pub valid_until: u64,
    pub min_amount_msat: u64,
    pub max_amount_msat: u64,
    pub min_final_timeout_secs: u64,
    pub destinations: Vec<GatewayDestination>,
    /// By `payee`, over [`PayeeGatewayReceiveAuthorization::message`].
    pub signature: Signature,
}

impl PayeeGatewayReceiveAuthorization {
    /// Sign the terms as `payee`, whose secret is `payee_secret`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        payee_secret: &[u8; 32],
        kind: PayeeGatewayReceiveAuthorizationKind,
        gateway: PublicKey,
        preimage_threshold: u8,
        preimage_servers: Vec<PublicKey>,
        description: Option<String>,
        valid_from: u64,
        valid_until: u64,
        min_amount_msat: u64,
        max_amount_msat: u64,
        min_final_timeout_secs: u64,
        destinations: Vec<GatewayDestination>,
    ) -> Result<Self, String> {
        let mut authorization = Self {
            kind,
            payee: endpoint_public_key(payee_secret),
            gateway,
            preimage_threshold,
            preimage_servers,
            description,
            valid_from,
            valid_until,
            min_amount_msat,
            max_amount_msat,
            min_final_timeout_secs,
            destinations,
            signature: Signature([0; 64]),
        };
        let message = authorization.message()?;
        authorization.signature = Signature::sign(payee_secret, &message);
        Ok(authorization)
    }

    /// The bytes the payee signs, in [`crate::signing`]'s encoding:
    ///
    /// ```text
    /// str     "cassis/receive-authorization/v4"
    /// u8      kind: 0 single, 1 standing
    /// key     payee
    /// key     gateway
    /// u8      preimage threshold
    /// count   preimage servers, each: key
    /// option  str  description
    /// u64     valid from (unix seconds)
    /// u64     valid until (unix seconds)
    /// u64     min amount msat
    /// u64     max amount msat
    /// u64     min final timeout secs
    /// count   destinations, each:
    ///   str     network id
    ///   target  claim key
    /// ```
    ///
    /// Fails on terms that make no sense (see
    /// [`PayeeGatewayReceiveAuthorization::check_terms`]).
    pub fn message(&self) -> Result<Vec<u8>, String> {
        self.check_terms()?;
        Ok(self.encode())
    }

    /// [`PayeeGatewayReceiveAuthorization::message`], whatever the terms.
    fn encode(&self) -> Vec<u8> {
        let mut message = SigningMessage::new(AUTHORIZATION_DOMAIN);
        message
            .u8(self.kind.tag())
            .key(&self.payee)
            .key(&self.gateway)
            .u8(self.preimage_threshold)
            .count(self.preimage_servers.len());
        for server in &self.preimage_servers {
            message.key(server);
        }
        message
            .option(self.description.as_deref(), SigningMessage::str)
            .u64(self.valid_from)
            .u64(self.valid_until)
            .u64(self.min_amount_msat)
            .u64(self.max_amount_msat)
            .u64(self.min_final_timeout_secs)
            .count(self.destinations.len());
        for destination in &self.destinations {
            message.invoice_target(destination);
        }
        message.into_bytes()
    }

    /// Terms every authorization must meet: distinct parties, a
    /// threshold the servers can meet, a window, an amount range, a
    /// timeout and a destination.
    pub fn check_terms(&self) -> Result<(), String> {
        if self.preimage_servers.is_empty() {
            return Err("authorization names no preimage server".into());
        }
        if self.preimage_threshold == 0
            || usize::from(self.preimage_threshold) > self.preimage_servers.len()
        {
            return Err(
                "the preimage threshold must be between 1 and the number of servers".into(),
            );
        }
        let mut parties = HashSet::from([self.payee]);
        for party in std::iter::once(&self.gateway).chain(&self.preimage_servers) {
            if !parties.insert(*party) {
                return Err(
                    "payee, gateway and preimage servers must all be different keys".into(),
                );
            }
        }
        if self.valid_from >= self.valid_until {
            return Err("authorization ends before it starts".into());
        }
        if self.min_amount_msat == 0 || self.min_amount_msat > self.max_amount_msat {
            return Err("authorized amounts must be positive and min at most max".into());
        }
        if self.min_final_timeout_secs == 0 {
            return Err("the final HTLC needs a timeout".into());
        }
        if self.destinations.is_empty() {
            return Err("authorization names no destination".into());
        }
        Ok(())
    }

    /// Check the terms and that `payee` signed them.
    pub fn verify(&self) -> Result<(), String> {
        let message = self.message()?;
        self.signature
            .verify(&self.payee, &message)
            .map_err(|_| "invalid payee signature on the receive authorization".to_string())
    }

    /// SHA-256 of [`PayeeGatewayReceiveAuthorization::message`]: what a
    /// [`PreimageIssuance`] refers to it by.
    pub fn id(&self) -> Result<Bytes32, String> {
        self.check_terms()?;
        Ok(self.digest())
    }

    /// [`PayeeGatewayReceiveAuthorization::id`], whatever the terms: what an invoice
    /// signature covers it by.
    pub(crate) fn digest(&self) -> Bytes32 {
        Bytes32(Sha256::digest(self.encode()).into())
    }

    /// The destination on `network`, if any.
    pub fn destination(&self, network: &NetworkId) -> Option<&GatewayDestination> {
        self.destinations
            .iter()
            .find(|destination| destination.network() == network)
    }

    /// Whether `server` is one of the preimage servers.
    pub fn lists_preimage_server(&self, server: &PublicKey) -> bool {
        self.preimage_servers.contains(server)
    }

    /// Whether `now` is inside the authorization's window.
    pub fn is_valid_at(&self, now: u64) -> bool {
        self.valid_from <= now && now < self.valid_until
    }

    pub fn allows_amount(&self, amount_msat: u64) -> bool {
        (self.min_amount_msat..=self.max_amount_msat).contains(&amount_msat)
    }

    /// Whether an invoice with `description` is one this authorization
    /// allows: if it names a description, the invoice must carry it.
    pub fn allows_description(&self, description: Option<&str>) -> bool {
        self.description
            .as_deref()
            .is_none_or(|required| description == Some(required))
    }

    /// Check `issuances` vouch for `payment_hash` and `amount_msat` under
    /// this authorization: each on its own is signed by one of its
    /// preimage servers, under it, for that hash and amount; and they are
    /// at least its threshold, by distinct servers. The metadata they
    /// were issued for is checked apart (see
    /// [`PreimageIssuance::matches_metadata`]): payers do not know it.
    pub fn check_issuances(
        &self,
        issuances: &[PreimageIssuance],
        payment_hash: &Bytes32,
        amount_msat: u64,
    ) -> Result<(), String> {
        let mut servers = HashSet::new();
        for issuance in issuances {
            issuance.verify(self)?;
            if issuance.payment_hash != *payment_hash || issuance.amount_msat != amount_msat {
                return Err(format!(
                    "preimage server {} issued the hash for another payment",
                    issuance.preimage_server
                ));
            }
            if !servers.insert(issuance.preimage_server) {
                return Err(format!(
                    "preimage server {} issued the hash twice",
                    issuance.preimage_server
                ));
            }
        }
        if servers.len() < usize::from(self.preimage_threshold) {
            return Err(format!(
                "{} preimage servers attest the hash, the payee asked for {}",
                servers.len(),
                self.preimage_threshold
            ));
        }
        Ok(())
    }
}

/// A preimage server's statement: "My group issued `payment_hash`, for
/// `amount_msat` and the invoice metadata hashing to `metadata_hash`,
/// under the receive authorization `authorization`, and I will take part
/// in releasing its preimage once the authorization's gateway pays the
/// payee at least `amount_msat`." Each server of the group that attests
/// the hash signs one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreimageIssuance {
    /// Who signed it.
    pub preimage_server: PublicKey,
    /// [`PayeeGatewayReceiveAuthorization::id`].
    pub authorization: Bytes32,
    pub payment_hash: Bytes32,
    pub amount_msat: u64,
    /// [`Metadata::hash`] of the metadata of the invoice the hash is
    /// for; `None` for an invoice without.
    pub metadata_hash: Option<Bytes32>,
    /// Not signed, and opaque to all but the server: what it wants back
    /// at release to find the preimage again without keeping state. A
    /// wrong one only makes the server refuse.
    pub server_data: Option<Metadata>,
    /// By `preimage_server`, over [`PreimageIssuance::message`].
    pub signature: Signature,
}

impl PreimageIssuance {
    /// The bytes the preimage server signs, in [`crate::signing`]'s
    /// encoding:
    ///
    /// ```text
    /// str     "cassis/preimage-issuance/v3"
    /// key     preimage server
    /// bytes32 authorization id
    /// bytes32 payment hash
    /// u64     amount msat
    /// option  bytes32  metadata hash
    /// ```
    pub fn message(&self) -> Vec<u8> {
        let mut message = SigningMessage::new(ISSUANCE_DOMAIN);
        message
            .key(&self.preimage_server)
            .bytes32(&self.authorization)
            .bytes32(&self.payment_hash)
            .u64(self.amount_msat)
            .option(self.metadata_hash.as_ref(), SigningMessage::bytes32);
        message.into_bytes()
    }

    /// Whether the hash was issued for an invoice carrying `metadata`.
    pub fn matches_metadata(&self, metadata: Option<&Metadata>) -> bool {
        self.metadata_hash == metadata.map(Metadata::hash)
    }

    /// Sign as the preimage server whose secret is `secret`, which it
    /// then names.
    pub fn sign(&mut self, secret: &[u8; 32]) {
        self.preimage_server = endpoint_public_key(secret);
        self.signature = Signature::sign(secret, &self.message());
    }

    /// Check that one of `authorization`'s preimage servers issued this
    /// under it.
    pub fn verify(&self, authorization: &PayeeGatewayReceiveAuthorization) -> Result<(), String> {
        if !authorization.lists_preimage_server(&self.preimage_server) {
            return Err(format!(
                "the authorization does not list preimage server {}",
                self.preimage_server
            ));
        }
        if self.authorization != authorization.id()? {
            return Err("the hash was issued under another authorization".into());
        }
        self.signature
            .verify(&self.preimage_server, &self.message())
            .map_err(|_| {
                format!(
                    "invalid signature by preimage server {} on the payment hash",
                    self.preimage_server
                )
            })
    }
}

/// The [`Metadata`] of every invoice a gateway issues: the preimage
/// servers' issuances of its hash, the gateway's sealed terms, and the
/// gateway's signature. Payers hand it back with PREPARE and COMMIT, and
/// only the gateway can open the terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayMetadata {
    /// What the preimage servers need to release the preimage.
    pub issuances: Vec<PreimageIssuance>,
    /// The gateway's terms, sealed with a key from its secret.
    sealed: Vec<u8>,
    /// By the gateway, over [`GatewayMetadata::message`].
    pub gateway_signature: Signature,
}

/// The terms a gateway seals into the metadata of its invoices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayTerms {
    pub payment_hash: Bytes32,
    pub amount_msat: u64,
    pub authorization: PayeeGatewayReceiveAuthorization,
    /// Where to reach the authorization's preimage servers, as the payee
    /// gave them: hints the authorization does not sign.
    pub preimage_server_addrs: Vec<PeerAddr>,
    pub expires_at: u64,
    /// The payee's metadata, which the issuances commit to.
    pub payee_metadata: Option<Metadata>,
}

impl GatewayTerms {
    /// Where the gateway reaches the authorization's preimage servers:
    /// their signed keys, with the relays the payee gave, so the terms
    /// alone say how to call them.
    pub fn preimage_servers(&self) -> Vec<PeerAddr> {
        preimage_server_addrs(&self.authorization, &self.preimage_server_addrs)
    }
}

/// The addresses of `authorization`'s preimage servers, in its order,
/// with the relays `hints` give for them.
pub fn preimage_server_addrs(
    authorization: &PayeeGatewayReceiveAuthorization,
    hints: &[PeerAddr],
) -> Vec<PeerAddr> {
    authorization
        .preimage_servers
        .iter()
        .map(|id| PeerAddr {
            id: *id,
            relay: hints
                .iter()
                .find(|hint| hint.id == *id)
                .and_then(|hint| hint.relay.clone()),
        })
        .collect()
}

/// The key a gateway seals its terms with, derived from its signing
/// secret so the signing key itself is not reused as a cipher key.
fn metadata_key(secret: &[u8; 32]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(GATEWAY_METADATA_KEY_DOMAIN);
    mac.finalize().into_bytes().into()
}

/// The ChaCha20 nonce for an invoice: its payment hash is unique.
fn metadata_nonce(payment_hash: &Bytes32) -> [u8; 12] {
    payment_hash.0[..12]
        .try_into()
        .expect("payment hashes are 32 bytes")
}

/// Postcard of `issuances`: how gateway metadata carries them.
fn encode_issuances(issuances: &[PreimageIssuance]) -> Result<Vec<u8>, String> {
    postcard::to_allocvec(issuances).map_err(|e| format!("encoding issuances: {e}"))
}

impl GatewayMetadata {
    /// Seal `terms` and sign the result as the gateway whose secret is
    /// `gateway_secret`.
    pub fn sign(
        gateway_secret: &[u8; 32],
        issuances: Vec<PreimageIssuance>,
        terms: GatewayTerms,
    ) -> Result<Self, String> {
        let key = metadata_key(gateway_secret);
        let nonce = metadata_nonce(&terms.payment_hash);
        let mut sealed =
            postcard::to_allocvec(&terms).map_err(|e| format!("encoding gateway terms: {e}"))?;
        let mut cipher =
            ChaCha20::new(ChachaKey::from_slice(&key), ChachaNonce::from_slice(&nonce));
        cipher.apply_keystream(&mut sealed);
        let mut metadata = Self {
            issuances,
            sealed,
            gateway_signature: Signature([0; 64]),
        };
        metadata.gateway_signature = Signature::sign(gateway_secret, &metadata.message()?);
        Ok(metadata)
    }

    /// The bytes the gateway signs, in [`crate::signing`]'s encoding:
    ///
    /// ```text
    /// str     "cassis/gateway-metadata/v2"
    /// bytes   issuances, Postcard
    /// bytes   sealed terms
    /// ```
    pub fn message(&self) -> Result<Vec<u8>, String> {
        let mut message = SigningMessage::new(GATEWAY_METADATA_DOMAIN);
        message
            .bytes(&encode_issuances(&self.issuances)?)
            .bytes(&self.sealed);
        Ok(message.into_bytes())
    }

    /// Check that `gateway` signed this.
    pub fn verify(&self, gateway: &PublicKey) -> Result<(), String> {
        self.gateway_signature
            .verify(gateway, &self.message()?)
            .map_err(|_| "the invoice metadata is not signed by this gateway".to_string())
    }

    /// Open the terms for the invoice whose payment hash is
    /// `payment_hash`, as the gateway whose secret is `gateway_secret`.
    pub fn open(
        &self,
        gateway_secret: &[u8; 32],
        payment_hash: &Bytes32,
    ) -> Result<GatewayTerms, String> {
        self.verify(&endpoint_public_key(gateway_secret))?;
        let key = metadata_key(gateway_secret);
        let nonce = metadata_nonce(payment_hash);
        let mut plaintext = self.sealed.clone();
        let mut cipher =
            ChaCha20::new(ChachaKey::from_slice(&key), ChachaNonce::from_slice(&nonce));
        cipher.apply_keystream(&mut plaintext);
        let (terms, rest) = postcard::take_from_bytes::<GatewayTerms>(&plaintext)
            .map_err(|e| format!("not a gateway's invoice metadata: {e}"))?;
        if !rest.is_empty() {
            return Err("not a gateway's invoice metadata: trailing bytes".into());
        }
        if terms.payment_hash != *payment_hash {
            return Err("the gateway's metadata is for another payment".into());
        }
        Ok(terms)
    }

    /// As invoice metadata: Postcard of the encoded issuances, the
    /// sealed terms and the signature, as raw bytes.
    pub fn to_metadata(&self) -> Result<Metadata, String> {
        let issuances = encode_issuances(&self.issuances)?;
        let fields = (
            issuances.as_slice(),
            self.sealed.as_slice(),
            self.gateway_signature.0.as_slice(),
        );
        let bytes =
            postcard::to_allocvec(&fields).map_err(|e| format!("encoding metadata: {e}"))?;
        Metadata::new(bytes)
    }

    /// Read it from the metadata of a gateway's invoice.
    pub fn from_metadata(metadata: &Metadata) -> Result<Self, String> {
        let invalid = |e: &dyn fmt::Display| format!("not a gateway's invoice metadata: {e}");
        let ((issuances, sealed, gateway_signature), rest) =
            postcard::take_from_bytes::<(Vec<u8>, Vec<u8>, Vec<u8>)>(metadata.as_bytes())
                .map_err(|e| invalid(&e))?;
        if !rest.is_empty() {
            return Err(invalid(&"trailing bytes"));
        }
        let (issuances, rest) = postcard::take_from_bytes::<Vec<PreimageIssuance>>(&issuances)
            .map_err(|e| invalid(&e))?;
        if !rest.is_empty() {
            return Err(invalid(&"trailing bytes after the issuances"));
        }
        Ok(Self {
            issuances,
            sealed,
            gateway_signature: Signature(
                gateway_signature
                    .try_into()
                    .map_err(|_| invalid(&"bad signature"))?,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> PublicKey {
        endpoint_public_key(&[byte; 32])
    }

    fn authorization(
        kind: PayeeGatewayReceiveAuthorizationKind,
    ) -> PayeeGatewayReceiveAuthorization {
        signed(kind, None)
    }

    fn signed(
        kind: PayeeGatewayReceiveAuthorizationKind,
        description: Option<&str>,
    ) -> PayeeGatewayReceiveAuthorization {
        PayeeGatewayReceiveAuthorization::sign(
            &[1; 32],
            kind,
            key(2),
            1,
            vec![key(3)],
            description.map(Into::into),
            1000,
            2000,
            1,
            50_000,
            DEFAULT_MIN_FINAL_TIMEOUT_SECS,
            vec![GatewayDestination::Cashu {
                network: NetworkId("cashu::localhost".into()),
                target: ritualistic::SecretKey::from_bytes([4; 32])
                    .unwrap()
                    .pubkey(),
            }],
        )
        .unwrap()
    }

    #[test]
    fn authorization_message_is_canonical() {
        let authorization = authorization(PayeeGatewayReceiveAuthorizationKind::Standing);
        let mut expected = Vec::new();
        expected.extend(31u32.to_be_bytes());
        expected.extend(b"cassis/receive-authorization/v4");
        expected.push(1);
        expected.extend(key(1).as_bytes());
        expected.extend(key(2).as_bytes());
        expected.push(1);
        expected.extend(1u32.to_be_bytes());
        expected.extend(key(3).as_bytes());
        expected.push(0);
        for value in [1000u64, 2000, 1, 50_000, DEFAULT_MIN_FINAL_TIMEOUT_SECS] {
            expected.extend(value.to_be_bytes());
        }
        expected.extend(1u32.to_be_bytes());
        expected.extend(16u32.to_be_bytes());
        expected.extend(b"cashu::localhost");
        expected.push(0);
        expected.extend(
            ritualistic::SecretKey::from_bytes([4; 32])
                .unwrap()
                .pubkey()
                .0,
        );
        assert_eq!(authorization.message().unwrap(), expected);
        authorization.verify().unwrap();
    }

    #[test]
    fn authorization_description_is_a_signed_term() {
        let authorization = signed(
            PayeeGatewayReceiveAuthorizationKind::Standing,
            Some("a \"quoted\"\ndescription"),
        );
        authorization.verify().unwrap();
        assert!(authorization.allows_description(Some("a \"quoted\"\ndescription")));
        assert!(!authorization.allows_description(None));
        assert!(!authorization.allows_description(Some("coffee")));
        let mut tampered = authorization.clone();
        tampered.description = Some("coffee".into());
        assert!(tampered.verify().is_err());
        // Without one, any description does.
        assert!(
            signed(PayeeGatewayReceiveAuthorizationKind::Single, None).allows_description(None)
        );
        assert!(
            signed(PayeeGatewayReceiveAuthorizationKind::Single, None)
                .allows_description(Some("coffee"))
        );
    }

    #[test]
    fn authorization_signature_covers_every_term() {
        let authorization = authorization(PayeeGatewayReceiveAuthorizationKind::Single);
        let mut tampered = authorization.clone();
        tampered.max_amount_msat += 1;
        assert!(tampered.verify().is_err());
        let mut tampered = authorization.clone();
        tampered.kind = PayeeGatewayReceiveAuthorizationKind::Standing;
        assert!(tampered.verify().is_err());
        let mut tampered = authorization.clone();
        tampered.gateway = key(9);
        assert!(tampered.verify().is_err());
        let mut tampered = authorization;
        tampered.destinations[0] = GatewayDestination::parse(
            NetworkId("cashu::elsewhere".into()),
            &tampered.destinations[0].target_string(),
        )
        .unwrap();
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn authorization_refuses_absurd_terms() {
        let mut same = authorization(PayeeGatewayReceiveAuthorizationKind::Standing);
        same.gateway = same.preimage_servers[0];
        assert!(same.message().is_err());
        let mut twice = authorization(PayeeGatewayReceiveAuthorizationKind::Standing);
        twice.preimage_servers.push(key(3));
        twice.preimage_threshold = 2;
        assert!(twice.message().is_err());
        let mut unreachable = authorization(PayeeGatewayReceiveAuthorizationKind::Standing);
        unreachable.preimage_threshold = 2;
        assert!(unreachable.message().is_err());
        let mut none = authorization(PayeeGatewayReceiveAuthorizationKind::Standing);
        none.preimage_threshold = 0;
        assert!(none.message().is_err());
        let mut nowhere = authorization(PayeeGatewayReceiveAuthorizationKind::Standing);
        nowhere.destinations.clear();
        assert!(nowhere.message().is_err());
    }

    #[test]
    fn destinations_fit_their_network() {
        let key = ritualistic::SecretKey::from_bytes([4; 32])
            .unwrap()
            .pubkey();
        assert!(GatewayDestination::parse(NetworkId("lightning".into()), "lnbc").is_err());
        let liquid = NetworkId("liquid".into());
        assert!(GatewayDestination::parse(liquid.clone(), &key.to_hex()).is_err());
        let full = crate::PubKey::from_x_only(&key).unwrap();
        let destination = GatewayDestination::parse(liquid.clone(), &full.to_hex()).unwrap();
        assert_eq!(
            destination,
            GatewayDestination::Liquid {
                network: liquid,
                target: full
            }
        );
        let json = serde_json::to_string(&destination).unwrap();
        assert_eq!(
            serde_json::from_str::<GatewayDestination>(&json).unwrap(),
            destination
        );
        let mismatched = json.replace("\"liquid\"", "\"bitcoin\"");
        assert!(serde_json::from_str::<GatewayDestination>(&mismatched).is_err());
        let tagged = format!(
            r#"{{"network":"liquid","target":{{"PubKey":"{}"}}}}"#,
            full.to_hex()
        );
        assert!(serde_json::from_str::<GatewayDestination>(&tagged).is_err());
    }

    fn issued(authorization: &PayeeGatewayReceiveAuthorization, server: u8) -> PreimageIssuance {
        let mut issuance = PreimageIssuance {
            preimage_server: key(server),
            authorization: authorization.id().unwrap(),
            payment_hash: Bytes32([5; 32]),
            amount_msat: 1000,
            metadata_hash: Some(Metadata::new(b"order 42".to_vec()).unwrap().hash()),
            server_data: Some(Metadata::new(vec![6; 32]).unwrap()),
            signature: Signature([0; 64]),
        };
        issuance.sign(&[server; 32]);
        issuance
    }

    /// A standing authorization for a group of `servers`, keys 3 and up.
    fn grouped(threshold: u8, servers: u8) -> PayeeGatewayReceiveAuthorization {
        let mut authorization = authorization(PayeeGatewayReceiveAuthorizationKind::Standing);
        authorization.preimage_threshold = threshold;
        authorization.preimage_servers = (3..3 + servers).map(key).collect();
        authorization.signature = Signature::sign(&[1; 32], &authorization.message().unwrap());
        authorization
    }

    #[test]
    fn issuance_is_bound_to_server_and_authorization() {
        let authorization = authorization(PayeeGatewayReceiveAuthorizationKind::Standing);
        let metadata = Metadata::new(b"order 42".to_vec()).unwrap();
        let issuance = issued(&authorization, 3);
        issuance.verify(&authorization).unwrap();
        assert!(issuance.matches_metadata(Some(&metadata)));
        assert!(!issuance.matches_metadata(None));
        // Signed by a server the authorization does not list.
        assert!(issued(&authorization, 4).verify(&authorization).is_err());
        let mut other = issuance.clone();
        other.preimage_server = key(2);
        assert!(other.verify(&authorization).is_err());
        let mut other = issuance.clone();
        other.amount_msat = 2000;
        assert!(other.verify(&authorization).is_err());
        let mut other = issuance.clone();
        other.metadata_hash = None;
        assert!(other.verify(&authorization).is_err());
        // The server data is the server's: not signed.
        let mut other = issuance.clone();
        other.server_data = None;
        other.verify(&authorization).unwrap();
        let mut elsewhere = authorization;
        elsewhere.max_amount_msat += 1;
        assert!(issuance.verify(&elsewhere).is_err());
    }

    #[test]
    fn issuances_are_checked_one_by_one_up_to_the_threshold() {
        let authorization = grouped(2, 3);
        let hash = Bytes32([5; 32]);
        let check =
            |issuances: &[PreimageIssuance]| authorization.check_issuances(issuances, &hash, 1000);
        let (a, b, c) = (
            issued(&authorization, 3),
            issued(&authorization, 4),
            issued(&authorization, 5),
        );
        check(&[a.clone(), b.clone()]).unwrap();
        check(&[c.clone(), a.clone(), b.clone()]).unwrap();
        assert!(
            check(std::slice::from_ref(&a))
                .unwrap_err()
                .contains("asked for 2")
        );
        assert!(
            check(&[a.clone(), a.clone()])
                .unwrap_err()
                .contains("twice")
        );
        assert!(
            authorization
                .check_issuances(&[a.clone(), b.clone()], &hash, 999)
                .is_err()
        );
        assert!(
            authorization
                .check_issuances(&[a.clone(), b.clone()], &Bytes32([6; 32]), 1000)
                .is_err()
        );
        // Every issuance must hold, not just enough of them.
        let mut forged = c;
        forged.amount_msat = 1;
        assert!(check(&[a, b, forged]).is_err());
    }

    #[test]
    fn gateway_metadata_is_signed_by_the_gateway() {
        let authorization = grouped(2, 2);
        let payee_metadata = Metadata::new(b"order 42".to_vec()).unwrap();
        let issuances = vec![issued(&authorization, 3), issued(&authorization, 4)];
        let terms = GatewayTerms {
            payment_hash: Bytes32([5; 32]),
            amount_msat: 1000,
            authorization,
            preimage_server_addrs: vec![PeerAddr {
                id: key(4),
                relay: Some("https://relay.example".into()),
            }],
            expires_at: 1500,
            payee_metadata: Some(payee_metadata),
        };
        assert_eq!(
            terms
                .preimage_servers()
                .iter()
                .map(|server| (server.id, server.relay.clone()))
                .collect::<Vec<_>>(),
            vec![
                (key(3), None),
                (key(4), Some("https://relay.example".to_string()))
            ]
        );
        let carried = GatewayMetadata::sign(&[2; 32], issuances, terms.clone()).unwrap();
        let metadata = carried.to_metadata().unwrap();
        let read = GatewayMetadata::from_metadata(&metadata).unwrap();
        assert_eq!(read, carried);
        read.verify(&key(2)).unwrap();
        assert_eq!(read.open(&[2; 32], &Bytes32([5; 32])).unwrap(), terms);
        // Another gateway's key, a different payment, or anything
        // changed, does not open.
        assert!(read.open(&[3; 32], &Bytes32([5; 32])).is_err());
        assert!(read.open(&[2; 32], &Bytes32([6; 32])).is_err());
        let mut changed = read.clone();
        changed.sealed[0] ^= 1;
        assert!(changed.verify(&key(2)).is_err());
        let mut changed = read;
        changed.issuances.pop();
        assert!(changed.verify(&key(2)).is_err());
        assert!(
            GatewayMetadata::from_metadata(&Metadata::new(b"order 42".to_vec()).unwrap()).is_err()
        );
    }
}
