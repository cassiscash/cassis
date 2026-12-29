//! The boundary between Cassis and one network.
//!
//! [`Network`] is the single trait every network crate implements. Its
//! methods are the lowest-level HTLC operations every supported layer
//! can express ("claim with the preimage of `H` before `t`, else
//! refund"). Adapters keep no per-payment state: everything they need
//! travels in the [`Htlc`] passed to them, and all coordination —
//! reservations, journaling, retries, timeouts, polling — lives in the
//! node (see `cassis-wallet`).

use crate::offline::GatewayDestination;
use crate::primitives::{
    Bytes32, Ed25519PubKey, LicashAddress, PubKey, StarknetAddress, XOnlyPubKey,
};
use async_trait::async_trait;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::convert::Infallible;
use std::fmt;
use std::marker::PhantomData;
use std::time::Duration;

/// Canonical network identifier: `<kind>` or `<kind>::<param>`.
///
/// * `cashu::<host[:port]>` — a mint, addressed without scheme
///   (loopback hosts use `http`, everything else `https`).
/// * `fedimint::<invite code>`
/// * `liquid`, `liquid::testnet`
/// * `arkade`, `arkade::mutinynet` — the public operators — or
///   `arkade::<host[:port]>`, any other operator (loopback hosts use
///   `http`, everything else `https`)
/// * `bark`, `bark::signet` — Second's public Ark servers — or
///   `bark::<host[:port]>`, any other server, addressed like an operator
/// * `bitcoin`, `bitcoin::mutinynet`, `bitcoin::regtest`
/// * `rootstock`, `rootstock::testnet`
/// * `citrea`, `citrea::testnet` — cBTC on Citrea (its testnet4 chain)
/// * `starknet-wbtc`, `starknet-wbtc::sepolia` — WBTC on Starknet
/// * `solana-wbtc` — WBTC on Solana
/// * `spark`, `spark::regtest` — Spark
/// * `lightning`, or `lightning::signet`, `lightning::mutinynet`,
///   `lightning::regtest` — Lightning on a test chain
/// * `licash::<host[:port]>` — a licash hub, addressed like a cashu mint
///
/// The same string is used on the wire, in route announcements and on
/// the command line.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NetworkId(pub String);

impl NetworkId {
    /// Parse and validate a network spec.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (kind, param) = match spec.split_once("::") {
            Some((kind, param)) => (kind, Some(param)),
            None => (spec, None),
        };
        let allowed: &[&str] = match kind {
            "cashu" => {
                let host = param.filter(|host| !host.is_empty()).ok_or(
                    "network 'cashu' requires a host, e.g. cashu::mint.example.com or \
                     cashu::localhost:3338",
                )?;
                if host.contains("://") {
                    return Err(
                        "network 'cashu' must not include a scheme; use cashu::<host>".to_string(),
                    );
                }
                return Ok(Self(spec.to_string()));
            }
            "licash" => {
                let host = param
                    .filter(|host| !host.is_empty())
                    .ok_or("network 'licash' requires a hub host, e.g. licash::hub.example.com")?;
                if host.contains("://") {
                    return Err(
                        "network 'licash' must not include a scheme; use licash::<host>"
                            .to_string(),
                    );
                }
                return Ok(Self(spec.to_string()));
            }
            "fedimint" => {
                param
                    .filter(|invite| !invite.is_empty())
                    .ok_or("network 'fedimint' requires an invite code, e.g. fedimint::fed1q...")?;
                return Ok(Self(spec.to_string()));
            }
            "arkade" => {
                if param.is_some_and(|host| host.is_empty() || host.contains("://")) {
                    return Err(
                        "network 'arkade' takes 'mutinynet', 'signet' or an operator host \
                         without scheme, e.g. arkade::127.0.0.1:7070"
                            .to_string(),
                    );
                }
                return Ok(Self(spec.to_string()));
            }
            "bark" => {
                if param.is_some_and(|host| host.is_empty() || host.contains("://")) {
                    return Err(
                        "network 'bark' takes 'signet' or a server host without scheme, \
                         e.g. bark::127.0.0.1:3535"
                            .to_string(),
                    );
                }
                return Ok(Self(spec.to_string()));
            }
            "liquid" | "rootstock" | "citrea" => &["testnet"],
            "starknet-wbtc" => &["sepolia"],
            "solana-wbtc" => &[],
            "bitcoin" => &["mutinynet", "regtest"],
            "spark" => &["regtest"],
            "lightning" => &["signet", "mutinynet", "regtest"],
            other => return Err(format!("unsupported network kind '{other}'")),
        };
        match param {
            None => Ok(Self(spec.to_string())),
            Some(param) if allowed.contains(&param) => Ok(Self(spec.to_string())),
            Some(param) => Err(format!(
                "network '{kind}' accepts {}, got '{param}'",
                if allowed.is_empty() {
                    "no parameter".to_string()
                } else {
                    format!("no parameter or '{}'", allowed.join("', '"))
                }
            )),
        }
    }

    /// The part before `::`: `cashu`, `liquid`, ...
    pub fn kind(&self) -> &str {
        self.0.split_once("::").map_or(&self.0, |(kind, _)| kind)
    }

    /// The part after `::`, if any.
    pub fn param(&self) -> Option<&str> {
        self.0.split_once("::").map(|(_, param)| param)
    }

    /// `https://<param>` for a network addressed by host (a cashu mint,
    /// an arkade operator, a bark server, a licash hub), `http` for loopback hosts.
    pub fn host_url(&self) -> Result<String, String> {
        let host = self
            .param()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| format!("{self} names no host"))?;
        let scheme = if is_loopback_host(host) {
            "http"
        } else {
            "https"
        };
        Ok(format!("{scheme}://{host}"))
    }

    /// Default safety margin of an HTLC received on this network: how
    /// long a router needs, after learning the preimage at the last
    /// moment (its outgoing HTLC's expiry), to get its claim of the
    /// incoming HTLC through before that one can be refunded. Each hop
    /// adds the margin of its incoming network, so expiries grow from
    /// the payee back to the payer.
    pub fn default_incoming_delta(&self) -> u64 {
        const MINUTE: u64 = 60;
        match self.kind() {
            // One request to the mint, timed by the mint's clock: covers
            // clock skew and short downtime.
            "cashu" => 5 * MINUTE,
            // One request to the operators, timed by their clock.
            "spark" => 5 * MINUTE,
            // Contracts expire after a number of bitcoin blocks, which
            // can come early: about four blocks of margin.
            "fedimint" => 40 * MINUTE,
            // Locks expire at a bitcoin height, and the payee's wallet
            // reveals nothing within a few blocks of it.
            "licash" => 40 * MINUTE,
            // An offchain claim co-signed by the operator, timed by the
            // chain tip's time.
            "arkade" => 20 * MINUTE,
            // The wallet gives up on the server while an exit, 144 blocks
            // on most servers, still fits before the expiry.
            "bark" => 30 * 60 * MINUTE,
            // The claim must confirm on-chain before a refund can.
            "bitcoin" => 60 * MINUTE,
            // Regular one-minute blocks.
            "liquid" => 10 * MINUTE,
            // ~30s blocks, with some variance.
            "rootstock" => 20 * MINUTE,
            // Blocks every few seconds from a single sequencer, refunds
            // timed by block timestamps.
            "citrea" | "starknet-wbtc" => 10 * MINUTE,
            // Sub-second slots, refunds timed by the cluster clock.
            "solana-wbtc" => 5 * MINUTE,
            // The hold invoice must be settled before its CLTV, counted
            // in bitcoin blocks, runs out.
            "lightning" => 60 * MINUTE,
            // Unknown kinds: the most cautious of the above.
            _ => 60 * MINUTE,
        }
    }

    /// How long after its expiry an HTLC sent on this network can still
    /// be claimed: the refund opens by the network's own clock (blocks,
    /// a chain's median time), which runs behind the wall clock, and
    /// then has to get through. A router adds it to the margin of the
    /// hop's incoming network (see [`NetworkId::default_incoming_delta`])
    /// in what it requires and announces, since a preimage revealed
    /// this late must still claim its incoming HTLC.
    pub fn outgoing_lag_secs(&self) -> u64 {
        const MINUTE: u64 = 60;
        match self.kind() {
            // The mint's clock decides, and the refund is one request.
            "cashu" => MINUTE,
            // The operators take no preimage past the expiry by their
            // clock, and look for expired HTLCs every minute.
            "spark" => 5 * MINUTE,
            // The expiry is rounded up to bitcoin blocks, which can come
            // late.
            "fedimint" | "licash" => 60 * MINUTE,
            // The operator holds the refund against the chain tip's
            // time, which waits for the next block.
            "arkade" => 60 * MINUTE,
            // The receiver can publish the HTLC as it expires, and then
            // claim it until the refund's exit delay, 144 blocks on most
            // servers, is over.
            "bark" => 30 * 60 * MINUTE,
            // The locktime is held against the median time of the last
            // 11 blocks, about an hour behind, and the refund must then
            // confirm.
            "bitcoin" => 120 * MINUTE,
            // The expiry is rounded up to one-minute blocks.
            "liquid" => 10 * MINUTE,
            // Timelocks assume the fastest block cadence, so the refund
            // of an HTLC lasting two hours opens up to an hour late.
            "rootstock" => 60 * MINUTE,
            // The refund opens by block timestamps, which follow the wall
            // clock, and is one transaction.
            "citrea" | "starknet-wbtc" | "solana-wbtc" => 10 * MINUTE,
            // The payment's CLTV counts bitcoin blocks, which can come
            // late.
            "lightning" => 60 * MINUTE,
            // Unknown kinds: the most cautious of the above.
            _ => 120 * MINUTE,
        }
    }

    /// Typical seconds one hop on this network adds to a payment on the
    /// happy path, for estimating how long a route will take. Wallets
    /// add it up hop by hop and show the total to the payer; it is an
    /// average, not a bound.
    ///
    /// Unlike [`NetworkId::default_incoming_delta`], this is not a
    /// safety margin: it says what waiting usually costs, not what a
    /// router must reserve before its incoming HTLC can be refunded.
    pub fn expected_wait_secs(&self) -> u64 {
        const MINUTE: u64 = 60;
        match self.kind() {
            // One request to the mint, usually answered at once.
            "cashu" => 2,
            // The federation's consensus and ecash issuance.
            "fedimint" => 10,
            // The hub certifies a lock in one request.
            "licash" => 3,
            // An offchain claim co-signed by the operator, often batched.
            "arkade" => 15,
            // Requests to the server, which cosigns.
            "bark" => 5,
            // Requests to the operators, which cosign.
            "spark" => 5,
            // The lockup must confirm before the receiver relies on it.
            "bitcoin" => match self.param() {
                // Mutinynet's blocks come every 30 seconds.
                Some("mutinynet") => 30,
                // Regtest mines on demand.
                Some("regtest") => 1,
                _ => 10 * MINUTE,
            },
            // Zero-conf coverage on mainnet, a propagation pause on
            // testnet; either way well under a block.
            "liquid" => 10,
            // A receipt, about one block.
            "rootstock" => MINUTE,
            // A few seconds per block from a single sequencer.
            "citrea" | "starknet-wbtc" => 5,
            // Sub-second slots.
            "solana-wbtc" => 2,
            // One hold-invoice round trip.
            "lightning" => 3,
            // Unknown kinds: the most cautious of the above.
            _ => MINUTE,
        }
    }

    /// What funding an HTLC on this network costs by default, in msat:
    /// part of the default upfront fee of a hop sending on it.
    pub fn default_funding_cost_msat(&self) -> u64 {
        match self.kind() {
            "bitcoin" => 250 * SAT,
            "liquid" => 27 * SAT,
            "rootstock" => 50 * SAT,
            "citrea" => 10 * SAT,
            "starknet-wbtc" | "solana-wbtc" => 25 * SAT,
            "lightning" => 2 * SAT,
            "cashu" | "licash" => SAT,
            _ => 0,
        }
    }

    /// What refunding an HTLC on this network costs by default, in msat,
    /// paid only when the payment fails: the part of the default upfront
    /// fee of a hop sending on it given back once the hop settles.
    pub fn default_refund_cost_msat(&self) -> u64 {
        match self.kind() {
            "bitcoin" => 250 * SAT,
            "liquid" => 27 * SAT,
            "rootstock" => 50 * SAT,
            "citrea" => 10 * SAT,
            "starknet-wbtc" | "solana-wbtc" => 25 * SAT,
            "licash" => SAT,
            _ => 0,
        }
    }

    /// What claiming an HTLC on this network costs by default, in msat,
    /// paid only when the payment succeeds: the default base fee of a
    /// hop receiving on it.
    pub fn default_claim_cost_msat(&self) -> u64 {
        match self.kind() {
            "bitcoin" => 250 * SAT,
            "liquid" => 27 * SAT,
            "rootstock" => 50 * SAT,
            "citrea" => 10 * SAT,
            _ => 0,
        }
    }
}

const SAT: u64 = 1000;

/// `localhost`, `127.0.0.1` or `::1`, with or without port and brackets.
fn is_loopback_host(host: &str) -> bool {
    let host = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if host == "::1" || host.starts_with("::1:") {
        "::1"
    } else {
        host.split(':').next().unwrap_or(host)
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

impl fmt::Display for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// What a payer locks an HTLC to on one network: who can claim it, with
/// one variant per network kind.
///
/// `L` is what a Lightning target carries: a BOLT11 hold invoice, or
/// [`Infallible`] where Lightning cannot be paid (see
/// [`crate::offline::GatewayDestination`]).
///
/// Crosses the wire as `{"network": <id>, "target": <key>}`: the key in
/// the network's own format — hex for x-only and compressed keys,
/// base58 for Solana, `0x`-hex for Starknet, or a BOLT11 hold invoice
/// for Lightning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvoiceTarget<L = String> {
    Cashu {
        network: NetworkId,
        target: XOnlyPubKey,
    },
    Fedimint {
        network: NetworkId,
        target: XOnlyPubKey,
    },
    Arkade {
        network: NetworkId,
        target: XOnlyPubKey,
    },
    Bitcoin {
        network: NetworkId,
        target: XOnlyPubKey,
    },
    Liquid {
        network: NetworkId,
        target: PubKey,
    },
    Rootstock {
        network: NetworkId,
        target: PubKey,
    },
    Lightning {
        network: NetworkId,
        invoice: L,
    },
    Citrea {
        network: NetworkId,
        target: PubKey,
    },
    StarknetWbtc {
        network: NetworkId,
        target: StarknetAddress,
    },
    SolanaWbtc {
        network: NetworkId,
        target: Ed25519PubKey,
    },
    Licash {
        network: NetworkId,
        target: LicashAddress,
    },
    Bark {
        network: NetworkId,
        target: PubKey,
    },
    Spark {
        network: NetworkId,
        target: String,
    },
}

/// What an [`InvoiceTarget::Lightning`] carries.
pub trait LightningTarget: Sized {
    /// The target paying `invoice` on `network`.
    fn from_invoice(network: &NetworkId, invoice: String) -> Result<Self, String>;

    fn invoice(&self) -> &str;
}

impl LightningTarget for String {
    fn from_invoice(_: &NetworkId, invoice: String) -> Result<Self, String> {
        Ok(invoice)
    }

    fn invoice(&self) -> &str {
        self
    }
}

/// No Lightning target at all: hold invoices need the payee online.
impl LightningTarget for Infallible {
    fn from_invoice(network: &NetworkId, _: String) -> Result<Self, String> {
        Err(format!(
            "{network} cannot be paid to an offline payee: its hold invoices need it online"
        ))
    }

    fn invoice(&self) -> &str {
        match *self {}
    }
}

impl<L: LightningTarget> InvoiceTarget<L> {
    /// The target on `network` that `target` names: a claim key in hex,
    /// or a BOLT11 invoice, as the network's kind says.
    pub fn parse(network: NetworkId, target: &str) -> Result<Self, String> {
        let x_only = || {
            target
                .parse::<XOnlyPubKey>()
                .map_err(|_| format!("{network} pays to an x-only key"))
        };
        let full = || {
            target
                .parse::<PubKey>()
                .map_err(|_| format!("{network} pays to a full public key"))
        };
        let ed25519 = || {
            target
                .parse::<Ed25519PubKey>()
                .map_err(|e| format!("{network} pays to a Solana address: {e}"))
        };
        let starknet = || {
            target
                .parse::<StarknetAddress>()
                .map_err(|e| format!("{network} pays to a Starknet address: {e}"))
        };
        let licash = || {
            target
                .parse::<LicashAddress>()
                .map_err(|e| format!("{network} pays to a licash address: {e}"))
        };
        Ok(match network.kind() {
            "cashu" => Self::Cashu {
                target: x_only()?,
                network,
            },
            "fedimint" => Self::Fedimint {
                target: x_only()?,
                network,
            },
            "arkade" => Self::Arkade {
                target: x_only()?,
                network,
            },
            "bitcoin" => Self::Bitcoin {
                target: x_only()?,
                network,
            },
            "liquid" => Self::Liquid {
                target: full()?,
                network,
            },
            "rootstock" => Self::Rootstock {
                target: full()?,
                network,
            },
            "citrea" => Self::Citrea {
                target: full()?,
                network,
            },
            "starknet-wbtc" => Self::StarknetWbtc {
                target: starknet()?,
                network,
            },
            "solana-wbtc" => Self::SolanaWbtc {
                target: ed25519()?,
                network,
            },
            "licash" => Self::Licash {
                target: licash()?,
                network,
            },
            "bark" => Self::Bark {
                target: full()?,
                network,
            },
            "spark" => Self::Spark {
                target: target.to_string(),
                network,
            },
            "lightning" => Self::Lightning {
                invoice: L::from_invoice(&network, target.to_string())?,
                network,
            },
            _ => return Err(format!("{network} is not a network kind Cassis supports")),
        })
    }

    /// The target [`InvoiceTarget::parse`] reads back.
    pub fn target_string(&self) -> String {
        match self {
            Self::Cashu { target, .. }
            | Self::Fedimint { target, .. }
            | Self::Arkade { target, .. }
            | Self::Bitcoin { target, .. } => target.to_hex(),
            Self::Liquid { target, .. }
            | Self::Rootstock { target, .. }
            | Self::Citrea { target, .. }
            | Self::Bark { target, .. } => target.to_hex(),
            Self::StarknetWbtc { target, .. } => target.to_string(),
            Self::SolanaWbtc { target, .. } => target.to_string(),
            Self::Licash { target, .. } => target.to_string(),
            Self::Spark { target, .. } => target.clone(),
            Self::Lightning { invoice, .. } => invoice.invoice().to_string(),
        }
    }
}

impl<L> InvoiceTarget<L> {
    pub fn network(&self) -> &NetworkId {
        match self {
            Self::Cashu { network, .. }
            | Self::Fedimint { network, .. }
            | Self::Arkade { network, .. }
            | Self::Bitcoin { network, .. }
            | Self::Liquid { network, .. }
            | Self::Rootstock { network, .. }
            | Self::Citrea { network, .. }
            | Self::StarknetWbtc { network, .. }
            | Self::SolanaWbtc { network, .. }
            | Self::Licash { network, .. }
            | Self::Bark { network, .. }
            | Self::Spark { network, .. }
            | Self::Lightning { network, .. } => network,
        }
    }

    /// This target, a Lightning one replaced by `lightning`.
    fn map_lightning<M, E>(
        self,
        lightning: impl FnOnce(NetworkId, L) -> Result<InvoiceTarget<M>, E>,
    ) -> Result<InvoiceTarget<M>, E> {
        Ok(match self {
            Self::Cashu { network, target } => InvoiceTarget::Cashu { network, target },
            Self::Fedimint { network, target } => InvoiceTarget::Fedimint { network, target },
            Self::Arkade { network, target } => InvoiceTarget::Arkade { network, target },
            Self::Bitcoin { network, target } => InvoiceTarget::Bitcoin { network, target },
            Self::Liquid { network, target } => InvoiceTarget::Liquid { network, target },
            Self::Rootstock { network, target } => InvoiceTarget::Rootstock { network, target },
            Self::Citrea { network, target } => InvoiceTarget::Citrea { network, target },
            Self::StarknetWbtc { network, target } => {
                InvoiceTarget::StarknetWbtc { network, target }
            }
            Self::SolanaWbtc { network, target } => InvoiceTarget::SolanaWbtc { network, target },
            Self::Licash { network, target } => InvoiceTarget::Licash { network, target },
            Self::Bark { network, target } => InvoiceTarget::Bark { network, target },
            Self::Spark { network, target } => InvoiceTarget::Spark { network, target },
            Self::Lightning { network, invoice } => lightning(network, invoice)?,
        })
    }

    /// The destination this target is, or the network and invoice of a
    /// Lightning one.
    pub fn destination(self) -> Result<GatewayDestination, (NetworkId, L)> {
        self.map_lightning(|network, invoice| Err((network, invoice)))
    }
}

impl From<GatewayDestination> for InvoiceTarget {
    fn from(destination: GatewayDestination) -> Self {
        let Ok(target) = destination.map_lightning::<String, Infallible>(|_, never| match never {});
        target
    }
}

impl<L: LightningTarget> Serialize for InvoiceTarget<L> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut target = serializer.serialize_struct("InvoiceTarget", 2)?;
        target.serialize_field("network", self.network())?;
        target.serialize_field("target", &self.target_string())?;
        target.end()
    }
}

impl<'de, L: LightningTarget> Deserialize<'de> for InvoiceTarget<L> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor<L>(PhantomData<L>);

        impl<'de, L: LightningTarget> de::Visitor<'de> for Visitor<L> {
            type Value = InvoiceTarget<L>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a network and its target")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let network = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                let target: String = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                InvoiceTarget::parse(network, &target).map_err(de::Error::custom)
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut network = None;
                let mut target = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "network" => network = Some(map.next_value()?),
                        "target" => target = Some(map.next_value::<String>()?),
                        _ => {
                            map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                let network = network.ok_or_else(|| de::Error::missing_field("network"))?;
                let target = target.ok_or_else(|| de::Error::missing_field("target"))?;
                InvoiceTarget::parse(network, &target).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_struct(
            "InvoiceTarget",
            &["network", "target"],
            Visitor(PhantomData),
        )
    }
}

/// Network-specific handle to a funded HTLC: who can claim it, in this
/// network's kind of [`InvoiceTarget`], and what the receiver needs, on
/// top of the common [`Htlc`] fields, to find, verify and claim it, and
/// what the sender needs to watch and refund it. Anything derivable
/// from the common fields (payment hash, amount) is left out so it
/// cannot disagree with them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HtlcDescriptor {
    /// NUT-14 HTLC-locked ecash proofs, one base64-encoded JSON proof
    /// per element.
    Cashu {
        proofs_b64: Vec<String>,
        target: XOnlyPubKey,
    },
    /// P2WSH lockup output on Liquid (see `cassis-liquid`). Refund opens
    /// at an absolute block height.
    Liquid {
        lockup_txid: Bytes32,
        lockup_vout: u32,
        refund_pubkey: PubKey,
        refund_locktime: u32,
        target: PubKey,
    },
    /// Arkade VHTLC (see `cassis-arkade`). The receiver is the target,
    /// the server is the operator both parties use.
    Arkade {
        sender: XOnlyPubKey,
        refund_locktime: u32,
        unilateral_claim_delay: u32,
        unilateral_refund_delay: u32,
        unilateral_refund_without_receiver_delay: u32,
        target: XOnlyPubKey,
    },
    /// P2TR lockup output on Bitcoin (see `cassis-bitcoin`). Refund
    /// opens at an absolute unix timestamp.
    Bitcoin {
        lockup_txid: Bytes32,
        lockup_vout: u32,
        refund_pubkey: XOnlyPubKey,
        refund_locktime: u32,
        target: XOnlyPubKey,
    },
    /// EtherSwap lock on Rootstock (see `cassis-rootstock`). Refund opens
    /// at a block height.
    Rootstock {
        amount_wei: u128,
        refund_address: String,
        timelock: u64,
        target: PubKey,
    },
    /// Fedimint LNv2 direct HTLC: the funded `OutgoingContract`
    /// (consensus JSON) and where it was funded.
    Fedimint {
        funding_txid: Bytes32,
        funding_out_idx: u64,
        contract: String,
        target: XOnlyPubKey,
    },
    /// A payment of the `target` BOLT11 hold invoice; LND tracks it by
    /// hash.
    Lightning { target: String },
    /// Escrow in atomiq's `EscrowManager` on Citrea (see `cassis-citrea`),
    /// funded by `refund_address` in cBTC. Refund opens after the unix
    /// timestamp `refund_after`.
    Citrea {
        amount_wei: u128,
        refund_address: String,
        sequence: u64,
        refund_after: u64,
        target: PubKey,
    },
    /// Escrow of WBTC in atomiq's escrow manager on Starknet (see
    /// `cassis-starknet-wbtc`), funded by `refund_address`. Refund opens
    /// after the unix timestamp `refund_after`.
    StarknetWbtc {
        amount_sat: u64,
        refund_address: StarknetAddress,
        sequence: u64,
        refund_after: u64,
        target: StarknetAddress,
    },
    /// Escrow of WBTC in atomiq's swap program on Solana (see
    /// `cassis-solana-wbtc`), funded by `refund_address`. Refund opens
    /// after the unix timestamp `refund_after`.
    SolanaWbtc {
        amount_sat: u64,
        refund_address: Ed25519PubKey,
        sequence: u64,
        refund_after: u64,
        target: Ed25519PubKey,
    },
    /// A hash lock at the licash hub (see `cassis-licash`), by its
    /// proposal id. Its expiry is a bitcoin height, held by the hub.
    Licash {
        lock: Bytes32,
        target: LicashAddress,
    },
    /// HTLC VTXOs at a bark server (see `cassis-bark`), each in hex with the
    /// transactions leading to it. Refund opens after a bitcoin height.
    Bark { vtxos: Vec<String>, target: PubKey },
    /// A Spark HTLC transfer (see `cassis-spark`), locked to a Spark
    /// address, by its id at the operators.
    Spark { transfer_id: String, target: String },
}

impl HtlcDescriptor {
    /// Whether `target` can claim it, on whichever network.
    pub fn pays<L: LightningTarget>(&self, target: &InvoiceTarget<L>) -> bool {
        match (self, target) {
            (Self::Cashu { target, .. }, InvoiceTarget::Cashu { target: claim, .. })
            | (Self::Fedimint { target, .. }, InvoiceTarget::Fedimint { target: claim, .. })
            | (Self::Arkade { target, .. }, InvoiceTarget::Arkade { target: claim, .. })
            | (Self::Bitcoin { target, .. }, InvoiceTarget::Bitcoin { target: claim, .. }) => {
                target == claim
            }
            (Self::Liquid { target, .. }, InvoiceTarget::Liquid { target: claim, .. })
            | (Self::Rootstock { target, .. }, InvoiceTarget::Rootstock { target: claim, .. })
            | (Self::Citrea { target, .. }, InvoiceTarget::Citrea { target: claim, .. })
            | (Self::Bark { target, .. }, InvoiceTarget::Bark { target: claim, .. }) => {
                target == claim
            }
            (
                Self::StarknetWbtc { target, .. },
                InvoiceTarget::StarknetWbtc { target: claim, .. },
            ) => target == claim,
            (Self::SolanaWbtc { target, .. }, InvoiceTarget::SolanaWbtc { target: claim, .. }) => {
                target == claim
            }
            (Self::Licash { target, .. }, InvoiceTarget::Licash { target: claim, .. }) => {
                target == claim
            }
            (Self::Spark { target, .. }, InvoiceTarget::Spark { target: claim, .. }) => {
                target == claim
            }
            (Self::Lightning { target }, InvoiceTarget::Lightning { invoice, .. }) => {
                target == invoice.invoice()
            }
            _ => false,
        }
    }
}

/// One HTLC on one network, as both parties see it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Htlc {
    pub payment_hash: Bytes32,
    /// Agreed amount. Networks with coarser units lock at least this
    /// much (rounded up).
    pub amount_msat: u64,
    /// Unix seconds before which the sender cannot refund.
    pub expiry: u64,
    pub descriptor: HtlcDescriptor,
}

/// Observed state of an outgoing HTLC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutgoingState {
    /// Funded and neither claimed nor refunded yet.
    Pending,
    /// The receiver claimed it, revealing this preimage.
    Claimed(Bytes32),
    /// The funds are back with the sender (refunded or failed).
    Refunded,
}

/// Error returned by every [`Network`] operation.
#[derive(thiserror::Error, Debug)]
pub enum NetworkError {
    /// The request or the HTLC is wrong; retrying will not help.
    #[error("invalid: {0}")]
    Invalid(String),
    /// The network or a backend service failed; retrying may help.
    #[error("network: {0}")]
    Network(String),
    /// Valid, but not usable yet (an unconfirmed lockup, say): ask
    /// again later.
    #[error("not yet: {0}")]
    NotYet(String),
}

impl NetworkError {
    pub fn invalid(message: impl fmt::Display) -> Self {
        Self::Invalid(message.to_string())
    }

    pub fn network(message: impl fmt::Display) -> Self {
        Self::Network(message.to_string())
    }

    pub fn not_yet(message: impl fmt::Display) -> Self {
        Self::NotYet(message.to_string())
    }
}

/// What a payer has to lock to fund the first HTLC of a payment, worked
/// out by the node: the network is [`InvoiceTarget::network`] of `target`.
#[derive(Clone, Debug)]
pub struct HtlcRequest {
    pub payment_hash: Bytes32,
    /// What the receiver must be able to claim. A network that charges
    /// the claimer a fee has the funder lock more to cover it.
    pub amount_msat: u64,
    /// The HTLC cannot be refunded before this (unix seconds).
    pub expiry: u64,
    pub target: InvoiceTarget,
}

/// The part of a network that watches and refunds the HTLCs a node
/// funded. Every [`Network`] is one; so is an [`HtlcFunder`].
#[async_trait]
pub trait OutgoingHtlcs: Send + Sync {
    /// The network the HTLCs are on, for logs.
    fn network_id(&self) -> NetworkId;

    /// One-shot look at an outgoing HTLC, see [`Network::check_outgoing_htlc`].
    async fn check_outgoing(&self, htlc: &Htlc) -> Result<OutgoingState, NetworkError>;

    /// Take an expired outgoing HTLC back, see [`Network::refund_outgoing_htlc`].
    async fn refund_outgoing(&self, htlc: &Htlc) -> Result<(), NetworkError>;
}

#[async_trait]
impl<N: Network + ?Sized> OutgoingHtlcs for N {
    fn network_id(&self) -> NetworkId {
        self.id()
    }

    async fn check_outgoing(&self, htlc: &Htlc) -> Result<OutgoingState, NetworkError> {
        self.check_outgoing_htlc(htlc).await
    }

    async fn refund_outgoing(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        self.refund_outgoing_htlc(htlc).await
    }
}

/// Funds a node's outgoing HTLCs from a wallet the node does not own,
/// in place of the network's own (see `Node::set_funder`). The node
/// prepares the payment and hands over each [`HtlcRequest`]; the funder
/// locks the money, with a refund path only it can take, and returns
/// the descriptor. The node also asks it for the HTLC's state and, once
/// expired, to refund it.
#[async_trait]
pub trait HtlcFunder: OutgoingHtlcs {
    /// Lock the HTLC. Returns once the receiver can verify it, like
    /// [`Network::create_outgoing_htlc`].
    async fn fund(&self, request: &HtlcRequest) -> Result<HtlcDescriptor, NetworkError>;
}

/// What a node that is paid needs of the wallet behind a network: where
/// payers lock HTLCs, and checking and claiming them. Every [`Network`]
/// is one; so is a wallet the node does not own (see `Node::set_receiver`),
/// which claims with its own keys and funds. Each method is the one of
/// [`Network`] it is named after, with the same guarantees from the node
/// and the same checks from the implementer.
#[async_trait]
pub trait HtlcReceiver: Send + Sync {
    fn network_id(&self) -> NetworkId;

    /// See [`Network::incoming_delta_secs`].
    fn incoming_delta_secs(&self) -> u64;

    /// See [`Network::min_htlc_msat`].
    fn min_htlc_msat(&self) -> u64 {
        0
    }

    /// See [`Network::receive_target`].
    async fn incoming_target(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
    ) -> Result<InvoiceTarget, NetworkError>;

    /// See [`Network::cancel_receive`].
    async fn cancel_incoming(&self, payment_hash: Bytes32) -> Result<(), NetworkError>;

    /// See [`Network::verify_incoming_htlc`].
    async fn verify_incoming(&self, htlc: &Htlc) -> Result<(), NetworkError>;

    /// See [`Network::claim_incoming_htlc`].
    async fn claim_incoming(&self, htlc: &Htlc, preimage: Bytes32) -> Result<(), NetworkError>;
}

#[async_trait]
impl<N: Network + ?Sized> HtlcReceiver for N {
    fn network_id(&self) -> NetworkId {
        self.id()
    }

    fn incoming_delta_secs(&self) -> u64 {
        Network::incoming_delta_secs(self)
    }

    fn min_htlc_msat(&self) -> u64 {
        Network::min_htlc_msat(self)
    }

    async fn incoming_target(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
    ) -> Result<InvoiceTarget, NetworkError> {
        self.receive_target(payment_hash, amount_msat, expiry).await
    }

    async fn cancel_incoming(&self, payment_hash: Bytes32) -> Result<(), NetworkError> {
        self.cancel_receive(payment_hash).await
    }

    async fn verify_incoming(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        self.verify_incoming_htlc(htlc).await
    }

    async fn claim_incoming(&self, htlc: &Htlc, preimage: Bytes32) -> Result<(), NetworkError> {
        self.claim_incoming_htlc(htlc, preimage).await
    }
}

/// A shared network, as what receives on it.
#[async_trait]
impl HtlcReceiver for std::sync::Arc<dyn Network> {
    fn network_id(&self) -> NetworkId {
        self.id()
    }

    fn incoming_delta_secs(&self) -> u64 {
        Network::incoming_delta_secs(self.as_ref())
    }

    fn min_htlc_msat(&self) -> u64 {
        Network::min_htlc_msat(self.as_ref())
    }

    async fn incoming_target(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
    ) -> Result<InvoiceTarget, NetworkError> {
        self.receive_target(payment_hash, amount_msat, expiry).await
    }

    async fn cancel_incoming(&self, payment_hash: Bytes32) -> Result<(), NetworkError> {
        self.cancel_receive(payment_hash).await
    }

    async fn verify_incoming(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        self.verify_incoming_htlc(htlc).await
    }

    async fn claim_incoming(&self, htlc: &Htlc, preimage: Bytes32) -> Result<(), NetworkError> {
        self.claim_incoming_htlc(htlc, preimage).await
    }
}

/// The one trait every network implements.
///
/// Callers (the node) guarantee before each call: amounts are
/// positive, expiries are in the future when creating, preimages hash
/// to the payment hash when claiming, and refunds are only attempted
/// once the expiry has passed. Adapters perform every network-specific
/// check listed on each method, and nothing else.
#[async_trait]
pub trait Network: Send + Sync {
    fn id(&self) -> NetworkId;

    /// Seconds this network needs to get a claim through once the
    /// preimage is known. A router requires at least this much between
    /// the expiry of its outgoing HTLC and the expiry of the incoming
    /// one it claims on this network, on top of the outgoing network's
    /// [`NetworkId::outgoing_lag_secs`]. Defaults to
    /// [`NetworkId::default_incoming_delta`].
    fn incoming_delta_secs(&self) -> u64 {
        self.id().default_incoming_delta()
    }

    /// What a payer must lock an HTLC for `payment_hash` to so that this
    /// node can claim it. Idempotent per payment hash. Networks whose
    /// target is a claim key return it without side effects; Lightning
    /// registers a hold invoice for `amount_msat` valid until `expiry`.
    async fn receive_target(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
    ) -> Result<InvoiceTarget, NetworkError>;

    /// Release whatever [`Network::receive_target`] set up for a payment
    /// that will not be funded. No-op for claim-key networks.
    async fn cancel_receive(&self, payment_hash: Bytes32) -> Result<(), NetworkError>;

    /// Check that `htlc` is a real HTLC this node can claim. Every
    /// adapter checks, in this order:
    /// 1. the descriptor is this network's kind and well formed;
    /// 2. the HTLC pays the descriptor's target, and that target is this
    ///    node's;
    /// 3. it is locked to `htlc.payment_hash`;
    /// 4. it locks at least `htlc.amount_msat`;
    /// 5. its refund cannot happen before `htlc.expiry`;
    /// 6. it is funded, final enough to rely on, and not yet spent.
    ///
    /// [`NetworkError::NotYet`] means the HTLC is right but not final
    /// enough yet (e.g. unconfirmed): callers wait and verify again.
    async fn verify_incoming_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError>;

    /// [`Network::verify_incoming_htlc`] for an HTLC paying any
    /// target, not only this node's: every check but whose
    /// target it is. A preimage server runs it before revealing the
    /// preimage of an HTLC its payee will claim later.
    async fn verify_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        let _ = htlc;
        Err(NetworkError::invalid(format!(
            "{} cannot verify HTLCs paying other keys",
            self.id()
        )))
    }

    /// Claim a verified incoming HTLC by revealing `preimage`.
    async fn claim_incoming_htlc(&self, htlc: &Htlc, preimage: Bytes32)
    -> Result<(), NetworkError>;

    /// Lock at least `amount_msat` to `target` behind `payment_hash`,
    /// refundable no earlier than `expiry`. Returns once the receiver
    /// can verify it with [`Network::verify_incoming_htlc`].
    async fn create_outgoing_htlc(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
        target: &InvoiceTarget,
    ) -> Result<HtlcDescriptor, NetworkError>;

    /// The descriptor [`Network::create_outgoing_htlc`] would return
    /// for the same arguments, on networks where it is known before
    /// anything is funded. A node journals it first, so an HTLC whose
    /// funding a restart interrupted can still be watched and refunded.
    /// A descriptor of an HTLC that was never funded must check as
    /// pending and refund without error once expired.
    fn outgoing_descriptor(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
        target: &InvoiceTarget,
    ) -> Option<HtlcDescriptor> {
        let _ = (payment_hash, amount_msat, expiry, target);
        None
    }

    /// One-shot look at an outgoing HTLC: still pending, claimed (with
    /// the revealed preimage) or refunded.
    async fn check_outgoing_htlc(&self, htlc: &Htlc) -> Result<OutgoingState, NetworkError>;

    /// Take an expired outgoing HTLC back. Called only after
    /// `htlc.expiry`; returns an error while the network does not allow
    /// the refund yet.
    async fn refund_outgoing_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError>;

    /// The smallest HTLC this network can hold, whichever side holds it
    /// (e.g. a dust limit). Routers announce it, so payers route around
    /// hops a payment is too small for, and payees leave it out of
    /// invoices. It may change while the node runs.
    fn min_htlc_msat(&self) -> u64 {
        0
    }

    /// Whether a single HTLC of `amount_msat` is at least
    /// [`Network::min_htlc_msat`]. Unlike [`Network::can_send`] it
    /// judges one HTLC, not a total.
    fn check_htlc_amount(&self, amount_msat: u64) -> Result<(), NetworkError> {
        let min = self.min_htlc_msat();
        if amount_msat < min {
            return Err(NetworkError::invalid(format!(
                "{amount_msat} msat is below its minimum HTLC of {min} msat"
            )));
        }
        Ok(())
    }

    /// Whether this node can fund an outgoing HTLC of `amount_msat`
    /// right now (balance plus any fees the lock costs).
    async fn can_send(&self, amount_msat: u64) -> Result<(), NetworkError>;

    /// Whether this node can afford to claim an incoming HTLC of
    /// `amount_msat` (e.g. gas paid from its own balance).
    async fn can_receive(&self, amount_msat: u64) -> Result<(), NetworkError>;

    /// How often a long-running node should call [`Network::maintain`];
    /// `None` when this network's wallet needs no upkeep.
    fn maintenance_interval(&self) -> Option<Duration> {
        None
    }

    /// Upkeep that keeps the wallet usable while the node runs, outside
    /// of any payment (e.g. refreshing coins before they expire).
    async fn maintain(&self) -> Result<(), NetworkError> {
        Ok(())
    }
}

/// Build the per-network child span an adapter enters around its logs.
///
/// `parent` is the caller's node span (the one carrying `node`), so a
/// log inside it renders as `[alice/rootstock::testnet]`. Passed
/// explicitly because adapter methods run on unrelated tasks.
pub fn network_span(parent: &tracing::Span, network_id: &NetworkId) -> tracing::Span {
    tracing::info_span!(parent: parent, "network", network = %network_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_kind() {
        for spec in [
            "cashu::mint.example.com",
            "cashu::localhost:3338",
            "fedimint::fed1qabc",
            "licash::hub.example.com",
            "licash::localhost:8080",
            "liquid",
            "liquid::testnet",
            "arkade",
            "arkade::mutinynet",
            "arkade::127.0.0.1:7070",
            "bark",
            "bark::signet",
            "bark::127.0.0.1:3535",
            "spark",
            "spark::regtest",
            "bitcoin",
            "bitcoin::mutinynet",
            "bitcoin::regtest",
            "rootstock",
            "rootstock::testnet",
            "citrea",
            "citrea::testnet",
            "starknet-wbtc",
            "starknet-wbtc::sepolia",
            "solana-wbtc",
            "lightning",
            "lightning::mutinynet",
        ] {
            assert_eq!(NetworkId::parse(spec).unwrap().0, spec);
        }
    }

    #[test]
    fn rejects_bad_specs() {
        for spec in [
            "cashu",
            "cashu::",
            "cashu::https://mint.example.com",
            "cashu:localhost:3338",
            "fedimint::",
            "licash",
            "licash::https://hub.example.com",
            "liquid::foo",
            "arkade::",
            "arkade::https://operator.example.com",
            "bark::",
            "bark::https://ark.example.com",
            "spark::foo",
            "bitcoin::testnet",
            "lightning::testnet",
            "citrea::sepolia",
            "solana-wbtc::devnet",
            "mystery",
        ] {
            assert!(NetworkId::parse(spec).is_err(), "{spec} should be rejected");
        }
    }

    #[test]
    fn kind_and_param() {
        let id = NetworkId::parse("cashu::localhost:3338").unwrap();
        assert_eq!(id.kind(), "cashu");
        assert_eq!(id.param(), Some("localhost:3338"));
        assert_eq!(NetworkId::parse("liquid").unwrap().param(), None);
    }

    #[test]
    fn host_url_scheme_follows_the_host() {
        let url = |id: &str| NetworkId(id.into()).host_url().unwrap();
        assert_eq!(url("cashu::mint.example.com"), "https://mint.example.com");
        assert_eq!(
            url("cashu::mint.example.com:3338"),
            "https://mint.example.com:3338"
        );
        assert_eq!(url("arkade::localhost:7070"), "http://localhost:7070");
        assert_eq!(url("cashu::127.0.0.1"), "http://127.0.0.1");
        assert_eq!(url("cashu::::1"), "http://::1");
        assert_eq!(url("cashu::[::1]:3338"), "http://[::1]:3338");
        assert!(NetworkId("liquid".into()).host_url().is_err());
    }

    #[test]
    fn default_incoming_delta_uses_the_kind() {
        let delta = |id: &str| NetworkId(id.into()).default_incoming_delta() / 60;
        assert_eq!(delta("cashu::localhost"), 5);
        assert_eq!(delta("fedimint::fed1q"), 40);
        assert_eq!(delta("arkade::mutinynet"), 20);
        assert_eq!(delta("bark::signet"), 30 * 60);
        assert_eq!(delta("bitcoin"), 60);
        assert_eq!(delta("liquid::testnet"), 10);
        assert_eq!(delta("rootstock"), 20);
        assert_eq!(delta("lightning"), 60);
        assert_eq!(delta("licash::localhost"), 40);
    }

    #[test]
    fn default_costs_use_the_kind() {
        let costs = |id: &str| {
            let id = NetworkId(id.into());
            (
                id.default_funding_cost_msat(),
                id.default_refund_cost_msat(),
                id.default_claim_cost_msat(),
            )
        };
        assert_eq!(costs("bitcoin"), (250_000, 250_000, 250_000));
        assert_eq!(costs("liquid::testnet"), (27_000, 27_000, 27_000));
        assert_eq!(costs("rootstock"), (50_000, 50_000, 50_000));
        assert_eq!(costs("citrea"), (10_000, 10_000, 10_000));
        assert_eq!(costs("solana-wbtc"), (25_000, 25_000, 0));
        assert_eq!(costs("cashu::localhost"), (1_000, 0, 0));
        assert_eq!(costs("lightning"), (2_000, 0, 0));
        assert_eq!(costs("fedimint::fed1q"), (0, 0, 0));
        assert_eq!(costs("arkade::mutinynet"), (0, 0, 0));
        assert_eq!(costs("licash::localhost"), (1_000, 1_000, 0));
    }

    #[test]
    fn expected_wait_uses_the_kind_and_chain() {
        let wait = |id: &str| NetworkId(id.into()).expected_wait_secs();
        assert_eq!(wait("cashu::localhost"), 2);
        assert_eq!(wait("fedimint::fed1q"), 10);
        assert_eq!(wait("arkade::mutinynet"), 15);
        assert_eq!(wait("bark"), 5);
        assert_eq!(wait("bitcoin"), 600);
        assert_eq!(wait("bitcoin::mutinynet"), 30);
        assert_eq!(wait("bitcoin::regtest"), 1);
        assert_eq!(wait("liquid::testnet"), 10);
        assert_eq!(wait("rootstock"), 60);
        assert_eq!(wait("citrea"), 5);
        assert_eq!(wait("starknet-wbtc"), 5);
        assert_eq!(wait("solana-wbtc"), 2);
        assert_eq!(wait("lightning"), 3);
        assert_eq!(wait("licash::localhost"), 3);
    }
}
