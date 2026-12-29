//! Route discovery: Nostr route announcements, pathfinding, and the fee
//! and timelock arithmetic of a route.
//!
//! Routers announce every directed pair of networks they bridge as a
//! kind-35515 event whose `d` tag is `<from>-><to>`. Payers fetch the
//! recent ones, find the best chain of hops from their network to one
//! the invoice accepts, counting fees, upfront fees and how long each
//! hop waits, leaving out hops that charge more than [`HopLimits`]
//! allow, and plan per-leg amounts and expiries.
//!
//! Routers moving test money (test mints, signet, testnets...) add a
//! [`TEST_MONEY_TAG`] tag, so explorers and payers can tell their
//! routes apart from real ones even on networks whose id does not say.
//!
//! Kept free of the node runtime so it also builds for wasm.

use crate::network::NetworkId;
use crate::offline::Signature;
use crate::primitives::XOnlyPubKey;
use crate::signing::SigningMessage;
use ritualistic::{
    EventTemplate, Filter, Kind, PublishOptions, SubscriptionOptions, Tags, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::time::Duration;
// The real `tokio` on native targets and a JS shim on wasm32.

/// Nostr event kind of route announcements.
pub const ROUTE_ANNOUNCEMENT_KIND: u16 = 35515;

/// Announcements older than this are ignored: their router is assumed
/// offline. Routers republish every 3 h, so one missed republish is
/// survived; the 5 minutes over cover the time a republish takes and
/// clocks that differ a little.
pub const ANNOUNCEMENT_MAX_AGE_SECS: u64 = 6 * 60 * 60 + 5 * 60;

/// Extra seconds the payer adds to every delta, so each receiver still
/// gets its full minimum after the time spent preparing, executing and
/// committing, and with some clock slack.
pub const DELTA_OVERSHOOT_SECS: u64 = 60;

/// How much one second of a route's expected wait is worth in msat when
/// choosing between routes: 0.3 satoshi. A hop must save at least this
/// much per second of extra wait to make a slower route worth taking.
pub const WAIT_PENALTY_MSAT_PER_SEC: u64 = 300;

/// How much more than a fee taken in the HTLC an upfront fee weighs
/// when choosing between routes, as a fraction: 1.2 times. It is paid
/// ahead, from credits bought for it, and also for attempts that fail.
pub const UPFRONT_FEE_WEIGHT: (u64, u64) = (6, 5);

/// Default hold fee, in ppm of the amount forwarded per hour locked:
/// about 9% a year.
pub const DEFAULT_UPFRONT_HOLD_FEE_PPM_PER_HOUR: u64 = 10;

/// Relays route announcements are published to and fetched from.
pub const DEFAULT_NOSTR_RELAYS: &[&str] = &["wss://nostr.wine"];

/// Relays for nodes running on test money (mutinynet, signet, test
/// mints...), keeping their announcements off the default relays.
pub const TEST_NOSTR_RELAYS: &[&str] = &[
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.damus.io",
];

/// Name of the valueless tag marking an announcement as test money.
pub const TEST_MONEY_TAG: &str = "testmoney";

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Bytes of a node key [`autoname`] encodes, away
/// from both ends so it does not echo the truncated hex shown in UIs.
const AUTONAME_BYTES: std::ops::Range<usize> = 8..12;

/// Bytes of a node key [`autohue`] derives from,
/// apart from [`AUTONAME_BYTES`] so names and colors vary independently.
const AUTOHUE_BYTES: std::ops::Range<usize> = 20..22;

/// One directed hop a router offers: receive on `from`, send on `to`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteAnnouncement {
    pub node_pubkey: XOnlyPubKey,
    pub iroh_peer_id: String,
    pub iroh_relay: Option<String>,
    pub from: NetworkId,
    pub to: NetworkId,
    /// Taken in the incoming HTLC, so only when the payment succeeds: it
    /// pays for claiming it. Tag `conditional_incoming_fee`.
    pub conditional_incoming_fee_msat: u64,
    /// Charged from the payer's credits with the router for every hop it
    /// EXECUTEs and funds an outgoing HTLC for, whether the payment then
    /// succeeds or not: it pays for funding the outgoing HTLC. Not part
    /// of the HTLC amounts. Tag `upfront_always_outgoing_fee`. See
    /// [`crate::protocol::Prepared`].
    #[serde(default)]
    pub upfront_always_outgoing_fee_msat: u64,
    /// Charged from the payer's credits along with
    /// [`RouteAnnouncement::upfront_always_outgoing_fee_msat`], but given
    /// back as soon as the hop settles: it pays for refunding the
    /// outgoing HTLC, which only a failed hop does. Tag
    /// `upfront_failure_fee`.
    #[serde(default)]
    pub upfront_failure_fee_msat: u64,
    /// Charged from the payer's credits along with
    /// [`RouteAnnouncement::upfront_always_outgoing_fee_msat`], in ppm of
    /// the amount forwarded per hour until the outgoing expiry; the part
    /// for the time left is given back once the hop settles. Tag
    /// `upfront_hold_fee`.
    #[serde(default)]
    pub upfront_hold_fee_ppm_per_hour: u64,
    /// Taken in the incoming HTLC like
    /// [`RouteAnnouncement::conditional_incoming_fee_msat`], in parts per
    /// million of the amount forwarded. Tag `conditional_relative_fee`.
    pub conditional_relative_fee_ppm: u64,
    /// Minimum seconds the router needs between its outgoing and
    /// incoming expiry, all the slack it wants included. By default its
    /// incoming network's `Network::incoming_delta_secs` and its
    /// outgoing network's `NetworkId::outgoing_lag_secs`; payers add
    /// [`DELTA_OVERSHOOT_SECS`] on top.
    pub incoming_delta_secs: u64,
    /// Smallest amount the router forwards on this hop: the larger
    /// `Network::min_htlc_msat` of its two networks, e.g. a dust limit.
    /// The hop receives at least as much as it forwards, so this bounds
    /// both of its HTLCs.
    #[serde(default)]
    pub min_htlc_msat: u64,
    /// The router moves test money on this hop ([`TEST_MONEY_TAG`]).
    #[serde(default)]
    pub test_money: bool,
}

impl RouteAnnouncement {
    /// The fee this hop takes in the HTLC for forwarding `amount_msat`:
    /// the conditional fees, absolute and relative.
    pub fn conditional_fee_msat(&self, amount_msat: u64) -> u64 {
        fee_msat(
            self.conditional_incoming_fee_msat,
            self.conditional_relative_fee_ppm,
            amount_msat,
        )
    }

    /// The fixed fees this hop charges upfront from the payer's credits
    /// for every HTLC it funds: the part kept whatever comes of it plus
    /// the part given back once it settles.
    pub fn upfront_fee_msat(&self) -> u64 {
        self.upfront_always_outgoing_fee_msat
            .saturating_add(self.upfront_failure_fee_msat)
    }

    /// The most this hop charges for locking `amount_msat` for `secs`.
    pub fn hold_fee_msat(&self, amount_msat: u64, secs: u64) -> u64 {
        hold_fee_msat(self.upfront_hold_fee_ppm_per_hour, amount_msat, secs)
    }

    /// The upfront fee as the route search weighs it: see
    /// [`UPFRONT_FEE_WEIGHT`].
    pub fn weighted_upfront_fee_msat(&self) -> u64 {
        let (numerator, denominator) = UPFRONT_FEE_WEIGHT;
        (self.upfront_fee_msat() as u128 * numerator as u128 / denominator as u128)
            .min(u64::MAX as u128) as u64
    }

    /// Expected seconds this hop adds to a payment: its outgoing HTLC is
    /// funded on `to`, and the next party waits for it there. Wallets add
    /// it over the route to estimate how long paying will take.
    pub fn expected_wait_secs(&self) -> u64 {
        self.to.expected_wait_secs()
    }

    /// The `name` in the node's kind-0 metadata, if it published one.
    pub async fn name(&self) -> Option<String> {
        let pool = ritualistic::Network::new();
        let profile = crate::rt::timeout(
            FETCH_TIMEOUT,
            ritualistic::Profile::from_metadata_fetch(&pool, self.node_pubkey),
        )
        .await
        .ok()?;
        profile
            .metadata
            .name
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
    }

    /// The router's [`autoname`].
    pub fn autoname(&self) -> String {
        autoname(&self.node_pubkey)
    }

    /// The router's [`autohue`].
    pub fn autohue(&self) -> u16 {
        autohue(&self.node_pubkey)
    }

    /// The `d` tag of this announcement: see [`route_d_tag`].
    pub fn d_tag(&self) -> String {
        route_d_tag(&self.from, &self.to)
    }

    fn to_event_template(&self, iroh_secret: &[u8; 32]) -> EventTemplate {
        let mut iroh = vec!["iroh".to_string(), self.iroh_peer_id.clone()];
        iroh.extend(self.iroh_relay.clone());
        let proof = Signature::sign(iroh_secret, &endpoint_proof_message(&self.node_pubkey));
        let mut tags = vec![
            vec!["d".to_string(), self.d_tag()],
            iroh,
            vec!["iroh_proof".to_string(), lowercase_hex::encode(proof.0)],
            vec![
                "conditional_incoming_fee".to_string(),
                self.conditional_incoming_fee_msat.to_string(),
            ],
            vec![
                "conditional_relative_fee".to_string(),
                self.conditional_relative_fee_ppm.to_string(),
            ],
            vec![
                "incoming_delta_secs".to_string(),
                self.incoming_delta_secs.to_string(),
            ],
        ];
        if self.upfront_always_outgoing_fee_msat > 0 {
            tags.push(vec![
                "upfront_always_outgoing_fee".to_string(),
                self.upfront_always_outgoing_fee_msat.to_string(),
            ]);
        }
        if self.upfront_failure_fee_msat > 0 {
            tags.push(vec![
                "upfront_failure_fee".to_string(),
                self.upfront_failure_fee_msat.to_string(),
            ]);
        }
        if self.upfront_hold_fee_ppm_per_hour > 0 {
            tags.push(vec![
                "upfront_hold_fee".to_string(),
                self.upfront_hold_fee_ppm_per_hour.to_string(),
            ]);
        }
        if self.min_htlc_msat > 0 {
            tags.push(vec![
                "min_htlc_msat".to_string(),
                self.min_htlc_msat.to_string(),
            ]);
        }
        if self.test_money {
            tags.push(vec![TEST_MONEY_TAG.to_string()]);
        }
        EventTemplate {
            created_at: Timestamp::now(),
            kind: Kind(ROUTE_ANNOUNCEMENT_KIND),
            tags: Tags(tags),
            content: String::new(),
        }
    }

    fn from_event(event: &ritualistic::Event) -> Option<Self> {
        let tag = |name: &str| {
            event
                .tags
                .iter()
                .find(|tag| tag.len() >= 2 && tag[0] == name)
        };
        let number = |name: &str| tag(name).and_then(|tag| tag[1].parse::<u64>().ok());
        let (from, to) = tag("d")?[1].split_once("->")?;
        let iroh = tag("iroh")?;
        let mut proof = [0; 64];
        lowercase_hex::decode_to_slice(&tag("iroh_proof")?[1], &mut proof).ok()?;
        Signature(proof)
            .verify(
                &iroh[1].parse().ok()?,
                &endpoint_proof_message(&event.pubkey),
            )
            .ok()?;
        let from = NetworkId::parse(from).ok()?;
        let to = NetworkId::parse(to).ok()?;
        Some(Self {
            node_pubkey: event.pubkey,
            iroh_peer_id: iroh[1].clone(),
            iroh_relay: iroh.get(2).filter(|relay| !relay.is_empty()).cloned(),
            conditional_incoming_fee_msat: number("conditional_incoming_fee").unwrap_or(0),
            conditional_relative_fee_ppm: number("conditional_relative_fee").unwrap_or(0),
            upfront_always_outgoing_fee_msat: number("upfront_always_outgoing_fee").unwrap_or(0),
            upfront_failure_fee_msat: number("upfront_failure_fee").unwrap_or(0),
            upfront_hold_fee_ppm_per_hour: number("upfront_hold_fee").unwrap_or(0),
            incoming_delta_secs: number("incoming_delta_secs")
                .filter(|delta| *delta > 0)
                .unwrap_or_else(|| from.default_incoming_delta()),
            min_htlc_msat: number("min_htlc_msat").unwrap_or(0),
            test_money: event
                .tags
                .iter()
                .any(|tag| tag.first().is_some_and(|name| name == TEST_MONEY_TAG)),
            from,
            to,
        })
    }
}

/// A memorable name derived from a node key, like
/// `misty-heron-quiet-willow`: two adjective/noun pairs, one byte of
/// [`AUTONAME_BYTES`] per word.
pub fn autoname(node_pubkey: &XOnlyPubKey) -> String {
    let [a, b, c, d] = node_pubkey.0[AUTONAME_BYTES]
        .try_into()
        .expect("AUTONAME_BYTES spans 4 bytes");
    format!(
        "{}-{}-{}-{}",
        ADJECTIVES[a as usize], NOUNS[b as usize], ADJECTIVES[c as usize], NOUNS[d as usize]
    )
}

/// A hue in degrees (`0..360`) derived from a node key, to tell nodes
/// apart at a glance in UIs.
pub fn autohue(node_pubkey: &XOnlyPubKey) -> u16 {
    let bytes = &node_pubkey.0[AUTOHUE_BYTES];
    let value = u16::from_be_bytes([bytes[0], bytes[1]]);
    (value as u32 * 360 / 65_536) as u16
}

/// The `d` tag a router announces the hop from `from` to `to` under,
/// which identifies it among the router's announcements.
pub fn route_d_tag(from: &NetworkId, to: &NetworkId) -> String {
    format!("{from}->{to}")
}

pub fn fee_msat(base_msat: u64, ppm: u64, amount_msat: u64) -> u64 {
    let proportional = (ppm as u128).saturating_mul(amount_msat as u128) / 1_000_000;
    (base_msat as u128)
        .saturating_add(proportional)
        .min(u64::MAX as u128) as u64
}

/// `ppm_per_hour` of `amount_msat` for `secs`.
pub fn hold_fee_msat(ppm_per_hour: u64, amount_msat: u64, secs: u64) -> u64 {
    let ppm_msat = (ppm_per_hour as u128).saturating_mul(amount_msat as u128);
    (ppm_msat.saturating_mul(secs as u128) / (3600 * 1_000_000)).min(u64::MAX as u128) as u64
}

/// The part of a hold fee of `max_msat` for `window_secs` that `held_secs`
/// cost, rounded up.
pub fn held_fee_msat(max_msat: u64, window_secs: u64, held_secs: u64) -> u64 {
    if held_secs >= window_secs {
        return max_msat;
    }
    (max_msat as u128 * held_secs as u128).div_ceil(window_secs as u128) as u64
}

/// What an iroh endpoint signs to let the router `node` announce it.
fn endpoint_proof_message(node: &XOnlyPubKey) -> Vec<u8> {
    let mut message = SigningMessage::new("cassis/route-endpoint/v1");
    message.raw(&node.0);
    message.into_bytes()
}

/// The route search's cost of carrying `needed_msat` over a route
/// expected to take `wait_secs`: its amount plus the time penalty at
/// [`WAIT_PENALTY_MSAT_PER_SEC`].
pub fn route_cost_msat(needed_msat: u64, wait_secs: u64) -> u64 {
    needed_msat.saturating_add(wait_secs.saturating_mul(WAIT_PENALTY_MSAT_PER_SEC))
}

/// Recent route announcements from `relays`, newest per router and
/// direction.
pub async fn fetch_announcements(relays: &[String]) -> Result<Vec<RouteAnnouncement>, String> {
    if relays.is_empty() {
        return Err("no nostr relays configured".into());
    }
    let filter = Filter {
        kinds: Some(vec![Kind(ROUTE_ANNOUNCEMENT_KIND)]),
        since: Some(Timestamp(
            crate::unix_now().saturating_sub(ANNOUNCEMENT_MAX_AGE_SECS) as u32,
        )),
        limit: Some(1000),
        ..Default::default()
    };
    let pool = ritualistic::Network::new();
    let events = crate::rt::timeout(
        FETCH_TIMEOUT,
        pool.query(relays, filter, SubscriptionOptions::default()),
    )
    .await
    .map_err(|_| "nostr relay query timed out".to_string())?;
    // `query` sorts newest first, so the first event per (router,
    // direction) is the current one.
    let mut announcements: Vec<RouteAnnouncement> = Vec::new();
    for event in &events {
        if !event.verify_signature() {
            continue;
        }
        let Some(announcement) = RouteAnnouncement::from_event(event) else {
            continue;
        };
        if !announcements.iter().any(|existing| {
            existing.node_pubkey == announcement.node_pubkey
                && existing.from == announcement.from
                && existing.to == announcement.to
        }) {
            announcements.push(announcement);
        }
    }
    Ok(announcements)
}

/// Sign and publish `announcements` with the router's node key, proving
/// with its iroh key that the endpoint they name is its own.
/// Returns, per announcement, how many relays accepted it.
pub async fn publish_announcements(
    relays: &[String],
    node_key: &ritualistic::SecretKey,
    iroh_secret: &[u8; 32],
    announcements: &[RouteAnnouncement],
) -> Vec<(String, usize)> {
    let mut pool = ritualistic::Network::new();
    let mut results = Vec::with_capacity(announcements.len());
    for announcement in announcements {
        let event = announcement
            .to_event_template(iroh_secret)
            .finalize(node_key);
        let mut replies = pool
            .publish_many(relays, event, PublishOptions::default())
            .await;
        let mut accepted = 0;
        while let Some(reply) = replies.recv().await {
            match reply.error {
                None => accepted += 1,
                Some(error) => tracing::debug!(
                    "relay {} rejected {}: {error}",
                    reply.relay_url,
                    announcement.d_tag()
                ),
            }
        }
        results.push((announcement.d_tag(), accepted));
    }
    results
}

/// One route announcement a relay keeps from a router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    /// Which hop it announces: see [`route_d_tag`].
    pub d_tag: String,
    /// When it was signed, in unix seconds.
    pub created_at: u64,
}

/// Every route announcement `relay` keeps from `router`, however old,
/// the newest per `d` tag, sorted by it.
pub async fn fetch_published(relay: &str, router: XOnlyPubKey) -> Result<Vec<Published>, String> {
    let filter = Filter {
        kinds: Some(vec![Kind(ROUTE_ANNOUNCEMENT_KIND)]),
        authors: Some(vec![router]),
        limit: Some(1000),
        ..Default::default()
    };
    let pool = ritualistic::Network::new();
    let events = crate::rt::timeout(
        FETCH_TIMEOUT,
        pool.query([relay], filter, SubscriptionOptions::default()),
    )
    .await
    .map_err(|_| format!("{relay}: query timed out"))?;
    let mut published: Vec<Published> = Vec::new();
    for event in &events {
        if event.pubkey != router || !event.verify_signature() {
            continue;
        }
        let found = Published {
            d_tag: event.tags.get_d(),
            created_at: event.created_at.0 as u64,
        };
        match published.iter_mut().find(|p| p.d_tag == found.d_tag) {
            Some(known) => known.created_at = known.created_at.max(found.created_at),
            None => published.push(found),
        }
    }
    published.sort_by(|a, b| a.d_tag.cmp(&b.d_tag));
    Ok(published)
}

/// `d` tags of every route announcement `relay` keeps from `router`,
/// however old.
pub async fn fetch_own_routes(relay: &str, router: XOnlyPubKey) -> Result<Vec<String>, String> {
    Ok(fetch_published(relay, router)
        .await?
        .into_iter()
        .map(|published| published.d_tag)
        .collect())
}

/// Publish `name` as the router's profile (kind-0 metadata), which
/// payers and explorers show instead of its [`autoname`]; `None`
/// publishes an empty profile. Returns how many relays accepted it.
pub async fn publish_name(
    relays: &[String],
    node_key: &ritualistic::SecretKey,
    name: Option<&str>,
) -> usize {
    let content = match name {
        Some(name) => serde_json::json!({ "name": name }).to_string(),
        None => "{}".to_string(),
    };
    let event = EventTemplate {
        created_at: Timestamp::now(),
        kind: Kind(0),
        tags: Tags(Vec::new()),
        content,
    }
    .finalize(node_key);
    let mut pool = ritualistic::Network::new();
    let mut replies = pool
        .publish_many(relays, event, PublishOptions::default())
        .await;
    let mut accepted = 0;
    while let Some(reply) = replies.recv().await {
        match reply.error {
            None => accepted += 1,
            Some(error) => tracing::debug!("relay {} rejected a profile: {error}", reply.relay_url),
        }
    }
    accepted
}

/// Ask `relays` to delete the router's announcements under `d_tags`
/// (a NIP-09 deletion of their addresses). Returns how many relays
/// accepted the deletion.
pub async fn delete_announcements(
    relays: &[String],
    node_key: &ritualistic::SecretKey,
    d_tags: &[String],
) -> usize {
    let pubkey = node_key.pubkey().to_hex();
    let mut tags: Vec<Vec<String>> = d_tags
        .iter()
        .map(|d| {
            vec![
                "a".to_string(),
                format!("{ROUTE_ANNOUNCEMENT_KIND}:{pubkey}:{d}"),
            ]
        })
        .collect();
    tags.push(vec!["k".to_string(), ROUTE_ANNOUNCEMENT_KIND.to_string()]);
    let event = EventTemplate {
        created_at: Timestamp::now(),
        kind: Kind(5),
        tags: Tags(tags),
        content: "route no longer offered".to_string(),
    }
    .finalize(node_key);
    let mut pool = ritualistic::Network::new();
    let mut replies = pool
        .publish_many(relays, event, PublishOptions::default())
        .await;
    let mut accepted = 0;
    while let Some(reply) = replies.recv().await {
        match reply.error {
            None => accepted += 1,
            Some(error) => {
                tracing::debug!("relay {} rejected a deletion: {error}", reply.relay_url)
            }
        }
    }
    accepted
}

/// Whether a hop charges upfront fees by default: not if it touches
/// Lightning, where credits cannot be bought.
fn charges_upfront(from: &NetworkId, to: &NetworkId) -> bool {
    from.kind() != "lightning" && to.kind() != "lightning"
}

/// The default conditional incoming fee of a hop: claiming its incoming
/// HTLC, paid only when the payment succeeds, and funding the outgoing
/// one if the hop charges nothing upfront.
pub fn default_conditional_incoming_fee_msat(from: &NetworkId, to: &NetworkId) -> u64 {
    let funding = match charges_upfront(from, to) {
        true => 0,
        false => to.default_funding_cost_msat(),
    };
    from.default_claim_cost_msat().saturating_add(funding)
}

/// The default upfront always outgoing fee of a hop: funding its
/// outgoing HTLC, which it does whatever comes of the payment.
pub fn default_upfront_always_outgoing_fee_msat(from: &NetworkId, to: &NetworkId) -> u64 {
    match charges_upfront(from, to) {
        true => to.default_funding_cost_msat(),
        false => 0,
    }
}

/// The default upfront failure fee of a hop: refunding its outgoing
/// HTLC, which a settled hop never does, so it is given back once the
/// hop settles.
pub fn default_upfront_failure_fee_msat(from: &NetworkId, to: &NetworkId) -> u64 {
    match charges_upfront(from, to) {
        true => to.default_refund_cost_msat(),
        false => 0,
    }
}

/// The default upfront hold fee of a hop, in ppm per hour.
pub fn default_upfront_hold_fee_ppm_per_hour(from: &NetworkId, to: &NetworkId) -> u64 {
    match charges_upfront(from, to) {
        true => DEFAULT_UPFRONT_HOLD_FEE_PPM_PER_HOUR,
        false => 0,
    }
}

/// The fixed fees of a hop from `from` to `to` by default, conditional
/// and upfront.
pub fn default_fixed_fee_msat(from: &NetworkId, to: &NetworkId) -> u64 {
    default_conditional_incoming_fee_msat(from, to)
        .saturating_add(default_upfront_always_outgoing_fee_msat(from, to))
        .saturating_add(default_upfront_failure_fee_msat(from, to))
}

/// Hops a payer leaves out of its routes for charging too much.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopLimits {
    /// Highest proportional fee, in ppm: 2% by default.
    pub max_fee_ppm: u64,
    /// Highest fixed fee, the conditional incoming fee plus the upfront fees at
    /// [`UPFRONT_FEE_WEIGHT`], as a multiple of the hop's default fixed
    /// fee ([`default_fixed_fee_msat`], at least 1 sat): 3 by default.
    pub max_fixed_fee_multiple: u64,
    /// Highest upfront hold fee, in ppm per hour: 5 times
    /// [`DEFAULT_UPFRONT_HOLD_FEE_PPM_PER_HOUR`] by default.
    pub max_hold_fee_ppm_per_hour: u64,
}

impl HopLimits {
    /// Leaves out no hop.
    pub const NONE: Self = Self {
        max_fee_ppm: u64::MAX,
        max_fixed_fee_multiple: u64::MAX,
        max_hold_fee_ppm_per_hour: u64::MAX,
    };

    /// The most fixed fee a hop from `from` to `to` may charge.
    pub fn max_fixed_fee_msat(&self, from: &NetworkId, to: &NetworkId) -> u64 {
        default_fixed_fee_msat(from, to)
            .max(1000)
            .saturating_mul(self.max_fixed_fee_multiple)
    }

    /// Whether `hop` charges within these limits.
    pub fn allow(&self, hop: &RouteAnnouncement) -> bool {
        let fixed = hop
            .conditional_incoming_fee_msat
            .saturating_add(hop.weighted_upfront_fee_msat());
        hop.conditional_relative_fee_ppm <= self.max_fee_ppm
            && hop.upfront_hold_fee_ppm_per_hour <= self.max_hold_fee_ppm_per_hour
            && fixed <= self.max_fixed_fee_msat(&hop.from, &hop.to)
    }
}

impl Default for HopLimits {
    fn default() -> Self {
        Self {
            max_fee_ppm: 20_000,
            max_fixed_fee_multiple: 3,
            max_hold_fee_ppm_per_hour: 5 * DEFAULT_UPFRONT_HOLD_FEE_PPM_PER_HOUR,
        }
    }
}

/// One announced hop: a router's route from one network to another.
/// Routers announce each direction once, so this names the hop.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HopId {
    pub node_pubkey: XOnlyPubKey,
    pub from: NetworkId,
    pub to: NetworkId,
}

impl RouteAnnouncement {
    /// The hop this announces.
    pub fn id(&self) -> HopId {
        HopId {
            node_pubkey: self.node_pubkey,
            from: self.from.clone(),
            to: self.to.clone(),
        }
    }
}

/// Most partial routes a [`RouteSearch`] looks at, so a large graph
/// cannot make it run for long.
const MAX_ROUTE_EXPANSIONS: usize = 10_000;

/// The `n` best chains of hops carrying `amount_msat` from `from` to
/// `to`, best first. A single empty route when `from == to`. See
/// [`RouteSearch`], which this runs for a single destination.
pub fn find_routes(
    announcements: &[RouteAnnouncement],
    from: &NetworkId,
    to: &NetworkId,
    amount_msat: u64,
    n: usize,
    skip_hops: &HashSet<HopId>,
    skip_routers: &HashSet<XOnlyPubKey>,
) -> Result<Vec<Vec<RouteAnnouncement>>, String> {
    let mut search = RouteSearch::new(
        announcements.to_vec(),
        from.clone(),
        std::slice::from_ref(to),
        amount_msat,
    );
    skip_hops
        .iter()
        .cloned()
        .for_each(|hop| search.skip_hop(hop));
    skip_routers
        .iter()
        .for_each(|node| search.skip_router(*node));
    let mut routes = Vec::new();
    while routes.len() < n {
        match search.next() {
            Some((_, hops)) => routes.push(hops),
            None if routes.is_empty() => return Err(search.none_left()),
            None => break,
        }
    }
    Ok(routes)
}

/// The chains of hops carrying an amount from one network to any of
/// several, best first, found as they are asked for.
///
/// "Best" counts both what the payment costs and how long it takes: a
/// chain's cost is its amount, plus its hops' upfront fees at
/// [`UPFRONT_FEE_WEIGHT`], plus its expected wait at
/// [`WAIT_PENALTY_MSAT_PER_SEC`]. A slower hop therefore only wins when
/// it saves at least that much per second of extra wait. A destination
/// that is the starting network is reached by an empty chain, which
/// costs nothing and so comes first.
///
/// Skipped hops and routers (e.g. ones that failed an earlier attempt)
/// are left out as if never announced, also when they are skipped after
/// the search started. So are hops that would forward less than their
/// `min_htlc_msat`, and those charging more than the search's
/// [`HopLimits`] allow (none by default, see [`RouteSearch::limit`]). No route passes a network or a router twice: a
/// router can only hold one hop per payment hash.
///
/// Searches backwards from the destinations, where the amount is known,
/// so every hop's fee is computed on the amount it actually forwards.
/// Adding a hop never makes a route cheaper or faster, so routes come
/// out of the search in order of cost.
pub struct RouteSearch {
    announcements: Vec<RouteAnnouncement>,
    from: NetworkId,
    destinations: Vec<NetworkId>,
    amount_msat: u64,
    skip_hops: HashSet<HopId>,
    skip_routers: HashSet<XOnlyPubKey>,
    limits: HopLimits,
    partials: Vec<Partial>,
    /// Best first, then fewest hops, then first found.
    queue: BinaryHeap<Reverse<(u64, usize, usize)>>,
    /// Whether a hop was left out only for the amount being too small.
    too_small: bool,
    /// Whether a hop was left out for charging more than the limits.
    too_expensive: bool,
    expansions: usize,
}

/// The end of a route, from the network `at` to destination
/// `destination`: the amount needed when entering `at`, its expected
/// wait, its hops' weighted upfront fees, and its hops backwards, as
/// indices of the announcements.
struct Partial {
    needed: u64,
    wait_secs: u64,
    upfront_msat: u64,
    at: NetworkId,
    destination: usize,
    hops: Vec<usize>,
}

impl RouteSearch {
    /// A search over `announcements` for routes carrying `amount_msat`
    /// from `from` to any of `destinations`.
    pub fn new(
        announcements: Vec<RouteAnnouncement>,
        from: NetworkId,
        destinations: &[NetworkId],
        amount_msat: u64,
    ) -> Self {
        let mut destinations = destinations.to_vec();
        let mut seen = HashSet::new();
        destinations.retain(|to| seen.insert(to.clone()));
        let partials: Vec<Partial> = destinations
            .iter()
            .enumerate()
            .map(|(destination, to)| Partial {
                needed: amount_msat,
                wait_secs: 0,
                upfront_msat: 0,
                at: to.clone(),
                destination,
                hops: Vec::new(),
            })
            .collect();
        let cost = route_cost_msat(amount_msat, 0);
        let queue = (0..partials.len())
            .map(|index| Reverse((cost, 0, index)))
            .collect();
        Self {
            announcements,
            from,
            destinations,
            amount_msat,
            skip_hops: HashSet::new(),
            skip_routers: HashSet::new(),
            limits: HopLimits::NONE,
            partials,
            queue,
            too_small: false,
            too_expensive: false,
            expansions: 0,
        }
    }

    /// Leaves out the hops charging more than `limits` allow from now on.
    pub fn limit(&mut self, limits: HopLimits) {
        self.limits = limits;
    }

    /// Leaves out `hop` from now on, also from routes already under way.
    pub fn skip_hop(&mut self, hop: HopId) {
        self.skip_hops.insert(hop);
    }

    /// Leaves out every hop of the router `node` from now on.
    pub fn skip_router(&mut self, node: XOnlyPubKey) {
        self.skip_routers.insert(node);
    }

    fn skipped(&self, hop: &RouteAnnouncement) -> bool {
        self.skip_routers.contains(&hop.node_pubkey)
            || self.skip_hops.contains(&hop.id())
            || !self.limits.allow(hop)
    }

    /// Why no route is left, once the search ended.
    pub fn none_left(&self) -> String {
        let to = self
            .destinations
            .iter()
            .map(NetworkId::to_string)
            .collect::<Vec<_>>()
            .join(" or ");
        if self.too_small {
            format!(
                "no route from {} to {to} for {} msat: some hops need more",
                self.from, self.amount_msat
            )
        } else if self.too_expensive {
            format!(
                "no route from {} to {to}: some hops charge more than allowed",
                self.from
            )
        } else {
            format!("no route from {} to {to}", self.from)
        }
    }
}

/// Routes, best first: the destination each reaches and its hops, from
/// the first. Once it ends, [`RouteSearch::none_left`] says why.
impl Iterator for RouteSearch {
    type Item = (NetworkId, Vec<RouteAnnouncement>);

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(Reverse((_, _, index))) = self.queue.pop() {
            if self.expansions >= MAX_ROUTE_EXPANSIONS {
                self.queue.clear();
                break;
            }
            self.expansions += 1;
            let partial = &self.partials[index];
            // A hop skipped since the partial was queued.
            if partial
                .hops
                .iter()
                .any(|&hop| self.skipped(&self.announcements[hop]))
            {
                continue;
            }
            if partial.at == self.from {
                let hops = partial
                    .hops
                    .iter()
                    .rev()
                    .map(|&hop| self.announcements[hop].clone())
                    .collect();
                return Some((self.destinations[partial.destination].clone(), hops));
            }
            let to = &self.destinations[partial.destination];
            let mut too_small = false;
            let mut too_expensive = false;
            let mut extended = Vec::new();
            for (i, hop) in self.announcements.iter().enumerate() {
                if hop.to != partial.at {
                    continue;
                }
                if !self.limits.allow(hop) {
                    too_expensive = true;
                    continue;
                }
                if self.skipped(hop) {
                    continue;
                }
                let visited = hop.from == *to
                    || partial.hops.iter().any(|&h| {
                        let h = &self.announcements[h];
                        h.from == hop.from || h.node_pubkey == hop.node_pubkey
                    });
                if visited {
                    continue;
                }
                if partial.needed < hop.min_htlc_msat {
                    too_small = true;
                    continue;
                }
                let Some(upstream) = partial
                    .needed
                    .checked_add(hop.conditional_fee_msat(partial.needed))
                else {
                    continue;
                };
                let mut hops = partial.hops.clone();
                hops.push(i);
                extended.push(Partial {
                    needed: upstream,
                    wait_secs: partial.wait_secs.saturating_add(hop.expected_wait_secs()),
                    upfront_msat: partial
                        .upfront_msat
                        .saturating_add(hop.weighted_upfront_fee_msat()),
                    at: hop.from.clone(),
                    destination: partial.destination,
                    hops,
                });
            }
            self.too_small |= too_small;
            self.too_expensive |= too_expensive;
            for partial in extended {
                self.queue.push(Reverse((
                    route_cost_msat(partial.needed, partial.wait_secs)
                        .saturating_add(partial.upfront_msat),
                    partial.hops.len(),
                    self.partials.len(),
                )));
                self.partials.push(partial);
            }
        }
        None
    }
}

/// Amounts and expiries of every leg of a route.
///
/// Leg `i < n` is the HTLC funding hop `i`; leg `n` is the HTLC
/// funding the payee. `amounts[i]` / `expiries[i]` belong to leg `i`,
/// so hop `i` receives `amounts[i]` until `expiries[i]` and forwards
/// `amounts[i + 1]` until `expiries[i + 1]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePlan {
    pub amounts: Vec<u64>,
    pub expiries: Vec<u64>,
    /// What hop `i` is also paid in its incoming HTLC to add to the
    /// payer's upfront credits with it once the payment completes: part
    /// of `amounts[i]`, not forwarded. See
    /// [`Prepare::upfront_refueling_msat`](crate::protocol::Prepare::upfront_refueling_msat).
    pub upfront_refuelings_msat: Vec<u64>,
}

/// Plan `route` delivering `amount_msat` to a payee who needs
/// `payee_delta_secs` to claim, starting at `now`.
///
/// Expiries decrease from payer to payee: the payee leg gets the payee's
/// delta, and each hop its announced delta between its outgoing and
/// incoming leg, each with [`DELTA_OVERSHOOT_SECS`] added so the
/// receiver can still meet it after the attempt's own setup time.
pub fn plan_route(
    route: &[RouteAnnouncement],
    amount_msat: u64,
    payee_delta_secs: u64,
    now: u64,
) -> Result<RoutePlan, String> {
    plan_route_refueling(
        route,
        &vec![0; route.len()],
        amount_msat,
        payee_delta_secs,
        now,
    )
}

/// [`plan_route`] with hop `i` also paid `upfront_refuelings_msat[i]`
/// in its incoming HTLC, on top of what it forwards and its fees, to add
/// to the payer's upfront credits with it. Each upstream hop's fee is
/// taken on what it forwards, refuelings included.
pub fn plan_route_refueling(
    route: &[RouteAnnouncement],
    upfront_refuelings_msat: &[u64],
    amount_msat: u64,
    payee_delta_secs: u64,
    now: u64,
) -> Result<RoutePlan, String> {
    let n = route.len();
    if upfront_refuelings_msat.len() != n {
        return Err("one refueling per hop expected".into());
    }
    let mut amounts = vec![amount_msat; n + 1];
    for i in (0..n).rev() {
        amounts[i] = amounts[i + 1]
            .checked_add(route[i].conditional_fee_msat(amounts[i + 1]))
            .and_then(|amount| amount.checked_add(upfront_refuelings_msat[i]))
            .ok_or("route fees overflow")?;
    }
    let mut expiries = vec![0; n + 1];
    expiries[n] = now
        .saturating_add(payee_delta_secs)
        .saturating_add(DELTA_OVERSHOOT_SECS);
    for i in (0..n).rev() {
        expiries[i] = expiries[i + 1]
            .saturating_add(route[i].incoming_delta_secs)
            .saturating_add(DELTA_OVERSHOOT_SECS);
    }
    Ok(RoutePlan {
        amounts,
        expiries,
        upfront_refuelings_msat: upfront_refuelings_msat.to_vec(),
    })
}

#[rustfmt::skip]
const ADJECTIVES: [&str; 256] = [
    "amber", "ancient", "autumn", "azure", "bitter", "black", "bold", "brave",
    "breezy", "bright", "brisk", "broken", "calm", "candid", "cedar", "chilly",
    "clear", "clever", "cloudy", "coastal", "cold", "cool", "copper", "coral",
    "cosmic", "crimson", "crisp", "curious", "damp", "dappled", "dark", "dawning",
    "deep", "dewy", "distant", "dreamy", "drifting", "dry", "dusky", "dusty",
    "eager", "early", "earthy", "east", "echoing", "elder", "empty", "faded",
    "fair", "falling", "fast", "feral", "fiery", "fleet", "floral", "foggy",
    "fragrant", "free", "fresh", "frosty", "gentle", "gilded", "glad", "gleaming",
    "glowing", "golden", "grand", "grassy", "gray", "green", "hallowed", "hazy",
    "hidden", "hollow", "honest", "humble", "hushed", "icy", "idle", "indigo",
    "ivory", "jade", "jolly", "keen", "kind", "lacy", "late", "lazy",
    "leafy", "light", "lilac", "little", "lively", "lone", "lonely", "long",
    "loud", "lucky", "lunar", "mellow", "merry", "midnight", "mild", "misty",
    "modest", "morning", "mossy", "muddy", "murky", "muted", "narrow", "nimble",
    "noble", "north", "odd", "olive", "opal", "pale", "patient", "peaceful",
    "pearl", "pine", "plain", "plucky", "polar", "proud", "purple", "quick",
    "quiet", "radiant", "rainy", "rapid", "rare", "restless", "rising", "robust",
    "rosy", "round", "royal", "ruby", "rugged", "russet", "rustic", "sacred",
    "salty", "sandy", "scarlet", "secret", "serene", "shady", "shaggy", "sharp",
    "shining", "shy", "silent", "silken", "silver", "simple", "sleepy", "slender",
    "slow", "small", "smoky", "smooth", "snowy", "soft", "solar", "solemn",
    "somber", "sonic", "south", "sparkling", "spring", "stark", "starry", "steady",
    "steep", "still", "stony", "stormy", "sturdy", "subtle", "summer", "sunny",
    "swift", "tall", "tame", "tawny", "tender", "thorny", "tidal", "tiny",
    "tranquil", "twilight", "urban", "velvet", "vernal", "violet", "vivid", "wandering",
    "warm", "wary", "watery", "wavy", "west", "whispering", "white", "wild",
    "windy", "winter", "wise", "wistful", "withered", "witty", "wooden", "woolly",
    "young", "zesty", "bashful", "blissful", "blooming", "blue", "bouncy", "brazen",
    "budding", "burly", "busy", "cheerful", "cozy", "dainty", "daring", "dazzling",
    "dizzy", "drowsy", "dutiful", "fancy", "fickle", "flinty", "fluffy", "fuzzy",
    "giddy", "glassy", "grumpy", "happy", "hardy", "jaunty", "jumpy", "knotty",
    "lanky", "lofty", "lush", "magic", "mighty", "nifty", "perky", "prickly",
];

#[rustfmt::skip]
const NOUNS: [&str; 256] = [
    "acorn", "alder", "anchor", "apple", "aspen", "aurora", "badger", "bamboo",
    "basin", "bay", "beacon", "bear", "bee", "beetle", "birch", "bird",
    "bison", "bloom", "blossom", "boulder", "brook", "breeze", "brush", "butterfly",
    "canyon", "cardinal", "cave", "cedar", "cherry", "cliff", "cloud", "clover",
    "comet", "coral", "cove", "crane", "creek", "cricket", "crow", "dawn",
    "deer", "delta", "dew", "dove", "dragonfly", "dune", "dusk", "eagle",
    "echo", "elm", "ember", "falcon", "fern", "field", "finch", "fir",
    "firefly", "flame", "flower", "fog", "forest", "fox", "frog", "frost",
    "gale", "garden", "glacier", "glade", "glen", "grove", "gull", "harbor",
    "hare", "hawk", "hazel", "heath", "hedge", "heron", "hill", "hollow",
    "horizon", "iris", "island", "ivy", "jay", "juniper", "kestrel", "lagoon",
    "lake", "lantern", "lark", "laurel", "leaf", "lily", "lotus", "lynx",
    "maple", "marsh", "meadow", "mesa", "mist", "moon", "moose", "moss",
    "moth", "mountain", "night", "oak", "ocean", "orchid", "otter", "owl",
    "palm", "peak", "pebble", "pine", "plain", "plum", "pond", "poppy",
    "prairie", "puffin", "quail", "rain", "raven", "reed", "reef", "ridge",
    "river", "robin", "rock", "rose", "sage", "salmon", "sand", "sea",
    "shadow", "shell", "shore", "sky", "slope", "snow", "sparrow", "spring",
    "spruce", "star", "stone", "storm", "stream", "summit", "sun", "swan",
    "thistle", "thorn", "thrush", "thunder", "tide", "tiger", "trail", "tree",
    "tulip", "valley", "violet", "vine", "wave", "willow", "wind", "wolf",
    "wren", "yew", "zephyr", "abyss", "arch", "arrow", "ash", "atlas",
    "autumn", "badland", "bark", "barley", "basil", "berry", "blaze", "bluff",
    "bramble", "breaker", "brine", "burrow", "cactus", "cairn", "canopy", "cascade",
    "cinder", "citrus", "clay", "cobble", "cocoa", "condor", "crag", "crest",
    "crystal", "current", "cypress", "daisy", "dale", "den", "dingo", "dolphin",
    "drift", "drizzle", "elk", "estuary", "fawn", "feather", "fjord", "flint",
    "flurry", "fountain", "gecko", "geyser", "ginger", "glimmer", "gorge", "granite",
    "grass", "grotto", "gust", "haze", "heather", "hemlock", "husk", "ibis",
    "inlet", "jasmine", "kelp", "knoll", "koi", "lichen", "linden", "loon",
    "magpie", "mango", "mantis", "marble", "mire", "monsoon", "nectar", "nettle",
    "newt", "oasis", "orbit", "osprey", "panda", "pansy", "pasture", "petal",
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offline::endpoint_public_key;

    fn hop(
        node: u8,
        from: &str,
        to: &str,
        conditional_incoming_fee_msat: u64,
        conditional_relative_fee_ppm: u64,
    ) -> RouteAnnouncement {
        RouteAnnouncement {
            node_pubkey: XOnlyPubKey([node; 32]),
            iroh_peer_id: String::new(),
            iroh_relay: None,
            from: NetworkId(from.into()),
            to: NetworkId(to.into()),
            conditional_incoming_fee_msat,
            conditional_relative_fee_ppm,
            upfront_always_outgoing_fee_msat: 0,
            upfront_failure_fee_msat: 0,
            upfront_hold_fee_ppm_per_hour: 0,
            incoming_delta_secs: 90,
            min_htlc_msat: 0,
            test_money: false,
        }
    }

    fn route(graph: &[RouteAnnouncement], from: &str, to: &str) -> Result<Vec<u8>, String> {
        route_skipping(graph, from, to, &[])
    }

    fn route_skipping(
        graph: &[RouteAnnouncement],
        from: &str,
        to: &str,
        skip: &[u8],
    ) -> Result<Vec<u8>, String> {
        routes(graph, from, to, 1, &HashSet::new(), skip).map(|mut routes| routes.remove(0))
    }

    /// The routers of the `n` cheapest routes, by their key's first byte.
    fn routes(
        graph: &[RouteAnnouncement],
        from: &str,
        to: &str,
        n: usize,
        skip_hops: &HashSet<HopId>,
        skip_routers: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        find_routes(
            graph,
            &NetworkId(from.into()),
            &NetworkId(to.into()),
            1_000_000,
            n,
            skip_hops,
            &skip_routers
                .iter()
                .map(|node| XOnlyPubKey([*node; 32]))
                .collect(),
        )
        .map(|routes| {
            routes
                .iter()
                .map(|hops| hops.iter().map(|hop| hop.node_pubkey.0[0]).collect())
                .collect()
        })
    }

    #[test]
    fn announcements_round_trip_through_events() {
        let key = ritualistic::SecretKey::generate();
        let iroh = [7; 32];
        for (
            test_money,
            min_htlc_msat,
            upfront_always_outgoing_fee_msat,
            upfront_failure_fee_msat,
        ) in [(false, 0, 0, 0), (true, 330_000, 1000, 250)]
        {
            let announcement = RouteAnnouncement {
                node_pubkey: key.pubkey(),
                iroh_peer_id: endpoint_public_key(&iroh).to_string(),
                iroh_relay: Some("https://relay.example".into()),
                upfront_hold_fee_ppm_per_hour: 10,
                test_money,
                min_htlc_msat,
                upfront_always_outgoing_fee_msat,
                upfront_failure_fee_msat,
                ..hop(0, "cashu::mint.example", "liquid::testnet", 10, 20)
            };
            let event = announcement.to_event_template(&iroh).finalize(&key);
            assert_eq!(
                RouteAnnouncement::from_event(&event).as_ref(),
                Some(&announcement)
            );
            // Another router cannot announce the endpoint as its own.
            let other = ritualistic::SecretKey::generate();
            let copied = announcement.to_event_template(&iroh).finalize(&other);
            assert_eq!(RouteAnnouncement::from_event(&copied), None);
        }
    }

    #[test]
    fn hold_fees_follow_the_time_held() {
        assert_eq!(hold_fee_msat(10, 100_000_000, 7200), 2_000);
        assert_eq!(held_fee_msat(2_000, 7200, 0), 0);
        assert_eq!(held_fee_msat(2_000, 7200, 1), 1);
        assert_eq!(held_fee_msat(2_000, 7200, 3600), 1_000);
        assert_eq!(held_fee_msat(2_000, 7200, 9000), 2_000);
        assert_eq!(held_fee_msat(2_000, 0, 0), 2_000);
    }

    #[test]
    fn autoname_words_are_distinct() {
        for words in [&ADJECTIVES, &NOUNS] {
            let unique: HashSet<_> = words.iter().collect();
            assert_eq!(unique.len(), words.len());
        }
    }

    #[test]
    fn autoname_and_autohue_read_their_own_bytes() {
        let mut node = hop(0, "a", "b", 0, 0);
        assert_eq!(node.autoname(), "amber-acorn-amber-acorn");
        assert_eq!(node.autohue(), 0);
        node.node_pubkey.0[AUTONAME_BYTES].copy_from_slice(&[255, 1, 2, 255]);
        assert_eq!(node.autoname(), "prickly-alder-autumn-petal");
        assert_eq!(node.autohue(), 0);
        node.node_pubkey.0[AUTOHUE_BYTES].copy_from_slice(&[0xff, 0xff]);
        assert_eq!(node.autohue(), 359);
        assert_eq!(node.autoname(), "prickly-alder-autumn-petal");
    }

    #[test]
    fn same_network_needs_no_hops() {
        assert_eq!(route(&[], "a", "a").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn hop_wait_follows_its_outgoing_network() {
        let to_rootstock = hop(1, "cashu::localhost", "rootstock::testnet", 0, 0);
        assert_eq!(to_rootstock.expected_wait_secs(), 60);
        let to_cashu = hop(2, "rootstock::testnet", "cashu::localhost", 0, 0);
        assert_eq!(to_cashu.expected_wait_secs(), 2);
    }

    #[test]
    fn finds_single_and_multi_hop_routes() {
        let graph = [hop(1, "a", "b", 0, 0), hop(2, "b", "c", 0, 0)];
        assert_eq!(route(&graph, "a", "b").unwrap(), vec![1]);
        assert_eq!(route(&graph, "a", "c").unwrap(), vec![1, 2]);
        assert!(route(&graph, "c", "a").is_err());
    }

    #[test]
    fn prefers_the_cheaper_route_when_it_is_fast_enough() {
        let graph = [
            hop(1, "cashu::a", "cashu::c", 10_000, 0),
            hop(2, "cashu::a", "cashu::b", 100, 0),
            hop(3, "cashu::b", "cashu::c", 100, 0),
        ];
        assert_eq!(route(&graph, "cashu::a", "cashu::c").unwrap(), vec![2, 3]);
    }

    #[test]
    fn prefers_a_faster_route_when_the_fee_gap_is_small() {
        let graph = [
            // Cheaper in fees, but a minute slower.
            hop(1, "cashu::a", "rootstock", 0, 0),
            hop(2, "rootstock", "cashu::c", 0, 0),
            // A little more expensive, but much faster.
            hop(3, "cashu::a", "fedimint::fed1q", 1_000, 0),
            hop(4, "fedimint::fed1q", "cashu::c", 1_000, 0),
        ];
        assert_eq!(route(&graph, "cashu::a", "cashu::c").unwrap(), vec![3, 4]);
    }

    #[test]
    fn avoids_skipped_routers() {
        let graph = [
            hop(1, "a", "c", 0, 0),
            hop(2, "a", "b", 100, 0),
            hop(3, "b", "c", 100, 0),
        ];
        assert_eq!(route_skipping(&graph, "a", "c", &[1]).unwrap(), vec![2, 3]);
        assert!(route_skipping(&graph, "a", "c", &[1, 3]).is_err());
    }

    /// The cheap route forwards less than its hop's minimum on the
    /// payee side, so the pricier one is taken; without it, none is.
    #[test]
    fn avoids_hops_the_amount_is_too_small_for() {
        let graph = [
            hop(1, "a", "c", 0, 0),
            hop(2, "a", "b", 100, 0),
            RouteAnnouncement {
                min_htlc_msat: 330_000,
                ..hop(3, "b", "c", 100, 0)
            },
            RouteAnnouncement {
                min_htlc_msat: 2_000_000,
                ..hop(4, "a", "c", 0, 0)
            },
        ];
        // 1_000_000 msat clears hop 3's minimum.
        assert_eq!(route_skipping(&graph, "a", "c", &[1]).unwrap(), vec![2, 3]);
        let tiny = find_routes(
            &graph[1..],
            &NetworkId("a".into()),
            &NetworkId("c".into()),
            1_000,
            1,
            &HashSet::new(),
            &HashSet::new(),
        );
        assert!(tiny.unwrap_err().contains("some hops need more"));
    }

    #[test]
    fn rejects_routes_through_the_same_router_twice() {
        let graph = [
            hop(1, "a", "b", 0, 0),
            hop(2, "b", "c", 0, 0),
            hop(1, "c", "d", 0, 0),
        ];
        assert!(route(&graph, "a", "d").is_err());
    }

    #[test]
    fn avoids_the_same_router_twice_when_another_route_exists() {
        let graph = [
            hop(1, "a", "b", 0, 0),
            hop(2, "b", "c", 0, 0),
            hop(1, "c", "d", 0, 0),
            hop(3, "c", "d", 100, 0),
        ];
        assert_eq!(route(&graph, "a", "d").unwrap(), vec![1, 2, 3]);
    }

    /// The routers of what `search` finds next, by their key's first
    /// byte, with the destination it reaches.
    fn next_route(search: &mut RouteSearch) -> Option<(String, Vec<u8>)> {
        search
            .next()
            .map(|(to, hops)| (to.0, hops.iter().map(|hop| hop.node_pubkey.0[0]).collect()))
    }

    #[test]
    fn searches_every_destination_with_the_starting_network_first() {
        let graph = [
            hop(1, "cashu::a", "cashu::b", 100, 0),
            hop(2, "cashu::a", "cashu::c", 1_000, 0),
        ];
        let destinations = ["cashu::c", "cashu::a", "cashu::b"].map(|n| NetworkId(n.into()));
        let mut search = RouteSearch::new(
            graph.to_vec(),
            NetworkId("cashu::a".into()),
            &destinations,
            1_000_000,
        );
        assert_eq!(next_route(&mut search), Some(("cashu::a".into(), vec![])));
        assert_eq!(next_route(&mut search), Some(("cashu::b".into(), vec![1])));
        assert_eq!(next_route(&mut search), Some(("cashu::c".into(), vec![2])));
        assert_eq!(next_route(&mut search), None);
    }

    #[test]
    fn skipping_a_hop_drops_the_routes_already_under_way() {
        let graph = [
            hop(1, "cashu::a", "cashu::b", 100, 0),
            hop(2, "cashu::b", "cashu::c", 100, 0),
            hop(3, "cashu::a", "cashu::b", 200, 0),
            hop(4, "cashu::a", "cashu::c", 10_000, 0),
        ];
        let mut search = RouteSearch::new(
            graph.to_vec(),
            NetworkId("cashu::a".into()),
            &[NetworkId("cashu::c".into())],
            1_000_000,
        );
        assert_eq!(next_route(&mut search).unwrap().1, vec![1, 2]);
        // Without the skip, hops 3 and 2 would come next.
        search.skip_hop(graph[1].id());
        assert_eq!(next_route(&mut search).unwrap().1, vec![4]);
        assert_eq!(next_route(&mut search), None);
        assert_eq!(search.none_left(), "no route from cashu::a to cashu::c");
    }

    #[test]
    fn lists_routes_best_first() {
        let graph = [
            hop(1, "a", "c", 300, 0),
            hop(2, "a", "b", 100, 0),
            hop(3, "b", "c", 100, 0),
            hop(4, "a", "c", 1_000, 0),
            hop(5, "b", "c", 150, 0),
        ];
        let none = HashSet::new();
        // One-hop routes win despite their higher fees: the two-hop
        // ones pay a wait penalty for their extra hop.
        assert_eq!(
            routes(&graph, "a", "c", 10, &none, &[]).unwrap(),
            vec![vec![1], vec![4], vec![2, 3], vec![2, 5]]
        );
        assert_eq!(
            routes(&graph, "a", "c", 2, &none, &[]).unwrap(),
            vec![vec![1], vec![4]]
        );
        assert!(routes(&graph, "a", "c", 0, &none, &[]).unwrap().is_empty());
    }

    #[test]
    fn skips_single_hops_or_whole_routers() {
        let graph = [
            hop(1, "a", "b", 0, 0),
            hop(1, "b", "c", 0, 0),
            hop(2, "a", "c", 100, 0),
            hop(3, "a", "b", 50, 0),
        ];
        let none = HashSet::new();
        // Router 1 cannot take both hops; one of them can go. The
        // one-hop route wins on wait, despite its fee.
        assert_eq!(
            routes(&graph, "a", "c", 10, &none, &[]).unwrap(),
            vec![vec![2], vec![3, 1]]
        );
        let one_hop = HashSet::from([graph[1].id()]);
        assert_eq!(
            routes(&graph, "a", "c", 10, &one_hop, &[]).unwrap(),
            vec![vec![2]]
        );
        assert_eq!(
            routes(&graph, "a", "c", 10, &none, &[1]).unwrap(),
            vec![vec![2]]
        );
        assert!(routes(&graph, "a", "c", 10, &none, &[1, 2]).is_err());
    }

    #[test]
    fn never_passes_a_network_twice() {
        let graph = [
            hop(1, "a", "b", 0, 0),
            hop(2, "b", "c", 0, 0),
            hop(3, "c", "b", 0, 0),
            hop(4, "b", "d", 0, 0),
        ];
        assert_eq!(
            routes(&graph, "a", "d", 10, &HashSet::new(), &[]).unwrap(),
            vec![vec![1, 4]]
        );
    }

    /// An upfront fee weighs 1.2 times a fee taken in the HTLC: 1000
    /// msat upfront loses to 1100 msat in the HTLC, but beats 1300.
    #[test]
    fn weighs_upfront_fees_a_fifth_more() {
        let upfront = |node: u8| RouteAnnouncement {
            upfront_always_outgoing_fee_msat: 800,
            upfront_failure_fee_msat: 200,
            ..hop(node, "a", "b", 0, 0)
        };
        assert_eq!(upfront(1).weighted_upfront_fee_msat(), 1200);
        let graph = [upfront(1), hop(2, "a", "b", 1100, 0)];
        assert_eq!(route(&graph, "a", "b").unwrap(), vec![2]);
        let graph = [upfront(1), hop(2, "a", "b", 1300, 0)];
        assert_eq!(route(&graph, "a", "b").unwrap(), vec![1]);
    }

    #[test]
    fn leaves_out_hops_charging_more_than_the_limits() {
        let limits = HopLimits::default();
        let id = |id: &str| NetworkId(id.into());
        // 3 times cashu's default funding cost of 1 sat.
        assert_eq!(
            limits.max_fixed_fee_msat(&id("cashu::a"), &id("cashu::b")),
            3_000
        );
        // Hops whose default fixed fee is zero count 1 sat.
        assert_eq!(
            limits.max_fixed_fee_msat(&id("fedimint::f"), &id("arkade")),
            3_000
        );
        // Bitcoin to Liquid: claiming on Bitcoin, funding and refunding
        // on Liquid.
        assert_eq!(
            limits.max_fixed_fee_msat(&id("bitcoin"), &id("liquid")),
            3 * (250_000 + 2 * 27_000)
        );
        let graph = [
            // 2% and 1 sat: allowed.
            hop(1, "cashu::a", "cashu::b", 1_000, 20_000),
            // Over 2%.
            hop(2, "cashu::a", "cashu::b", 0, 20_001),
            // 1 sat + 1.2 * 1.7 sat = 3.04 sat, over 3 sat.
            RouteAnnouncement {
                upfront_always_outgoing_fee_msat: 1_700,
                ..hop(3, "cashu::a", "cashu::b", 1_000, 0)
            },
            // 1 sat + 1.2 * 1.6 sat = 2.92 sat, within.
            RouteAnnouncement {
                upfront_always_outgoing_fee_msat: 1_600,
                ..hop(4, "cashu::a", "cashu::b", 1_000, 0)
            },
        ];
        assert!(limits.allow(&graph[0]));
        assert!(!limits.allow(&graph[1]));
        assert!(!limits.allow(&graph[2]));
        assert!(limits.allow(&graph[3]));
        let mut search = RouteSearch::new(
            graph[1..3].to_vec(),
            NetworkId("cashu::a".into()),
            &[NetworkId("cashu::b".into())],
            1_000_000,
        );
        search.limit(limits);
        assert_eq!(next_route(&mut search), None);
        assert!(search.none_left().contains("charge more than allowed"));
    }

    #[test]
    fn plan_adds_fees_upstream_and_timelocks_decrease() {
        let graph = [hop(1, "a", "b", 100, 10_000), hop(2, "b", "c", 100, 10_000)];
        let plan = plan_route(&graph, 1_000, 30, 1_000).unwrap();
        assert_eq!(plan.amounts, vec![1_221, 1_110, 1_000]);
        // Payee leg: now + 30 delta; each hop adds its 90 delta. Every
        // leg also gets the payer's overshoot.
        assert_eq!(
            plan.expiries,
            vec![
                1_000 + 30 + 3 * DELTA_OVERSHOOT_SECS + 2 * 90,
                1_000 + 30 + 2 * DELTA_OVERSHOOT_SECS + 90,
                1_000 + 30 + DELTA_OVERSHOOT_SECS,
            ]
        );
    }

    #[test]
    fn plan_without_hops_only_has_the_payee_leg() {
        let plan = plan_route(&[], 5_000, 30, 1_000).unwrap();
        assert_eq!(plan.amounts, vec![5_000]);
        assert_eq!(plan.expiries, vec![1_000 + 30 + DELTA_OVERSHOOT_SECS]);
    }

    /// fedimint -> router -> cashu -> router -> arkade, with the default
    /// margins as deltas: each hop adds the margin of its incoming
    /// network plus the payer's overshoot, so the payer's HTLC expires
    /// last.
    #[test]
    fn expiries_grow_by_each_incoming_margin() {
        let id = |spec: &str| NetworkId(spec.into());
        let (fedimint, cashu, arkade) = (id("fedimint::fed1q"), id("cashu::mint"), id("arkade"));
        let announce = |from: &NetworkId, to: &NetworkId| RouteAnnouncement {
            incoming_delta_secs: from.default_incoming_delta(),
            ..hop(1, &from.0, &to.0, 0, 0)
        };
        let route = [announce(&fedimint, &cashu), announce(&cashu, &arkade)];
        let plan = plan_route(&route, 1_000, arkade.default_incoming_delta(), 0).unwrap();
        let payee = (20 * 60) + DELTA_OVERSHOOT_SECS;
        assert_eq!(
            plan.expiries,
            vec![
                payee + (5 + 40) * 60 + 2 * DELTA_OVERSHOOT_SECS,
                payee + 5 * 60 + DELTA_OVERSHOOT_SECS,
                payee,
            ]
        );
    }
}
