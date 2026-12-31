//! Router role: PREPARE / EXECUTE / DISCARD / SETTLE handling and route
//! announcements, on the networks and endpoint of a wallet
//! [`Node`](cassis_node::Node).
//!
//! Every hop is journaled in the router's [`Db`] once EXECUTEd, and a
//! settlement loop drives each to its end: claim the incoming HTLC once
//! the preimage shows up downstream, refund the outgoing one once it
//! expires.
//!
//! A route may charge upfront fees
//! ([`RouteOffer::upfront_always_outgoing_fee_msat`] and
//! [`RouteOffer::upfront_failure_fee_msat`]): from the credits the
//! payer holds here ([`Account`]), for every hop it funds an outgoing
//! HTLC for, whatever comes of the hop. PREPARE holds the fees out of
//! the credits, or names an upfront payment to buy more with; EXECUTE
//! charges them, and a hop failing before it funds the outgoing HTLC
//! gives them back ([`FailReason::keeps_upfront_fee`]), one learning the
//! preimage its failure fee and the hold fee
//! ([`RouteOffer::upfront_hold_fee_ppm_per_hour`]) of the time left. Each
//! PREPARE also reports what became of the payments and hops its payer is
//! not sure of. A PREPARE may also ask for an upfront
//! refueling: more in the incoming HTLC than the hop needs, credited
//! to the payer once the hop learns the preimage. Upfront
//! payments are paid to this node as invoices it keeps no record of,
//! which [`UpfrontReceiver`] recognises by their [`UpfrontMetadata`]; it
//! journals each before claiming it, and the settlement loop finishes
//! those interrupted.

use crate::db::{
    Account, AccountKey, Attempt, AttemptOutcome, Charge, ChargeId, Credited, Db, Hop, HopId,
    HopState, UpfrontClaim, UpfrontClaimHash, UpfrontPayment, UpfrontPaymentHash, WriteTx,
};
use async_trait::async_trait;
use cassis_core::network::{Htlc, InvoiceTarget, Network, NetworkId};
use cassis_core::protocol::{
    Commit, Discard, Execute, FailReason, MAX_UPFRONT_PENDING, Prepare, PreparePayee, Prepared,
    Request, Response, Settle, UpfrontCharge, UpfrontMetadata, UpfrontPending, UpfrontTerms,
};
use cassis_core::routing::{self, RouteAnnouncement};
use cassis_core::transport::Handler;
use cassis_core::{Bytes32, OperationId, unix_now};
use cassis_node::Node;
use cassis_node::node::{
    INLINE_WAIT, Outcome, PreimageReleaser, Released, Unverified, settle_outgoing, verify_incoming,
};
use cassis_node::stored::StoredFailReason;
use iroh_base::PublicKey;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::{error, info, warn};

/// How long a PREPARE reservation waits for its EXECUTE.
const RESERVATION_TTL_SECS: u64 = 600;
/// Announcements are republished well within
/// [`routing::ANNOUNCEMENT_MAX_AGE_SECS`].
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(3 * 60 * 60);
const SETTLE_INTERVAL: Duration = Duration::from_secs(10);
/// How long after its expiry an upfront payment is still tried to claim.
const CLAIM_GIVE_UP_SECS: u64 = 7 * 24 * 60 * 60;
/// A hop is only announced while its outgoing network can send this
/// much: 5000 sat.
const MIN_ANNOUNCED_SEND_MSAT: u64 = 5_000_000;

/// Optional PREPARE veto: a rejection reason, or `None` to proceed.
pub type PrepareVeto = Arc<dyn Fn(&Prepare) -> Option<String> + Send + Sync>;

/// One directed hop this node offers: receive on `from`, send on `to`,
/// under its own terms and announced on its own relays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteOffer {
    pub from: NetworkId,
    pub to: NetworkId,
    /// Taken in the incoming HTLC, so only when the payment succeeds.
    pub conditional_incoming_fee_msat: u64,
    /// Taken in the incoming HTLC like
    /// [`RouteOffer::conditional_incoming_fee_msat`], in ppm of what the
    /// hop forwards.
    pub conditional_relative_fee_ppm: u64,
    /// Seconds the hop requires and announces between its outgoing and
    /// its incoming expiry, instead of [`RouteOffer::incoming_delta_secs`]'s
    /// default.
    pub incoming_delta_secs: Option<u64>,
    pub nostr_relays: Vec<String>,
    /// Mark the announcement as test money ([`routing::TEST_MONEY_TAG`]).
    pub test_money: bool,
    /// Charged from the payer's upfront credits for every hop that
    /// funds its outgoing HTLC, whatever comes of it, instead of in the
    /// HTLC: what funding it costs.
    pub upfront_always_outgoing_fee_msat: u64,
    /// Charged like [`RouteOffer::upfront_always_outgoing_fee_msat`],
    /// but given back once the hop settles: what refunding the outgoing
    /// HTLC would have cost.
    pub upfront_failure_fee_msat: u64,
    /// Charged likewise, in ppm of the amount forwarded per hour until
    /// the outgoing expiry; the part for the time left is given back once
    /// the hop settles.
    pub upfront_hold_fee_ppm_per_hour: u64,
}

impl RouteOffer {
    /// The incoming delta the hop requires and announces: the configured
    /// one, else what `incoming` and `to` need (see [`hop_delta_secs`]).
    fn incoming_delta_secs(&self, incoming: &dyn Network) -> u64 {
        self.incoming_delta_secs
            .unwrap_or_else(|| hop_delta_secs(incoming, &self.to))
    }

    /// `from -> to` at the default fees, on the default relays: the
    /// claim cost of `from` as the base fee, and the funding, refund and
    /// hold costs of `to` upfront.
    pub fn new(from: NetworkId, to: NetworkId) -> Self {
        Self {
            conditional_incoming_fee_msat: routing::default_conditional_incoming_fee_msat(
                &from, &to,
            ),
            upfront_always_outgoing_fee_msat: routing::default_upfront_always_outgoing_fee_msat(
                &from, &to,
            ),
            upfront_failure_fee_msat: routing::default_upfront_failure_fee_msat(&from, &to),
            upfront_hold_fee_ppm_per_hour: routing::default_upfront_hold_fee_ppm_per_hour(
                &from, &to,
            ),
            from,
            to,
            conditional_relative_fee_ppm: 500,
            incoming_delta_secs: None,
            nostr_relays: routing::DEFAULT_NOSTR_RELAYS
                .iter()
                .map(|relay| relay.to_string())
                .collect(),
            test_money: false,
        }
    }
}

/// Terms this node routes under.
#[derive(Clone)]
pub struct RoutingPolicy {
    /// The only hops this node forwards and announces.
    pub routes: Vec<RouteOffer>,
    /// Relays to delete this node's announcements from when they are not
    /// offered there (anymore), on top of every route's relays.
    pub cleanup_relays: Vec<String>,
    /// Most PREPARE reservations held at once.
    pub max_reservations: usize,
    /// Longest an incoming HTLC may run from its PREPARE: how long a
    /// hop that never settles can keep this node's funds locked.
    pub max_htlc_secs: u64,
    /// Runs after the built-in checks, before anything is reserved.
    pub prepare_veto: Option<PrepareVeto>,
}

impl Default for RoutingPolicy {
    fn default() -> Self {
        Self {
            routes: Vec::new(),
            cleanup_relays: Vec::new(),
            max_reservations: 100,
            max_htlc_secs: 3 * 24 * 60 * 60,
            prepare_veto: None,
        }
    }
}

impl RoutingPolicy {
    fn route(&self, from: &NetworkId, to: &NetworkId) -> Option<&RouteOffer> {
        self.routes
            .iter()
            .find(|route| route.from == *from && route.to == *to)
    }
}

/// Seconds a hop needs between its outgoing and its incoming expiry: the
/// outgoing HTLC can still be claimed for a while after its expiry (see
/// [`NetworkId::outgoing_lag_secs`]), and the incoming one must then
/// still take the claim.
fn hop_delta_secs(incoming: &dyn Network, outgoing: &NetworkId) -> u64 {
    incoming
        .incoming_delta_secs()
        .saturating_add(outgoing.outgoing_lag_secs())
}

/// A PREPARE waiting for its EXECUTE.
struct Reservation {
    prepare: Prepare,
    owner: PublicKey,
    /// The answer, with what the payer locks to; `None` while the
    /// networks are asked.
    answer: Option<Prepared>,
    /// What EXECUTE charges from the payer's upfront credits whatever
    /// comes of the hop.
    upfront_always_outgoing_fee_msat: u64,
    /// What it charges on top, given back once the hop settles.
    upfront_failure_fee_msat: u64,
    /// What it charges for holding the hop, until the outgoing expiry
    /// `hold_secs` away.
    upfront_hold_fee_msat: u64,
    hold_secs: u64,
    /// Held out of the payer's credits, which covered it at PREPARE.
    hold_msat: u64,
    expires_at: u64,
}

/// Handle to a router. Cheap to clone.
#[derive(Clone)]
pub struct Router(Arc<Inner>);

struct Inner {
    node: Node,
    db: Arc<Db>,
    routing: RwLock<Option<RoutingPolicy>>,
    reservations: tokio::sync::Mutex<HashMap<OperationId, Reservation>>,
}

impl Router {
    /// Route on `node`, which must serve: answer its hop requests, resume
    /// the hops journaled in `db`, and settle them in the background.
    pub fn start(node: Node, db: Arc<Db>) -> Result<Self, String> {
        let router = Self(Arc::new(Inner {
            node,
            db,
            routing: RwLock::new(None),
            reservations: Default::default(),
        }));
        router.resume()?;
        router
            .node()
            .set_preimage_releaser(Arc::new(UpfrontReceiver {
                db: router.0.db.clone(),
                secret: router.node().keys().upfront_secret(),
            }));
        let handling = router.clone();
        let handler: Handler = Arc::new(move |request, peer| {
            let router = handling.clone();
            Box::pin(async move { router.handle(request, peer).await })
        });
        router.node().route_with(handler);
        router.node().spawn(router.clone().settle_loop());
        Ok(router)
    }

    pub fn node(&self) -> &Node {
        &self.0.node
    }

    pub fn db(&self) -> &Db {
        &self.0.db
    }

    async fn handle(&self, request: Request, peer: PublicKey) -> Response {
        match request {
            Request::Prepare(prepare) => Response::Prepared(self.prepare(prepare, peer).await),
            Request::Execute(execute) => self.execute(execute, peer).await,
            Request::Discard(discard) => {
                self.discard(discard, peer).await;
                Response::Discarded
            }
            Request::Settle(settle) => {
                self.settle_hop(settle, peer).await;
                Response::Settled
            }
            _ => Response::Error("not a hop request".into()),
        }
    }

    /// Start routing the hops `policy` offers: accept PREPAREs for them,
    /// keep their announcements published, and delete this node's
    /// announcements of anything else.
    pub fn start_routing(&self, policy: RoutingPolicy) {
        self.set_routing(policy);
        let router = self.clone();
        self.node().spawn(async move {
            loop {
                router.announce().await;
                tokio::time::sleep(ANNOUNCE_INTERVAL).await;
            }
        });
    }

    /// Replace the policy routed under since [`Router::start_routing`],
    /// announced at the next interval or [`Router::announce`].
    pub fn set_routing(&self, policy: RoutingPolicy) {
        *self.0.routing.write().unwrap_or_else(|e| e.into_inner()) = Some(policy);
    }

    /// Publish `name` as this node's profile on `relays`: see
    /// [`routing::publish_name`].
    pub async fn publish_name(&self, relays: &[String], name: Option<&str>) -> usize {
        routing::publish_name(relays, &self.node().keys().node, name).await
    }

    fn routing(&self) -> Option<RoutingPolicy> {
        self.0
            .routing
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Publish the announcements of the hops routed now whose outgoing
    /// network can send [`MIN_ANNOUNCED_SEND_MSAT`], and delete this
    /// node's others from every relay that has them, as
    /// [`Router::start_routing`] does every interval.
    pub async fn announce(&self) {
        let Some(policy) = self.routing() else {
            return;
        };
        let node = self.node();
        let relay = node.transport().home_relay().await;
        // What each relay should keep from this node, by `d` tag.
        let mut wanted: HashMap<String, HashSet<String>> = policy
            .cleanup_relays
            .iter()
            .map(|relay| (relay.clone(), HashSet::new()))
            .collect();
        for route in &policy.routes {
            let d_tag = routing::route_d_tag(&route.from, &route.to);
            for nostr_relay in &route.nostr_relays {
                wanted
                    .entry(nostr_relay.clone())
                    .or_default()
                    .insert(d_tag.clone());
            }
            let (Ok(incoming), Ok(outgoing)) = (node.network(&route.from), node.network(&route.to))
            else {
                warn!(
                    "not announcing {d_tag}: {} or {} is not open",
                    route.from, route.to
                );
                continue;
            };
            if let Err(error) = outgoing.can_send(MIN_ANNOUNCED_SEND_MSAT).await {
                warn!(
                    "not announcing {d_tag}: cannot send {} sat on {}: {error}",
                    MIN_ANNOUNCED_SEND_MSAT / 1000,
                    route.to
                );
                continue;
            }
            let announcement = RouteAnnouncement {
                node_pubkey: node.node_pubkey(),
                iroh_peer_id: node.iroh_peer_id(),
                iroh_relay: relay.clone(),
                from: route.from.clone(),
                to: route.to.clone(),
                conditional_incoming_fee_msat: route.conditional_incoming_fee_msat,
                conditional_relative_fee_ppm: route.conditional_relative_fee_ppm,
                upfront_always_outgoing_fee_msat: route.upfront_always_outgoing_fee_msat,
                upfront_failure_fee_msat: route.upfront_failure_fee_msat,
                upfront_hold_fee_ppm_per_hour: route.upfront_hold_fee_ppm_per_hour,
                incoming_delta_secs: route.incoming_delta_secs(incoming.as_ref()),
                min_htlc_msat: incoming.min_htlc_msat().max(outgoing.min_htlc_msat()),
                test_money: route.test_money,
            };
            for (d_tag, accepted) in routing::publish_announcements(
                &route.nostr_relays,
                &node.keys().node,
                &node.keys().iroh,
                &[announcement],
            )
            .await
            {
                info!(
                    "announced {d_tag} to {accepted}/{} relay(s)",
                    route.nostr_relays.len()
                );
            }
        }
        for (nostr_relay, keep) in &wanted {
            let stale: Vec<String> =
                match routing::fetch_own_routes(nostr_relay, node.node_pubkey()).await {
                    Ok(found) => found.into_iter().filter(|d| !keep.contains(d)).collect(),
                    Err(error) => {
                        warn!("listing own announcements: {error}");
                        continue;
                    }
                };
            if stale.is_empty() {
                continue;
            }
            let accepted = routing::delete_announcements(
                std::slice::from_ref(nostr_relay),
                &node.keys().node,
                &stale,
            )
            .await;
            if accepted > 0 {
                info!("deleted {} from {nostr_relay}", stale.join(", "));
            } else {
                warn!("{nostr_relay} refused to delete {}", stale.join(", "));
            }
        }
    }

    async fn prepare(&self, prepare: Prepare, peer: PublicKey) -> Result<Prepared, String> {
        let result = self.reserve(&prepare, peer).await;
        match &result {
            Ok(prepared) => info!(
                "PREPARE {} accepted: {} msat {} -> {} msat {}{}",
                prepare.payment_hash.short(),
                prepare.amount_msat,
                prepare.incoming_network,
                prepare.outgoing_amount_msat,
                prepare.outgoing_network,
                match prepared.upfront.payment_hash {
                    Some(_) => format!(
                        ", short of upfront credits ({} msat)",
                        prepared.upfront.credits_msat
                    ),
                    None => String::new(),
                }
            ),
            Err(reason) => warn!(
                "PREPARE {} rejected: {reason}",
                prepare.payment_hash.short()
            ),
        }
        result
    }

    async fn reserve(&self, prepare: &Prepare, peer: PublicKey) -> Result<Prepared, String> {
        let policy = self.routing().ok_or("this node does not route")?;
        let incoming = self.node().network(&prepare.incoming_network)?;
        let outgoing = self.node().network(&prepare.outgoing_network)?;
        let now = unix_now();
        if prepare.payment_hash.0 == [0; 32] {
            return Err("zero payment hash".into());
        }
        if prepare.incoming_network == prepare.outgoing_network {
            return Err("incoming and outgoing network are the same".into());
        }
        if prepare.upfront_pending.len() > MAX_UPFRONT_PENDING {
            return Err(format!(
                "more than {MAX_UPFRONT_PENDING} pending changes to the upfront credits"
            ));
        }
        if prepare.outgoing_amount_msat == 0 || prepare.outgoing_amount_msat > prepare.amount_msat {
            return Err("outgoing amount must be positive and at most the incoming amount".into());
        }
        let route = policy
            .route(&prepare.incoming_network, &prepare.outgoing_network)
            .ok_or_else(|| {
                format!(
                    "this node does not route {} -> {}",
                    prepare.incoming_network, prepare.outgoing_network
                )
            })?;
        let fee = routing::fee_msat(
            route.conditional_incoming_fee_msat,
            route.conditional_relative_fee_ppm,
            prepare.outgoing_amount_msat,
        );
        let upfront_always_outgoing_fee_msat = route.upfront_always_outgoing_fee_msat;
        let upfront_failure_fee_msat = route.upfront_failure_fee_msat;
        let hold_secs = prepare.outgoing_expiry.saturating_sub(now);
        let upfront_hold_fee_msat = routing::hold_fee_msat(
            route.upfront_hold_fee_ppm_per_hour,
            prepare.outgoing_amount_msat,
            hold_secs,
        );
        let upfront_fee_msat = upfront_always_outgoing_fee_msat
            .saturating_add(upfront_failure_fee_msat)
            .saturating_add(upfront_hold_fee_msat);
        // The refueling is not ours to keep as a fee, nor to forward.
        let paid = prepare.amount_msat - prepare.outgoing_amount_msat;
        if paid < prepare.upfront_refueling_msat.saturating_add(fee) {
            return Err(format!(
                "fee below the announced {fee} msat on top of the {} msat of upfront refueling",
                prepare.upfront_refueling_msat
            ));
        }
        if prepare.outgoing_expiry <= now {
            return Err("outgoing expiry is in the past".into());
        }
        // Worst case the downstream claims as late as the outgoing
        // network lets it; the incoming network must still have time to
        // take our claim.
        let delta = route.incoming_delta_secs(incoming.as_ref());
        if prepare.incoming_expiry < prepare.outgoing_expiry.saturating_add(delta) {
            return Err(format!(
                "incoming expiry must be at least {delta}s after the outgoing expiry"
            ));
        }
        if prepare.incoming_expiry > now.saturating_add(policy.max_htlc_secs) {
            return Err(format!(
                "incoming expiry must be within {}s",
                policy.max_htlc_secs
            ));
        }
        if let Some(reason) = policy.prepare_veto.as_ref().and_then(|veto| veto(prepare)) {
            return Err(reason);
        }

        // Reserve first, then ask the networks without holding up the
        // other hops.
        let promised = {
            let mut reservations = self.0.reservations.lock().await;
            if let Some(existing) = reservations.get(&prepare.operation_id) {
                return match &existing.answer {
                    Some(answer) if existing.owner == peer && existing.prepare == *prepare => {
                        Ok(answer.clone())
                    }
                    None if existing.owner == peer && existing.prepare == *prepare => {
                        Err("still preparing: ask again".into())
                    }
                    _ => Err("operation id already in use".into()),
                };
            }
            if reservations.len() >= policy.max_reservations {
                return Err("too many pending reservations".into());
            }
            let in_flight = self.db().hops().by_in_flight(true).map_err(db_error)?;
            let hash_in_use = reservations
                .values()
                .any(|reservation| reservation.prepare.payment_hash == prepare.payment_hash)
                || in_flight
                    .iter()
                    .any(|hop| hop.payment_hash == prepare.payment_hash.0);
            if hash_in_use {
                return Err("payment hash already has an active attempt here".into());
            }
            // What other hops are about to send on the outgoing network.
            let promised: u64 = reservations
                .values()
                .filter(|reservation| {
                    reservation.prepare.outgoing_network == prepare.outgoing_network
                })
                .map(|reservation| reservation.prepare.outgoing_amount_msat)
                .chain(
                    in_flight
                        .iter()
                        .filter(|hop| {
                            matches!(hop.state, HopState::Verifying | HopState::Funding)
                                && hop.outgoing_network == prepare.outgoing_network.0
                        })
                        .map(|hop| hop.outgoing_amount_msat),
                )
                .fold(0, u64::saturating_add);
            reservations.insert(
                prepare.operation_id,
                Reservation {
                    prepare: prepare.clone(),
                    owner: peer,
                    answer: None,
                    upfront_always_outgoing_fee_msat,
                    upfront_failure_fee_msat,
                    upfront_hold_fee_msat,
                    hold_secs,
                    hold_msat: 0,
                    expires_at: now + RESERVATION_TTL_SECS,
                },
            );
            promised
        };
        let asked = async {
            outgoing
                .check_htlc_amount(prepare.outgoing_amount_msat)
                .map_err(|e| format!("cannot send on {}: {e}", prepare.outgoing_network))?;
            incoming
                .check_htlc_amount(prepare.amount_msat)
                .map_err(|e| format!("cannot receive on {}: {e}", prepare.incoming_network))?;
            outgoing
                .can_send(prepare.outgoing_amount_msat.saturating_add(promised))
                .await
                .map_err(|e| format!("cannot send on {}: {e}", prepare.outgoing_network))?;
            incoming
                .can_receive(prepare.amount_msat)
                .await
                .map_err(|e| format!("cannot receive on {}: {e}", prepare.incoming_network))?;
            incoming
                .receive_target(
                    prepare.payment_hash,
                    prepare.amount_msat,
                    prepare.incoming_expiry,
                )
                .await
                .map_err(|e| format!("cannot receive on {}: {e}", prepare.incoming_network))
        }
        .await;
        let mut reservations = self.0.reservations.lock().await;
        match asked {
            Ok(target) if reservations.contains_key(&prepare.operation_id) => {
                let (credits, credited, charges) =
                    match self.credits(*peer.as_bytes(), &prepare.upfront_pending) {
                        Ok(credits) => credits,
                        Err(error) => {
                            reservations.remove(&prepare.operation_id);
                            drop(reservations);
                            self.release(&prepare.incoming_network, prepare.payment_hash)
                                .await;
                            return Err(db_error(error));
                        }
                    };
                let held: u64 = reservations
                    .iter()
                    .filter(|(id, reservation)| {
                        reservation.owner == peer && **id != prepare.operation_id
                    })
                    .map(|(_, reservation)| reservation.hold_msat)
                    .fold(0, u64::saturating_add);
                let covered = credits.saturating_sub(held) >= upfront_fee_msat;
                let upfront_payment = (!covered).then(|| {
                    let issued = UpfrontMetadata::random();
                    let secret = self.node().keys().upfront_secret();
                    (issued.preimage(&secret).sha256(), issued.encode())
                });
                let answer = Prepared {
                    target,
                    incoming_delta_secs: Some(incoming.incoming_delta_secs()),
                    upfront: UpfrontTerms {
                        always_outgoing_fee_msat: upfront_always_outgoing_fee_msat,
                        failure_fee_msat: upfront_failure_fee_msat,
                        hold_fee_msat: upfront_hold_fee_msat,
                        credited,
                        charges,
                        credits_msat: credits,
                        payment_hash: upfront_payment.as_ref().map(|(hash, _)| *hash),
                        payment_metadata: upfront_payment.map(|(_, metadata)| metadata),
                    },
                };
                let reservation = reservations
                    .get_mut(&prepare.operation_id)
                    .expect("checked above");
                reservation.hold_msat = if covered { upfront_fee_msat } else { 0 };
                reservation.answer = Some(answer.clone());
                Ok(answer)
            }
            Ok(_) => {
                // Discarded meanwhile.
                drop(reservations);
                self.release(&prepare.incoming_network, prepare.payment_hash)
                    .await;
                Err("discarded while preparing".into())
            }
            Err(error) => {
                reservations.remove(&prepare.operation_id);
                Err(error)
            }
        }
    }

    /// The credits of `payer`, and which of the `pending` payments and
    /// hops of its own changed them, all as of the same moment.
    fn credits(
        &self,
        payer: [u8; 32],
        pending: &UpfrontPending,
    ) -> orangedb::Result<(u64, Vec<Bytes32>, Vec<UpfrontCharge>)> {
        self.db().read(|tx| {
            let credits = tx
                .accounts()
                .get(AccountKey(payer))?
                .map_or(0, |account| account.balance_msat);
            let mut credited = Vec::new();
            for hash in &pending.payments {
                if tx
                    .upfront_payments()
                    .get(UpfrontPaymentHash(hash.0))?
                    .is_some_and(|payment| payment.payer == payer)
                {
                    credited.push(*hash);
                }
            }
            let mut charges = Vec::new();
            for id in &pending.operations {
                if let Some(charge) = tx.charges().get(ChargeId(id.0))?
                    && charge.payer == payer
                {
                    charges.push(UpfrontCharge {
                        operation_id: *id,
                        charged_msat: charge.charged_msat,
                        given_back_msat: charge.given_back_msat,
                        closed: charge.closed,
                    });
                }
            }
            Ok((credits, credited, charges))
        })
    }

    /// Start forwarding a prepared hop, or report on one already
    /// started: [`Response::Executed`] once the outgoing HTLC is funded,
    /// [`Response::Pending`] while the incoming one is not final yet.
    async fn execute(&self, execute: Execute, peer: PublicKey) -> Response {
        let known = match self.hop(&execute.operation_id) {
            Ok(hop) => hop.is_some(),
            Err(error) => return Response::Error(error),
        };
        if !known && let Err(error) = self.start_hop(execute.clone(), peer).await {
            return Response::Error(error);
        }
        // Answer right away when forwarding is quick.
        let deadline = tokio::time::Instant::now() + INLINE_WAIT;
        loop {
            let response = match self.hop(&execute.operation_id) {
                Ok(Some(hop))
                    if hop.owner != *peer.as_bytes()
                        || hop.payment_hash != execute.payment_hash.0 =>
                {
                    Response::Error("operation belongs to another payment".into())
                }
                Ok(Some(hop)) => report(&hop),
                Ok(None) => Response::Error("no matching PREPARE".into()),
                Err(error) => Response::Error(error),
            };
            if !matches!(response, Response::Pending) || tokio::time::Instant::now() >= deadline {
                return response;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn hop(&self, operation_id: &OperationId) -> Result<Option<Hop>, String> {
        self.db()
            .hops()
            .get(HopId(operation_id.0))
            .map_err(db_error)
    }

    /// Turn the reservation of `execute` into a journaled hop and
    /// forward it in the background.
    async fn start_hop(&self, execute: Execute, peer: PublicKey) -> Result<(), String> {
        let reservation = {
            let mut reservations = self.0.reservations.lock().await;
            match reservations.get(&execute.operation_id) {
                Some(reservation)
                    if reservation.owner == peer
                        && reservation.prepare.payment_hash == execute.payment_hash
                        && reservation.answer.is_some() => {}
                _ => return Err("no matching PREPARE".into()),
            }
            reservations
                .remove(&execute.operation_id)
                .expect("checked above")
        };
        let target = reservation.answer.expect("checked above").target;
        let prepare = reservation.prepare;
        let checked = if prepare.outgoing_expiry <= unix_now() {
            Err("outgoing expiry passed before EXECUTE")
        } else if !execute.incoming_descriptor.pays(&target) {
            Err("the incoming HTLC does not pay the PREPARE answer")
        } else if *execute.outgoing_target.network() != prepare.outgoing_network {
            Err("EXECUTE pays on another network than its PREPARE")
        } else {
            Ok(())
        };
        if let Err(error) = checked {
            self.release(&prepare.incoming_network, prepare.payment_hash)
                .await;
            return Err(error.into());
        }
        let hop = Hop {
            operation_id: HopId(execute.operation_id.0),
            owner: *peer.as_bytes(),
            payment_hash: prepare.payment_hash.0,
            incoming_network: prepare.incoming_network.0.clone(),
            incoming: (&Htlc {
                payment_hash: prepare.payment_hash,
                amount_msat: prepare.amount_msat,
                expiry: prepare.incoming_expiry,
                descriptor: execute.incoming_descriptor,
            })
                .into(),
            outgoing_network: prepare.outgoing_network.0.clone(),
            outgoing_amount_msat: prepare.outgoing_amount_msat,
            outgoing_expiry: prepare.outgoing_expiry,
            outgoing_target: (&execute.outgoing_target).into(),
            outgoing: None,
            preimage: None,
            state: HopState::Verifying,
            created_at: unix_now(),
            ended_at: None,
        };
        let attempt = Attempt {
            operation_id: hop.operation_id.0,
            payment_hash: hop.payment_hash,
            incoming_network: hop.incoming_network.clone(),
            outgoing_network: hop.outgoing_network.clone(),
            amount_msat: prepare.amount_msat,
            upfront_fee_msat: reservation
                .upfront_always_outgoing_fee_msat
                .saturating_add(reservation.upfront_failure_fee_msat)
                .saturating_add(reservation.upfront_hold_fee_msat),
            upfront_refund_msat: reservation
                .upfront_failure_fee_msat
                .saturating_add(reservation.upfront_hold_fee_msat),
            upfront_refueling_msat: prepare.upfront_refueling_msat,
            outcome: AttemptOutcome::InFlight,
            at: hop.created_at,
        };
        let charge = Charge {
            operation_id: ChargeId(attempt.operation_id),
            payer: hop.owner,
            charged_msat: attempt.upfront_fee_msat,
            given_back_msat: 0,
            hold_fee_msat: reservation.upfront_hold_fee_msat,
            hold_secs: reservation.hold_secs,
            funded_at: None,
            closed: false,
        };
        // The upfront fee is charged as the hop is journaled, or neither.
        let charged = self.db().write(|tx| {
            let mut account = tx
                .accounts()
                .get(AccountKey(hop.owner))?
                .unwrap_or_else(|| Account::new(hop.owner, hop.created_at));
            if let Err(error) = account.charge(attempt) {
                return Ok(Err(error));
            }
            tx.accounts().upsert(&account)?;
            tx.charges().insert(&charge)?;
            tx.hops().insert(&hop)?;
            Ok::<_, orangedb::Error>(Ok(()))
        });
        match charged {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                self.release(&prepare.incoming_network, prepare.payment_hash)
                    .await;
                return Err(error);
            }
            Err(error) => return Err(db_error(error)),
        }
        self.node().spawn(self.clone().forward(hop));
        Ok(())
    }

    /// Wait for the incoming HTLC of a hop to verify, then fund its
    /// outgoing HTLC.
    async fn forward(self, mut hop: Hop) {
        let Some(_busy) = self
            .node()
            .busy(format!("hop:{}", OperationId(hop.operation_id.0)))
        else {
            return;
        };
        let hash = short(&hop.payment_hash);
        let (incoming, outgoing) = match (
            self.node()
                .network(&NetworkId(hop.incoming_network.clone())),
            self.node()
                .network(&NetworkId(hop.outgoing_network.clone())),
        ) {
            (Ok(incoming), Ok(outgoing)) => (incoming, outgoing),
            (Err(error), _) | (_, Err(error)) => {
                warn!("EXECUTE {hash} failed: {error}");
                return self.fail(&hop, FailReason::NetworkUnavailable, true).await;
            }
        };
        let htlc = match Htlc::try_from(&hop.incoming) {
            Ok(htlc) => htlc,
            Err(error) => {
                error!("hop {}: {error}", OperationId(hop.operation_id.0));
                return;
            }
        };
        if let Err(error) =
            verify_incoming(incoming.as_ref(), &htlc, hop.outgoing_expiry, "EXECUTE").await
        {
            warn!("EXECUTE {hash} failed: {error}");
            let reason = match error {
                Unverified::Rejected(_) => FailReason::IncomingRejected,
                Unverified::TimedOut(_) => FailReason::ExpiredWhileVerifying,
            };
            return self.fail(&hop, reason, true).await;
        }
        if hop.outgoing_expiry <= unix_now() {
            warn!("EXECUTE {hash} failed: outgoing expiry passed while verifying");
            return self
                .fail(&hop, FailReason::ExpiredWhileVerifying, true)
                .await;
        }

        let network = outgoing.id();
        let target = match InvoiceTarget::try_from(&hop.outgoing_target) {
            Ok(target) => target,
            Err(error) => {
                error!("hop {}: {error}", OperationId(hop.operation_id.0));
                return self
                    .fail(&hop, FailReason::InvalidOutgoingTarget, true)
                    .await;
            }
        };
        let sent = |descriptor| Htlc {
            payment_hash: htlc.payment_hash,
            amount_msat: hop.outgoing_amount_msat,
            expiry: hop.outgoing_expiry,
            descriptor,
        };
        // Where the network can tell the HTLC before funding it, it is
        // journaled first: a restart then finds it (see `resume`).
        hop.outgoing = outgoing
            .outgoing_descriptor(
                htlc.payment_hash,
                hop.outgoing_amount_msat,
                hop.outgoing_expiry,
                &target,
            )
            .map(|descriptor| (&sent(descriptor)).into());
        hop.state = HopState::Funding;
        if let Err(error) = self.db().hops().update(&hop) {
            warn!("EXECUTE {hash} failed: journaling: {error}");
            return self.fail(&hop, FailReason::JournalingFailed, true).await;
        }
        let funded = outgoing
            .create_outgoing_htlc(
                htlc.payment_hash,
                hop.outgoing_amount_msat,
                hop.outgoing_expiry,
                &target,
            )
            .await;
        match funded {
            Ok(descriptor) => {
                let sent = sent(descriptor);
                hop.outgoing = Some((&sent).into());
                hop.state = HopState::Forwarded;
                let funded = self.db().write(|tx| {
                    if let Some(mut charge) = tx.charges().get(ChargeId(hop.operation_id.0))? {
                        charge.funded_at = Some(unix_now());
                        tx.charges().update(&charge)?;
                    }
                    tx.hops().update(&hop)
                });
                if let Err(error) = funded {
                    error!(
                        "journaling forwarded hop {}: {error}; check {network} for a lock to \
                         {sent:?}",
                        OperationId(hop.operation_id.0)
                    );
                }
                info!(
                    "EXECUTE {hash}: forwarded {} msat {} -> {network}",
                    hop.outgoing_amount_msat, hop.incoming_network
                );
            }
            Err(error) => {
                warn!("EXECUTE {hash}: cannot fund on {network}: {error}");
                self.fail(
                    &hop,
                    FailReason::OutgoingFundingRefused(error.to_string()),
                    false,
                )
                .await;
            }
        }
    }

    /// End `hop` with `reason`, releasing what its incoming network set
    /// up to receive it if `release`.
    async fn fail(&self, hop: &Hop, reason: FailReason, release: bool) {
        if release {
            self.release(
                &NetworkId(hop.incoming_network.clone()),
                Bytes32(hop.payment_hash),
            )
            .await;
        }
        self.end(
            hop,
            HopState::Failed {
                reason: (&reason).into(),
            },
        );
    }

    /// Journal `hop` as over, in `state`, also in its payer's attempts,
    /// giving the payer the upfront fee back if it failed before funding
    /// the outgoing HTLC.
    fn end(&self, hop: &Hop, state: HopState) {
        let outcome = match state {
            HopState::Settled => AttemptOutcome::Settled,
            _ => AttemptOutcome::Failed,
        };
        let refund = match &state {
            HopState::Failed { reason } => !FailReason::from(reason).keeps_upfront_fee(),
            _ => false,
        };
        let ended = Hop {
            state,
            ended_at: Some(unix_now()),
            ..hop.clone()
        };
        let journaled = self.db().write(|tx| {
            tx.hops().update(&ended)?;
            if ended.state == HopState::Settled {
                give_back(tx, hop, Settling::Settles)?;
            } else if refund {
                give_back(tx, hop, Settling::NeverFunded)?;
            } else {
                give_back(tx, hop, Settling::Failed)?;
            }
            if let Some(mut account) = tx.accounts().get(AccountKey(hop.owner))? {
                account.ended(hop.operation_id.0, outcome);
                tx.accounts().update(&account)?;
            }
            Ok::<_, orangedb::Error>(())
        });
        if let Err(error) = journaled {
            error!(
                "journaling ended hop {}: {error}",
                OperationId(hop.operation_id.0)
            );
        }
    }

    async fn discard(&self, discard: Discard, peer: PublicKey) {
        let reservation = {
            let mut reservations = self.0.reservations.lock().await;
            match reservations.get(&discard.operation_id) {
                Some(reservation)
                    if reservation.owner == peer
                        && reservation.prepare.payment_hash == discard.payment_hash =>
                {
                    reservations.remove(&discard.operation_id)
                }
                _ => None,
            }
        };
        if let Some(reservation) = reservation {
            let prepare = reservation.prepare;
            self.release(&prepare.incoming_network, prepare.payment_hash)
                .await;
        }
    }

    /// The payer reveals the preimage of an executed hop.
    async fn settle_hop(&self, settle: Settle, peer: PublicKey) {
        let id = settle.operation_id;
        let Some(_busy) = self.node().busy(format!("hop:{id}")) else {
            return;
        };
        let Ok(Some(mut hop)) = self.hop(&settle.operation_id) else {
            return;
        };
        let matches = Bytes32(hop.payment_hash).matches_preimage(&settle.preimage);
        if hop.state != HopState::Forwarded || hop.owner != *peer.as_bytes() || !matches {
            return;
        }
        if hop.preimage.is_none() {
            hop.preimage = Some(settle.preimage.0);
            self.save_preimage(&hop);
        }
        self.claim(&hop).await;
    }

    /// Journal the preimage `hop` just learned, giving its payer the
    /// refund part of the upfront fee back: the hop settles, so its
    /// outgoing HTLC is never refunded, nor held any longer.
    fn save_preimage(&self, hop: &Hop) {
        let saved = self.db().write(|tx| {
            tx.hops().update(hop)?;
            give_back(tx, hop, Settling::Settles)
        });
        if let Err(error) = saved {
            warn!("saving hop {}: {error}", OperationId(hop.operation_id.0));
        }
    }

    /// Drop reservations whose EXECUTE never came.
    async fn expire_reservations(&self) {
        let now = unix_now();
        let expired: Vec<Reservation> = {
            let mut reservations = self.0.reservations.lock().await;
            let ids: Vec<OperationId> = reservations
                .iter()
                .filter(|(_, reservation)| reservation.expires_at <= now)
                .map(|(id, _)| *id)
                .collect();
            ids.iter()
                .filter_map(|id| reservations.remove(id))
                .collect()
        };
        for reservation in expired {
            let prepare = reservation.prepare;
            self.release(&prepare.incoming_network, prepare.payment_hash)
                .await;
        }
    }

    /// Release what `network` set up to receive `payment_hash`.
    async fn release(&self, network: &NetworkId, payment_hash: Bytes32) {
        if let Ok(opened) = self.node().network(network)
            && let Err(error) = opened.cancel_receive(payment_hash).await
        {
            warn!(
                "releasing reservation {} on {network}: {error}",
                payment_hash.short()
            );
        }
    }

    /// The hops in flight through `id`, which need it to settle.
    pub fn in_flight(&self, id: &NetworkId) -> usize {
        match self.db().hops().by_in_flight(true) {
            Ok(hops) => hops
                .iter()
                .filter(|hop| hop.incoming_network == id.0 || hop.outgoing_network == id.0)
                .count(),
            // Unable to tell: do not let go of the network.
            Err(_) => 1,
        }
    }

    /// After a restart: go on waiting for hops still verifying, and
    /// settle those interrupted while funding an outgoing HTLC that was
    /// journaled first, as if it was funded: it refunds like one that
    /// was. The others left mid-funding cannot be resumed, and fail:
    /// whether their outgoing HTLC exists is unknown, and funding it
    /// again could pay twice.
    fn resume(&self) -> Result<(), String> {
        for mut hop in self.db().hops().by_in_flight(true).map_err(db_error)? {
            match hop.state {
                HopState::Verifying => self.node().spawn(self.clone().forward(hop)),
                HopState::Funding if hop.outgoing.is_some() => {
                    warn!(
                        "hop {} was interrupted while funding its outgoing HTLC on {}: \
                         settling it as funded",
                        OperationId(hop.operation_id.0),
                        hop.outgoing_network,
                    );
                    hop.state = HopState::Forwarded;
                    self.db().hops().update(&hop).map_err(db_error)?;
                }
                HopState::Funding => {
                    error!(
                        "hop {} was interrupted while funding its outgoing HTLC on {}; check \
                         that wallet for a lock of {} msat for {} until {}",
                        OperationId(hop.operation_id.0),
                        hop.outgoing_network,
                        hop.outgoing_amount_msat,
                        Bytes32(hop.payment_hash),
                        hop.outgoing_expiry,
                    );
                    self.end(
                        &hop,
                        HopState::Failed {
                            reason: StoredFailReason::InterruptedWhileFunding,
                        },
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Every tick, each forwarded hop advances in a task of its own: one
    /// stuck on its network does not hold up the others, and is skipped
    /// while it is.
    async fn settle_loop(self) {
        let mut ticker = tokio::time::interval(SETTLE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            self.expire_reservations().await;
            for claim in self.upfront_claims() {
                let router = self.clone();
                self.node()
                    .spawn(async move { router.resume_upfront_claim(claim).await });
            }
            for id in self.forwarded() {
                let router = self.clone();
                self.node().spawn(async move { router.advance(id).await });
            }
        }
    }

    /// One pass over the hops in flight: expired reservations, upfront
    /// payments left unclaimed, and forwarded hops whose outgoing HTLC may
    /// be claimed or refundable.
    pub async fn settle_once(&self) {
        self.expire_reservations().await;
        for claim in self.upfront_claims() {
            self.resume_upfront_claim(claim).await;
        }
        futures::future::join_all(self.forwarded().into_iter().map(|id| self.advance(id))).await;
    }

    fn upfront_claims(&self) -> Vec<UpfrontClaim> {
        self.db().upfront_claims().all().unwrap_or_else(|error| {
            warn!("listing upfront claims: {error}");
            Vec::new()
        })
    }

    /// Finish `claim` if its COMMIT did not, and forget it once it is
    /// credited or beyond claiming.
    async fn resume_upfront_claim(&self, claim: UpfrontClaim) {
        let hash = Bytes32(claim.payment_hash.0);
        // Held by the COMMIT while it claims.
        let Some(_busy) = self.node().busy(format!("invoice:{hash}")) else {
            return;
        };
        let network = NetworkId(claim.network.clone());
        let htlc = match Htlc::try_from(&claim.htlc) {
            Ok(htlc) => htlc,
            Err(error) => {
                error!("upfront payment {hash}: {error}");
                return;
            }
        };
        let resumed = self
            .node()
            .resume_released_claim(&network, &htlc, Bytes32(claim.preimage))
            .await;
        match resumed {
            Ok(true) => {}
            Ok(false) => warn!("upfront payment {} was refunded", hash.short()),
            Err(error) if unix_now() < htlc.expiry.saturating_add(CLAIM_GIVE_UP_SECS) => {
                warn!(
                    "claiming upfront payment {}: {error}; retrying",
                    hash.short()
                );
                return;
            }
            Err(error) => error!("giving up on upfront payment {hash}: {error}"),
        }
        if let Err(error) = self.db().upfront_claims().delete(claim.payment_hash) {
            warn!("forgetting upfront claim {}: {error}", hash.short());
        }
    }

    /// The hops whose outgoing HTLC is funded.
    fn forwarded(&self) -> Vec<HopId> {
        match self.db().hops().by_in_flight(true) {
            Ok(hops) => hops
                .into_iter()
                .filter(|hop| hop.state == HopState::Forwarded)
                .map(|hop| hop.operation_id)
                .collect(),
            Err(error) => {
                warn!("listing hops: {error}");
                Vec::new()
            }
        }
    }

    async fn advance(&self, id: HopId) {
        let Some(_busy) = self.node().busy(format!("hop:{}", OperationId(id.0))) else {
            return;
        };
        // The listing may be stale: a SETTLE could have ended it since.
        let Ok(Some(mut hop)) = self.db().hops().get(id.clone()) else {
            return;
        };
        if hop.state != HopState::Forwarded {
            return;
        }
        let (Ok(network), Some(Ok(htlc))) = (
            self.node()
                .network(&NetworkId(hop.outgoing_network.clone())),
            hop.outgoing.as_ref().map(Htlc::try_from),
        ) else {
            return;
        };
        if hop.preimage.is_none() {
            match settle_outgoing(network.as_ref(), &htlc).await {
                Outcome::Pending => return,
                Outcome::Claimed(preimage) => {
                    info!(
                        "{} claimed downstream on {}",
                        short(&hop.payment_hash),
                        hop.outgoing_network
                    );
                    hop.preimage = Some(preimage.0);
                    self.save_preimage(&hop);
                }
                Outcome::Refunded => {
                    return self.fail(&hop, FailReason::PreimageNotReceived, true).await;
                }
            }
        }
        self.claim(&hop).await;
    }

    /// Claim the incoming HTLC of a hop whose preimage is known.
    async fn claim(&self, hop: &Hop) {
        let Some(preimage) = hop.preimage.map(Bytes32) else {
            return;
        };
        let hash = short(&hop.payment_hash);
        let (Ok(network), Ok(htlc)) = (
            self.node()
                .network(&NetworkId(hop.incoming_network.clone())),
            Htlc::try_from(&hop.incoming),
        ) else {
            return;
        };
        match network.claim_incoming_htlc(&htlc, preimage).await {
            Ok(()) => {
                info!("{hash} settled: earned {} msat", hop.fee_msat());
                self.end(hop, HopState::Settled);
            }
            Err(claim_error) if unix_now() >= htlc.expiry => {
                error!(
                    "{hash} could not be claimed on {} before it expired: {claim_error}",
                    hop.incoming_network
                );
                self.fail(hop, FailReason::ClaimFailed, false).await;
            }
            Err(claim_error) => warn!(
                "claiming {hash} on {}: {claim_error}; retrying",
                hop.incoming_network
            ),
        }
    }
}

/// How a hop ends for its payer's credits.
enum Settling {
    Settles,
    NeverFunded,
    Failed,
}

/// Give the payer of `hop` back what it is due, once.
fn give_back(tx: &WriteTx, hop: &Hop, how: Settling) -> orangedb::Result<()> {
    let id = hop.operation_id.0;
    let charge = tx.charges().get(ChargeId(id))?;
    if charge.as_ref().is_some_and(|charge| charge.closed) {
        return Ok(());
    }
    let mut given_back_msat = 0;
    if let Some(mut account) = tx.accounts().get(AccountKey(hop.owner))? {
        given_back_msat = match how {
            Settling::Settles => {
                let held_msat = charge.as_ref().map_or(0, |charge| {
                    let since = charge.funded_at.unwrap_or(hop.created_at);
                    routing::held_fee_msat(
                        charge.hold_fee_msat,
                        charge.hold_secs,
                        unix_now().saturating_sub(since),
                    )
                });
                account.settling(id, held_msat)
            }
            Settling::NeverFunded => account.refund(id),
            Settling::Failed => 0,
        };
        tx.accounts().update(&account)?;
    }
    if let Some(mut charge) = charge {
        charge.given_back_msat = given_back_msat;
        charge.closed = true;
        tx.charges().update(&charge)?;
    }
    Ok(())
}

/// Receives the upfront payments payers buy credits with: invoices this
/// node never issued, whose [`UpfrontMetadata`] gives the preimage away
/// to this node alone, and their amount. Each is credited to the payer
/// that COMMITs it, once, and journaled as an [`UpfrontClaim`] before it is
/// claimed.
struct UpfrontReceiver {
    db: Arc<Db>,
    secret: [u8; 32],
}

impl UpfrontReceiver {
    /// The upfront payment `metadata` describes: its preimage, and the
    /// amount the payer chose.
    fn released(&self, metadata: Option<&cassis_core::protocol::Metadata>) -> Option<Released> {
        let upfront = UpfrontMetadata::decode(metadata?.as_bytes())?;
        Some(Released {
            preimage: upfront.preimage(&self.secret),
            amount_msat: upfront.amount_msat.filter(|amount| *amount > 0)?,
        })
    }
}

#[async_trait]
impl PreimageReleaser for UpfrontReceiver {
    async fn accept(&self, prepare: &PreparePayee) -> bool {
        self.released(prepare.metadata.as_ref())
            .is_some_and(|released| prepare.payment_hash.matches_preimage(&released.preimage))
    }

    async fn release(&self, commit: &Commit) -> Option<Released> {
        self.released(commit.metadata.as_ref())
    }

    async fn claiming(
        &self,
        commit: &Commit,
        peer: &PublicKey,
        released: &Released,
        htlc: &Htlc,
    ) -> Result<(), String> {
        self.db
            .upfront_claims()
            .upsert(&UpfrontClaim {
                payment_hash: UpfrontClaimHash(commit.payment_hash.0),
                payer: *peer.as_bytes(),
                amount_msat: released.amount_msat,
                network: commit.network.0.clone(),
                htlc: htlc.into(),
                preimage: released.preimage.0,
            })
            .map(|_| ())
            .map_err(db_error)
    }

    async fn claimed(&self, payment_hash: &Bytes32) -> Result<(), String> {
        let now = unix_now();
        let credited = self
            .db
            .write(|tx| {
                let hash = UpfrontPaymentHash(payment_hash.0);
                if tx.upfront_payments().get(hash.clone())?.is_some() {
                    return Ok(None);
                }
                let Some(claim) = tx.upfront_claims().get(UpfrontClaimHash(payment_hash.0))? else {
                    return Ok(None);
                };
                tx.upfront_payments().insert(&UpfrontPayment {
                    payment_hash: hash,
                    payer: claim.payer,
                    amount_msat: claim.amount_msat,
                    network: claim.network.clone(),
                    at: now,
                })?;
                let mut account = tx
                    .accounts()
                    .get(AccountKey(claim.payer))?
                    .unwrap_or_else(|| Account::new(claim.payer, now));
                account.credit(Credited {
                    payment_hash: payment_hash.0,
                    amount_msat: claim.amount_msat,
                    network: claim.network.clone(),
                    at: now,
                });
                tx.accounts().upsert(&account)?;
                Ok::<_, orangedb::Error>(Some(claim))
            })
            .map_err(db_error)?;
        if let Some(claim) = credited {
            info!(
                "{} credited {} msat of upfront credits on {}",
                Bytes32(claim.payer).short(),
                claim.amount_msat,
                claim.network
            );
        }
        Ok(())
    }
}

/// What EXECUTE answers about `hop`.
fn report(hop: &Hop) -> Response {
    match &hop.state {
        HopState::Verifying | HopState::Funding => Response::Pending,
        HopState::Forwarded | HopState::Settled => match &hop.outgoing {
            Some(outgoing) => Htlc::try_from(outgoing)
                .map(|htlc| Response::Executed(htlc.descriptor))
                .unwrap_or_else(Response::Error),
            None => Response::Error("the forwarded HTLC is missing".into()),
        },
        HopState::Failed { reason } => Response::HopFailed(FailReason::from(reason)),
    }
}

fn short(hash: &[u8; 32]) -> String {
    Bytes32(*hash).short()
}

fn db_error(error: orangedb::Error) -> String {
    format!("database: {error}")
}
