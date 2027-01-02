//! Payer role: route, PREPARE, buy upfront credits, fund, EXECUTE,
//! COMMIT.

use super::assessment::{
    BASE_PREPAYMENT_MULTIPLE, REFUND_GRACE_SECS, Reconciled, refueling_msat, upfront_payment_msat,
};
use super::{Node, db_error};
use crate::db::{
    Direction, PendingPayment, PendingPaymentHash, RoutedPayment, RouterAssessment, RouterKey,
    Transaction, TransactionHash, UpfrontEntry, UpfrontEvent, UpfrontLedger, UpfrontLedgerKey,
    UpfrontPaymentRecord,
};
use cassis_core::network::{Htlc, HtlcRequest, InvoiceTarget, NetworkId};
use cassis_core::offline::endpoint_public_key;
use cassis_core::protocol::{
    Commit, DirectReceiver, Discard, Execute, FailReason, Invoice, InvoiceBody, InvoiceNetwork,
    InvoiceReceiver, Prepare, PreparePayee, Prepared, Request, Response, Settle, UpfrontTerms,
};
use cassis_core::routing::{self, HopId, HopLimits, RouteAnnouncement, RoutePlan, RouteSearch};
use cassis_core::transport::PeerAddr;
use cassis_core::{Bytes32, OperationId, XOnlyPubKey, unix_now};
use futures::future::{BoxFuture, join_all};
use iroh_base::PublicKey;
use std::collections::HashSet;
use std::time::Duration;
use tracing::{info, warn};

/// How often a pending EXECUTE or COMMIT is asked again.
const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Routes [`Node::pay_retrying`] tries by default.
pub const DEFAULT_MAX_ROUTES: usize = 3;
/// How long credits paid for may take to show, if the payment's outcome
/// is unknown.
const PURCHASE_PENDING_SECS: u64 = 7 * 24 * 60 * 60;
/// How far apart the clocks of a payer and a router may be when working
/// out how long a hop is held.
const CLOCK_SKEW_SECS: u64 = 10 * 60;
/// How long the invoice a payer builds to buy upfront credits lasts.
const UPFRONT_INVOICE_SECS: u64 = 60 * 60;

/// What came of an attempt to [`Node::pay`] an invoice.
#[derive(Clone, Debug)]
pub struct PayReport {
    /// The route attempted: empty when the payment was direct or was
    /// already paid.
    pub route: Vec<RouteAnnouncement>,
    /// The preimage, or what went wrong.
    pub outcome: Result<Bytes32, PayFailure>,
}

/// Why a payment attempt failed, once it had a route.
#[derive(Clone, Debug)]
pub struct PayFailure {
    /// The step of the attempt that failed.
    pub phase: PayPhase,
    /// What happened, with a note on what stays locked, if anything.
    pub message: String,
    /// The hop the attempt failed at, when a hop is to blame.
    pub hop: Option<FailedHop>,
}

/// The steps of a payment attempt, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayPhase {
    /// Hops and the payee were asked to reserve: nothing is funded
    /// yet, so another route can be tried.
    Prepare,
    /// Funding the first HTLC failed: nothing stays locked.
    Fund,
    /// A hop failed to forward: the HTLCs up to it stay locked, and
    /// claimable with the preimage, until they expire.
    Execute,
    /// The payee did not claim: every HTLC stays locked until it
    /// expires.
    Commit,
}

/// A hop of the route that failed the payment.
#[derive(Clone, Debug)]
pub struct FailedHop {
    /// Position in the route, from 0.
    pub index: usize,
    /// Router to skip to route around the hop (see [`Node::pay`]).
    pub node: XOnlyPubKey,
    pub error: HopError,
}

/// How a hop failed.
#[derive(Clone, Debug)]
pub enum HopError {
    /// The hop did not accept PREPARE.
    PrepareRefused(String),
    /// The hop did not answer, or not as expected.
    Unresponsive(String),
    /// The hop gave up forwarding.
    Failed(FailReason),
    /// The next hop rejected the outgoing HTLC this hop funded.
    OutgoingRejected,
}

impl std::fmt::Display for HopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PrepareRefused(reason) => write!(f, "refused: {reason}"),
            Self::Unresponsive(error) => f.write_str(error),
            Self::Failed(reason) => reason.fmt(f),
            Self::OutgoingRejected => f.write_str("the next hop rejected its outgoing HTLC"),
        }
    }
}

impl PayReport {
    /// The preimage, or the failure's message.
    pub fn into_result(self) -> Result<Bytes32, String> {
        self.outcome.map_err(|failure| failure.message)
    }

    fn paid(route: Vec<RouteAnnouncement>, preimage: Bytes32) -> Self {
        Self {
            route,
            outcome: Ok(preimage),
        }
    }

    fn failed(
        phase: PayPhase,
        route: Vec<RouteAnnouncement>,
        message: String,
        hop: Option<FailedHop>,
    ) -> Self {
        Self {
            route,
            outcome: Err(PayFailure {
                phase,
                message,
                hop,
            }),
        }
    }
}

/// A way to pay an invoice, as a [`RouteFinder`] finds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayRoute {
    /// The hops to the payee's network: none when it is paid directly.
    pub hops: Vec<RouteAnnouncement>,
    /// The network of the invoice the route ends at.
    pub network: NetworkId,
    /// The amounts and expiries of its legs, planned when it was found.
    pub plan: RoutePlan,
}

impl PayRoute {
    /// The route over `hops`, directly when empty, planned from now.
    pub fn over(
        hops: Vec<RouteAnnouncement>,
        invoice: &Invoice,
        from: &NetworkId,
    ) -> Result<Self, String> {
        let network = hops.last().map_or(from, |hop| &hop.to).clone();
        let plan = routing::plan_route(
            &hops,
            invoice.body.amount_msat,
            invoice.incoming_delta_for(&network),
            unix_now(),
        )?;
        let route = Self {
            hops,
            network,
            plan,
        };
        route.check(invoice, from)?;
        Ok(route)
    }

    /// What paying over the route costs, fees included.
    pub fn cost_msat(&self) -> u64 {
        self.plan.amounts[0]
    }

    /// The most the routers may charge from the payer's upfront credits,
    /// on top of [`PayRoute::cost_msat`].
    pub fn upfront_fee_msat(&self) -> u64 {
        let now = unix_now();
        self.hops
            .iter()
            .enumerate()
            .map(|(i, hop)| {
                let held = self.plan.expiries[i + 1].saturating_sub(now);
                hop.upfront_fee_msat()
                    .saturating_add(hop.hold_fee_msat(self.plan.amounts[i + 1], held))
            })
            .fold(0, u64::saturating_add)
    }

    /// Expected seconds the route's hops add, not counting the payer's
    /// first funding or the payee's claim; zero for a direct route (see
    /// [`RouteAnnouncement::expected_wait_secs`]).
    pub fn expected_wait_secs(&self) -> u64 {
        self.hops
            .iter()
            .map(RouteAnnouncement::expected_wait_secs)
            .sum()
    }

    /// Whether the route pays `invoice` from `from`.
    fn check(&self, invoice: &Invoice, from: &NetworkId) -> Result<(), String> {
        if invoice.target_for(&self.network).is_none() {
            return Err(format!("the invoice does not accept {}", self.network));
        }
        let mut at = from;
        for hop in &self.hops {
            if hop.from != *at {
                return Err(format!(
                    "the route does not lead from {from} to {}",
                    self.network
                ));
            }
            at = &hop.to;
        }
        if *at != self.network {
            return Err(format!(
                "the route does not lead from {from} to {}",
                self.network
            ));
        }
        let routers: HashSet<_> = self.hops.iter().map(|hop| hop.node_pubkey).collect();
        if routers.len() != self.hops.len() {
            // A router can only hold one hop per payment hash.
            return Err("the route passes the same router twice".into());
        }
        Ok(())
    }
}

/// The direct way to pay `invoice`, when it accepts `from`.
fn direct_route(invoice: &Invoice, from: &NetworkId) -> Result<Option<PayRoute>, String> {
    if invoice.target_for(from).is_none() {
        return Ok(None);
    }
    PayRoute::over(Vec::new(), invoice, from).map(Some)
}

/// The ways to pay an invoice from one network, best first, found as
/// they are asked for: the direct one when the invoice accepts that
/// network, then routes through the routers announced on nostr to the
/// other networks it accepts. Fees and expected wait both count (see
/// [`RouteSearch`]).
///
/// Announcements are fetched the first time a route past the direct
/// one is asked for, and kept for the routes after it.
pub struct RouteFinder {
    invoice: Invoice,
    from: NetworkId,
    relays: Vec<String>,
    /// Whether the direct route is yet to be asked for.
    direct: bool,
    search: Option<RouteSearch>,
    skip_hops: HashSet<HopId>,
    skip_routers: HashSet<XOnlyPubKey>,
    limits: HopLimits,
    /// Why routes the search found could not be planned.
    errors: Vec<String>,
}

impl RouteFinder {
    /// The ways to pay `invoice` from `from`, over the routers announced
    /// on `relays`.
    pub fn new(invoice: Invoice, from: NetworkId, relays: Vec<String>) -> Self {
        Self {
            invoice,
            from,
            relays,
            direct: true,
            search: None,
            skip_hops: HashSet::new(),
            skip_routers: HashSet::new(),
            limits: HopLimits::NONE,
            errors: Vec::new(),
        }
    }

    /// Leaves out routes over hops charging more than `limits` allow
    /// from now on.
    pub fn limit(&mut self, limits: HopLimits) {
        if let Some(search) = &mut self.search {
            search.limit(limits);
        }
        self.limits = limits;
    }

    /// Leaves out routes over `hop` from now on.
    pub fn skip_hop(&mut self, hop: HopId) {
        if let Some(search) = &mut self.search {
            search.skip_hop(hop.clone());
        }
        self.skip_hops.insert(hop);
    }

    /// Leaves out routes over any hop of the router `node` from now on.
    pub fn skip_router(&mut self, node: XOnlyPubKey) {
        if let Some(search) = &mut self.search {
            search.skip_router(node);
        }
        self.skip_routers.insert(node);
    }

    /// The next best way to pay the invoice. `Err` when there is no
    /// other, saying why, or when the announcements could not be
    /// fetched: asking again then fetches them again.
    pub async fn next(&mut self) -> Result<PayRoute, String> {
        let (invoice, from) = (&self.invoice, &self.from);
        if std::mem::take(&mut self.direct)
            && let Some(direct) = direct_route(invoice, from)?
        {
            return Ok(direct);
        }
        let search = match &mut self.search {
            Some(search) => search,
            None => {
                let destinations: Vec<NetworkId> = invoice
                    .body
                    .networks
                    .iter()
                    .map(|entry| entry.target.network().clone())
                    .filter(|network| network != from)
                    .collect();
                if destinations.is_empty() {
                    return Err(format!("the invoice accepts no network but {from}"));
                }
                let announcements = routing::fetch_announcements(&self.relays).await?;
                let mut search = RouteSearch::new(
                    announcements,
                    from.clone(),
                    &destinations,
                    invoice.body.amount_msat,
                );
                self.skip_hops
                    .iter()
                    .for_each(|hop| search.skip_hop(hop.clone()));
                self.skip_routers
                    .iter()
                    .for_each(|node| search.skip_router(*node));
                search.limit(self.limits);
                self.search.insert(search)
            }
        };
        for (network, hops) in search.by_ref() {
            let delta = invoice.incoming_delta_for(&network);
            match routing::plan_route(&hops, invoice.body.amount_msat, delta, unix_now()) {
                Ok(plan) => {
                    return Ok(PayRoute {
                        hops,
                        network,
                        plan,
                    });
                }
                Err(error) => self.errors.push(format!("route to {network}: {error}")),
            }
        }
        Err(match self.errors.as_slice() {
            [error] => error.clone(),
            _ => search.none_left(),
        })
    }
}

impl Node {
    /// [`Node::pay`] over up to `max_routes` routes: when an attempt
    /// fails at PREPARE because of a hop, the next one routes around
    /// that hop's router. A failure after PREPARE ends the payment: its
    /// HTLCs stay locked, and claimable with the preimage, so paying
    /// again under the same payment hash could pay twice.
    ///
    /// The report is the last attempt's.
    pub async fn pay_retrying(
        &self,
        invoice: &Invoice,
        from: &NetworkId,
        relays: &[String],
        max_routes: usize,
    ) -> Result<PayReport, String> {
        invoice.verify()?;
        if let Some(paid) = self.check_payable(invoice)? {
            return Ok(paid);
        }
        self.pay_over_routes(invoice, from, relays, max_routes, true, &HashSet::new())
            .await
    }

    /// [`Node::pay_retrying`] for an invoice checked already, skipping
    /// the routers in `skip`, buying upfront credits if `buy_credits`.
    async fn pay_over_routes(
        &self,
        invoice: &Invoice,
        from: &NetworkId,
        relays: &[String],
        max_routes: usize,
        buy_credits: bool,
        skip: &HashSet<XOnlyPubKey>,
    ) -> Result<PayReport, String> {
        // Every attempt routes over the same announcements. A direct
        // attempt fails at no hop, so it is the only one.
        let mut routes = self.route_finder(invoice, from, relays);
        skip.iter().for_each(|node| routes.skip_router(*node));
        let mut last: Option<PayReport> = None;
        for attempt in 1..=max_routes.max(1) {
            let report = match routes.next().await {
                Ok(route) => {
                    self.attempt(invoice, from, relays, &route, buy_credits)
                        .await
                }
                Err(error) => Err(error),
            };
            let report = match report {
                Ok(report) => report,
                // Typically no route is left once failed hops are
                // skipped: the last failure says more.
                Err(error) => {
                    return match last {
                        Some(report) => {
                            warn!("attempt {attempt} could not start: {error}");
                            Ok(report)
                        }
                        None => Err(error),
                    };
                }
            };
            let node = match &report.outcome {
                Err(PayFailure {
                    phase: PayPhase::Prepare,
                    hop: Some(hop),
                    message,
                }) => {
                    warn!(
                        "attempt {attempt} failed: {message}; routing around {}",
                        hop.node.to_hex()
                    );
                    hop.node
                }
                _ => return Ok(report),
            };
            routes.skip_router(node);
            last = Some(report);
        }
        Ok(last.expect("at least one attempt ran"))
    }

    /// Pay `invoice` from this node's `from` network over the best
    /// route a [`RouteFinder`] finds, skipping the routers in `skip`: a
    /// caller whose attempt failed at a hop retries with that hop's
    /// [`FailedHop::node`] added. See [`Node::pay_with_route`].
    pub async fn pay(
        &self,
        invoice: &Invoice,
        from: &NetworkId,
        relays: &[String],
        skip: &HashSet<XOnlyPubKey>,
    ) -> Result<PayReport, String> {
        invoice.verify()?;
        if let Some(paid) = self.check_payable(invoice)? {
            return Ok(paid);
        }
        let mut routes = self.route_finder(invoice, from, relays);
        skip.iter().for_each(|node| routes.skip_router(*node));
        let route = routes.next().await?;
        self.attempt(invoice, from, relays, &route, true).await
    }

    /// The ways to pay `invoice` from `from` over the routers announced
    /// on `relays`, within this node's [`HopLimits`] and around the
    /// routers it blacklisted.
    pub fn route_finder(
        &self,
        invoice: &Invoice,
        from: &NetworkId,
        relays: &[String],
    ) -> RouteFinder {
        let mut routes = RouteFinder::new(invoice.clone(), from.clone(), relays.to_vec());
        routes.limit(self.hop_limits());
        let now = unix_now();
        match self.db().router_assessments().all() {
            Ok(assessments) => assessments
                .iter()
                .filter(|assessment| assessment.blacklisted(now))
                .for_each(|assessment| routes.skip_router(XOnlyPubKey(assessment.router.0))),
            Err(error) => warn!("listing blacklisted routers: {error}"),
        }
        routes
    }

    /// Pay `invoice` from this node's `from` network over `route`, as
    /// a [`RouteFinder`] found it. Its legs are planned again from
    /// now, so the route can be paid a while after it was found.
    ///
    /// `Err` is a payment that could not start. Otherwise the report
    /// holds the route attempted and the preimage, or what failed.
    ///
    /// Routers short of the upfront credits their upfront fee is
    /// charged from are paid more, over routes found on `relays`, and
    /// the route is PREPAREd again (see [`assessment`]).
    ///
    /// Once the first HTLC is funded the payment is journaled as a
    /// [`PendingPayment`]: if the payment fails afterwards, a serving
    /// node refunds it after its expiry. Once claimed it is an outgoing
    /// [`Transaction`].
    ///
    /// Hops and the payee may wait for their incoming HTLC to become
    /// final (to confirm, on Bitcoin), so this can take as long as the
    /// route's timelocks allow.
    pub async fn pay_with_route(
        &self,
        invoice: &Invoice,
        from: &NetworkId,
        relays: &[String],
        route: &PayRoute,
    ) -> Result<PayReport, String> {
        invoice.verify()?;
        self.attempt(invoice, from, relays, route, true).await
    }

    /// [`Node::pay_with_route`] for an invoice that verified, or that
    /// this node built itself: buying upfront credits only if
    /// `buy_credits`, else failing at the first hop short of them.
    async fn attempt(
        &self,
        invoice: &Invoice,
        from: &NetworkId,
        relays: &[String],
        route: &PayRoute,
        buy_credits: bool,
    ) -> Result<PayReport, String> {
        let hash = invoice.body.payment_hash;
        let _busy = self
            .busy(format!("pay:{hash}"))
            .ok_or("this invoice is already being paid")?;
        if let Some(paid) = self.check_payable(invoice)? {
            return Ok(paid);
        }
        route.check(invoice, from)?;
        let funder = self.funder(from);
        let sender = match funder {
            Some(_) => None,
            None => Some(self.network(from)?),
        };
        let (route, payee_network) = (route.hops.clone(), route.network.clone());
        let payee_target = invoice
            .target_for(&payee_network)
            .cloned()
            .ok_or("invoice has no target for the chosen network")?;
        // PREPARE and COMMIT go to the gateway when there is one: it is
        // paid in the payee's place.
        let endpoint = invoice.receiver.iroh_peer_id();
        let payee = PeerAddr {
            id: *endpoint,
            relay: invoice.body.iroh_relay.clone(),
        };
        // Hop `i` of the route, as the report names it.
        let failed_hop = |i: usize, error: HopError| FailedHop {
            index: i,
            node: route[i].node_pubkey,
            error,
        };

        // PREPARE, and again after buying the upfront credits some hops
        // were short of: buying from one may use up those of another.
        let mut purchases_left = route.len() + 1;
        let (plan, hops, prepared) = loop {
            let ledgers = self.ledgers(&route)?;
            let plan = |refuelings: &[u64]| {
                routing::plan_route_refueling(
                    &route,
                    refuelings,
                    invoice.body.amount_msat,
                    invoice.incoming_delta_for(&payee_network),
                    unix_now(),
                )
            };
            let mut planned = plan(&vec![0; route.len()])?;
            // A funder's wallet was told what to expect: ask it no more.
            if let Some(sender) = sender.as_ref().filter(|_| buy_credits) {
                let refueled = plan(&self.refuelings(&route, &planned, &ledgers))?;
                if refueled.amounts[0] > planned.amounts[0]
                    && sender.can_send(refueled.amounts[0]).await.is_ok()
                {
                    planned = refueled;
                }
            }
            let plan = planned;
            // Routers and the payee check the other legs at PREPARE.
            if let Some(sender) = &sender {
                sender
                    .check_htlc_amount(plan.amounts[0])
                    .map_err(|e| format!("cannot send on {from}: {e}"))?;
            }
            let hops = plan_hops(&route, &plan, hash, &ledgers)?;
            info!(
                "paying {} msat ({} msat with fees) from {from} to {payee_network} over {} hop(s)",
                invoice.body.amount_msat,
                plan.amounts[0],
                hops.len()
            );
            let payee_prepare = Request::PreparePayee(PreparePayee {
                payment_hash: hash,
                network: payee_network.clone(),
                expiry: plan.expiries[hops.len()],
                metadata: invoice.body.metadata.clone(),
            });
            let prepared = match self.prepare(&route, &hops, &payee, &payee_prepare).await {
                Ok(prepared) => prepared,
                Err((message, hop)) => {
                    return Ok(PayReport::failed(
                        PayPhase::Prepare,
                        route.clone(),
                        message,
                        hop.map(|(i, error)| failed_hop(i, error)),
                    ));
                }
            };
            let short = match self.check_credits(&route, &prepared, &ledgers) {
                Ok(short) if short.is_empty() => break (plan, hops, prepared),
                Ok(short) => short,
                Err((i, reason)) => {
                    self.discard_hops(&hops).await;
                    return Ok(PayReport::failed(
                        PayPhase::Prepare,
                        route.clone(),
                        format!("hop {}: {reason}", i + 1),
                        Some(failed_hop(i, HopError::PrepareRefused(reason))),
                    ));
                }
            };
            // Nothing is held for long: buying may take a while.
            self.discard_hops(&hops).await;
            let first = short[0];
            if purchases_left == 0 || !buy_credits {
                let reason = "not enough upfront credits".to_string();
                return Ok(PayReport::failed(
                    PayPhase::Prepare,
                    route.clone(),
                    format!("hop {}: {reason}", first + 1),
                    Some(failed_hop(first, HopError::PrepareRefused(reason))),
                ));
            }
            for i in short {
                if let Err(error) = self.buy_credits(&route, i, &prepared, from, relays).await {
                    let reason = format!("could not buy upfront credits: {error}");
                    return Ok(PayReport::failed(
                        PayPhase::Prepare,
                        route.clone(),
                        format!("hop {}: {reason}", i + 1),
                        Some(failed_hop(i, HopError::PrepareRefused(reason))),
                    ));
                }
            }
            purchases_left -= 1;
        };
        let mut targets: Vec<InvoiceTarget> = prepared.iter().map(|p| p.target.clone()).collect();
        targets.push(payee_target);

        let funded = match (&funder, &sender) {
            (Some(funder), _) => {
                funder
                    .fund(&HtlcRequest {
                        payment_hash: hash,
                        amount_msat: plan.amounts[0],
                        expiry: plan.expiries[0],
                        target: targets[0].clone(),
                    })
                    .await
            }
            (None, Some(sender)) => {
                sender
                    .create_outgoing_htlc(hash, plan.amounts[0], plan.expiries[0], &targets[0])
                    .await
            }
            (None, None) => unreachable!("a network or a funder was chosen"),
        };
        let first = match funded {
            Ok(descriptor) => Htlc {
                payment_hash: hash,
                amount_msat: plan.amounts[0],
                expiry: plan.expiries[0],
                descriptor,
            },
            Err(error) => {
                self.discard_hops(&hops).await;
                return Ok(PayReport::failed(
                    PayPhase::Fund,
                    route,
                    format!("cannot fund the first HTLC on {from}: {error}"),
                    None,
                ));
            }
        };
        self.db()
            .pending_payments()
            .insert(&PendingPayment {
                payment_hash: PendingPaymentHash(hash.0),
                network: from.0.clone(),
                htlc: (&first).into(),
                created_at: unix_now(),
            })
            .map_err(db_error)?;
        let locked = |reason: String| {
            format!(
                "{reason}; {} msat stay locked on {from} until {} and are refunded by a \
                 serving node after that",
                first.amount_msat, first.expiry
            )
        };

        let mut descriptor = first.descriptor.clone();
        for (i, hop) in hops.iter().enumerate() {
            self.journal_execute(hop, &prepared[i]);
            let execute = Execute {
                payment_hash: hash,
                operation_id: hop.prepare.operation_id,
                incoming_descriptor: descriptor,
                outgoing_target: targets[i + 1].clone(),
            };
            let reply = self
                .request_until_done(
                    &hop.peer,
                    &Request::Execute(execute),
                    hop.prepare.outgoing_expiry,
                )
                .await;
            if let Ok(Response::Executed(_) | Response::HopFailed(_)) = &reply {
                self.note(&route[i].node_pubkey, |a| a.executed());
            }
            if let Ok(Response::HopFailed(reason)) = &reply
                && !reason.keeps_upfront_fee()
            {
                let id = hop.prepare.operation_id;
                self.change_ledger(&hop.peer.id, |ledger| {
                    ledger.unfunded(&id);
                });
            }
            descriptor = match reply {
                Ok(Response::Executed(next)) => next,
                // The HTLC the previous hop funded was rejected: it is
                // to blame. TODO: check that HTLC on its network here,
                // to blame this hop instead when it verifies, rather
                // than take its word for it.
                Ok(Response::HopFailed(FailReason::IncomingRejected)) if i > 0 => {
                    self.discard_hops(&hops[i..]).await;
                    let error = HopError::OutgoingRejected;
                    let failed = hops[i - 1].routed(Some(error.to_string()));
                    self.note_failure(&route[i - 1], |a| a.failed_execute(failed));
                    return Ok(PayReport::failed(
                        PayPhase::Execute,
                        route.clone(),
                        locked(format!("hop {i} failed: {error}")),
                        Some(failed_hop(i - 1, error)),
                    ));
                }
                other => {
                    self.discard_hops(&hops[i..]).await;
                    let error = match other {
                        Ok(Response::HopFailed(reason)) => HopError::Failed(reason),
                        other => HopError::Unresponsive(unexpected(other)),
                    };
                    let failed = hop.routed(Some(error.to_string()));
                    self.note_failure(&route[i], |a| a.failed_execute(failed));
                    return Ok(PayReport::failed(
                        PayPhase::Execute,
                        route.clone(),
                        locked(format!("hop {} failed: {error}", i + 1)),
                        Some(failed_hop(i, error)),
                    ));
                }
            };
        }

        let commit = Commit {
            payment_hash: hash,
            network: payee_network,
            expiry: plan.expiries[hops.len()],
            descriptor,
            metadata: invoice.body.metadata.clone(),
        };
        let deadline = commit.expiry;
        let preimage = match self
            .request_until_done(&payee, &Request::Commit(commit), deadline)
            .await
        {
            Ok(Response::Committed(preimage)) if hash.matches_preimage(&preimage) => preimage,
            Ok(Response::Committed(_)) => {
                return Ok(PayReport::failed(
                    PayPhase::Commit,
                    route,
                    locked("payee answered with a wrong preimage".into()),
                    None,
                ));
            }
            other => {
                return Ok(PayReport::failed(
                    PayPhase::Commit,
                    route,
                    locked(format!("payee did not claim: {}", unexpected(other))),
                    None,
                ));
            }
        };
        self.complete_payment(hash, from, &first, preimage)?;
        info!("paid {}: preimage {preimage}", hash.short());
        for (announcement, hop) in route.iter().zip(&hops) {
            let routed = hop.routed(None);
            self.note(&announcement.node_pubkey, |a| a.succeeded(routed));
        }

        // Let every hop claim right away instead of waiting to observe
        // the preimage downstream. They are told in the background: the
        // payment is done once the payee answered with the preimage, and
        // a slow hop must not hold up the payer or its journal.
        let node = self.clone();
        self.spawn(async move {
            join_all(hops.iter().map(|hop| {
                let settle = Request::Settle(Settle {
                    operation_id: hop.prepare.operation_id,
                    preimage,
                });
                let (node, peer) = (node.clone(), hop.peer.clone());
                async move {
                    if let Err(error) = node.request(&peer, &settle).await {
                        warn!("could not tell a hop the preimage: {error}");
                    }
                }
            }))
            .await;
        });
        Ok(PayReport::paid(route, preimage))
    }

    /// PREPARE every hop, and the payee, at once. All replies are
    /// awaited, so every hop that might hold a reservation is known
    /// when aborting. On a refusal, every hop is discarded, and the
    /// error names the hop to blame, if one is.
    async fn prepare(
        &self,
        route: &[RouteAnnouncement],
        hops: &[Hop],
        payee: &PeerAddr,
        payee_prepare: &Request,
    ) -> Result<Vec<Prepared>, (String, Option<(usize, HopError)>)> {
        let (replies, payee_reply) = futures::join!(
            join_all(hops.iter().map(|hop| async move {
                let prepare = Request::Prepare(hop.prepare.clone());
                self.request(&hop.peer, &prepare).await
            })),
            self.request(payee, payee_prepare),
        );
        let mut prepared = Vec::with_capacity(hops.len());
        let mut refused = None;
        for (i, reply) in replies.into_iter().enumerate() {
            let error = match reply {
                Ok(Response::Prepared(Ok(reply)))
                    if reply.upfront.always_outgoing_fee_msat
                        > route[i].upfront_always_outgoing_fee_msat
                        || reply.upfront.failure_fee_msat > route[i].upfront_failure_fee_msat
                        || reply.upfront.hold_fee_msat > hops[i].max_hold_fee_msat(&route[i]) =>
                {
                    HopError::PrepareRefused(format!(
                        "charges upfront fees of {} + {} + {} msat, {} + {} + {} msat announced",
                        reply.upfront.always_outgoing_fee_msat,
                        reply.upfront.failure_fee_msat,
                        reply.upfront.hold_fee_msat,
                        route[i].upfront_always_outgoing_fee_msat,
                        route[i].upfront_failure_fee_msat,
                        hops[i].max_hold_fee_msat(&route[i])
                    ))
                }
                Ok(Response::Prepared(Ok(reply))) => {
                    prepared.push(reply);
                    continue;
                }
                Ok(Response::Prepared(Err(reason))) => HopError::PrepareRefused(reason),
                other => HopError::Unresponsive(unexpected(other)),
            };
            let failed = hops[i].routed(Some(error.to_string()));
            self.note_failure(&route[i], |a| a.failed_prepare(failed));
            refused = Some((i, error));
            break;
        }
        if let Some((i, error)) = refused {
            self.discard_hops(hops).await;
            let message = match &error {
                HopError::PrepareRefused(reason) => format!("hop {} refused: {reason}", i + 1),
                error => format!("hop {}: {error}", i + 1),
            };
            return Err((message, Some((i, error))));
        }
        let refused = match payee_reply {
            Ok(Response::PayeePrepared(Ok(()))) => return Ok(prepared),
            Ok(Response::PayeePrepared(Err(reason))) => format!("payee refused: {reason}"),
            other => format!("payee: {}", unexpected(other)),
        };
        self.discard_hops(hops).await;
        Err((refused, None))
    }

    /// Check the upfront credits every hop of `route` reported against
    /// its ledger (see [`RouterAssessment::reconcile`]), unless it changed
    /// since `ledgers` were read: the report may be from before that. The
    /// hops short of credits for their fee, or one this blacklisted, with
    /// why.
    fn check_credits(
        &self,
        route: &[RouteAnnouncement],
        prepared: &[Prepared],
        ledgers: &[Option<UpfrontLedger>],
    ) -> Result<Vec<usize>, (usize, String)> {
        let now = unix_now();
        let mut short = Vec::new();
        for (i, (hop, reply)) in route.iter().zip(prepared).enumerate() {
            if reply.upfront.fee_msat() == 0 && ledgers[i].is_none() {
                continue;
            }
            let payer = self
                .payer_key_for(hop)
                .map_err(|e| (i, format!("hop {} peer id: {e}", i + 1)))?;
            let credits = reply.upfront.credits_msat;
            let revision = ledgers[i].as_ref().map(|ledger| ledger.revision);
            match self.reconcile(&hop.node_pubkey, payer, revision, &reply.upfront, now) {
                Ok(Reconciled::Agreed) => {}
                Ok(Reconciled::Followed) => info!(
                    "{} reports {credits} msat of upfront credits: following it",
                    hop.autoname()
                ),
                Ok(Reconciled::Blacklisted(reason)) => {
                    warn!("blacklisting {}: {reason}", hop.autoname());
                    return Err((i, format!("blacklisted: {reason}")));
                }
                Err(error) => warn!("assessing {}: {error}", hop.autoname()),
            }
            if reply.upfront.payment_hash.is_some() {
                short.push(i);
            }
        }
        Ok(short)
    }

    /// Buy upfront credits from the router of hop `i` of `route`, which
    /// PREPARE answered with `prepared[i]`: pay it an invoice built from
    /// [`Prepared::upfront_payment`], on the network the hop receives
    /// on, over routes from `from` that need no credits bought.
    ///
    /// Buys [`upfront_payment_msat`] of the router's
    /// [`RouterAssessment::prepayment_multiple`] and the highest upfront
    /// fee of the route up to it.
    fn buy_credits<'a>(
        &'a self,
        route: &'a [RouteAnnouncement],
        i: usize,
        prepared: &'a [Prepared],
        from: &'a NetworkId,
        relays: &'a [String],
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let hop = &route[i];
            let now = unix_now();
            let multiple = self
                .assessment(&hop.node_pubkey)
                .map_or(BASE_PREPAYMENT_MULTIPLE, |a| a.prepayment_multiple(now));
            let max_fee = prepared[..=i]
                .iter()
                .map(|prepared| prepared.upfront.fee_msat())
                .max()
                .unwrap_or(0);
            let amount_msat = upfront_payment_msat(multiple, max_fee).max(hop.min_htlc_msat);
            let invoice = upfront_invoice(hop, &prepared[i], amount_msat)?;
            info!(
                "buying {amount_msat} msat of upfront credits from {} on {}",
                hop.autoname(),
                hop.from
            );
            // The router is not routed through to itself.
            let skip = HashSet::from([hop.node_pubkey]);
            let peer = peer_id_of(hop)?;
            let hash = invoice.body.payment_hash.0;
            self.change_ledger(&peer, |ledger| {
                ledger.add(UpfrontEntry {
                    payment_hash: hash,
                    event: UpfrontEvent::Purchase { amount_msat },
                    at: now,
                    until: now + PURCHASE_PENDING_SECS,
                    due_at: None,
                    unfunded: false,
                })
            });
            let paid = self
                .pay_over_routes(&invoice, from, relays, DEFAULT_MAX_ROUTES, false, &skip)
                .await;
            let unfunded = match &paid {
                Err(_) => !self.has_pending_payment(&hash),
                Ok(report) => matches!(
                    &report.outcome,
                    Err(PayFailure {
                        phase: PayPhase::Prepare | PayPhase::Fund,
                        ..
                    })
                ),
            };
            if unfunded {
                self.change_ledger(&peer, |ledger| ledger.cancel_purchase(&hash));
            }
            paid?.into_result()?;
            // The router answered, so it credited the payment by now.
            let paid_at = unix_now();
            self.change_ledger(&peer, |ledger| {
                ledger.succeeded(&hash, paid_at, paid_at);
            });
            let record = UpfrontPaymentRecord {
                payment_hash: invoice.body.payment_hash.0,
                amount_msat,
                network: from.0.clone(),
                at: unix_now(),
            };
            self.note(&hop.node_pubkey, |a| a.bought(record));
            Ok(())
        })
    }

    /// The key `peer` knows this node's upfront credits by: that of the
    /// endpoint the node talks to it from (see [`Node::peer_endpoint`]).
    fn payer_key(&self, peer: &PublicKey) -> [u8; 32] {
        *endpoint_public_key(&self.0.keys.peer_endpoint_secret(peer)).as_bytes()
    }

    /// [`Node::payer_key`] for the router `announcement` is of.
    fn payer_key_for(&self, announcement: &RouteAnnouncement) -> Result<[u8; 32], String> {
        Ok(self.payer_key(&peer_id_of(announcement)?))
    }

    /// The ledger with the router of every hop of `route`, if any.
    fn ledgers(&self, route: &[RouteAnnouncement]) -> Result<Vec<Option<UpfrontLedger>>, String> {
        route
            .iter()
            .map(|hop| {
                let payer = self.payer_key_for(hop)?;
                self.db()
                    .upfront_ledgers()
                    .get(UpfrontLedgerKey(payer))
                    .map_err(db_error)
            })
            .collect()
    }

    /// Apply `change` to the ledger with the router `peer`, if there is
    /// one: the first report starts it.
    fn change_ledger(&self, peer: &PublicKey, change: impl FnOnce(&mut UpfrontLedger)) {
        let key = UpfrontLedgerKey(self.payer_key(peer));
        let changed = self.db().write(|tx| {
            if let Some(mut ledger) = tx.upfront_ledgers().get(key)? {
                change(&mut ledger);
                tx.upfront_ledgers().update(&ledger)?;
            }
            Ok::<_, orangedb::Error>(())
        });
        if let Err(error) = changed {
            warn!("saving the credits with {}: {error}", peer.fmt_short());
        }
    }

    /// Journal what EXECUTEing `hop` may charge, before asking for it.
    fn journal_execute(&self, hop: &Hop, prepared: &Prepared) {
        let terms = &prepared.upfront;
        let refueling_msat = hop.prepare.upfront_refueling_msat;
        if terms.fee_msat() == 0 && refueling_msat == 0 {
            return;
        }
        self.change_ledger(&hop.peer.id, |ledger| {
            ledger.add(UpfrontEntry {
                payment_hash: hop.prepare.payment_hash.0,
                event: UpfrontEvent::Hop {
                    operation_id: hop.prepare.operation_id.0,
                    always_outgoing_fee_msat: terms.always_outgoing_fee_msat,
                    failure_fee_msat: terms.failure_fee_msat,
                    hold_fee_msat: terms.hold_fee_msat,
                    refueling_msat,
                },
                at: unix_now(),
                until: hop.prepare.outgoing_expiry,
                due_at: None,
                unfunded: false,
            })
        });
    }

    /// [`RouterAssessment::reconcile`] for `payer`, whose ledger was at
    /// `revision` when the router was asked.
    fn reconcile(
        &self,
        router: &XOnlyPubKey,
        payer: [u8; 32],
        revision: Option<u64>,
        terms: &UpfrontTerms,
        now: u64,
    ) -> Result<Reconciled, String> {
        self.db()
            .write(|tx| {
                let ledger = tx.upfront_ledgers().get(UpfrontLedgerKey(payer))?;
                if ledger.as_ref().map(|ledger| ledger.revision) != revision {
                    return Ok(Reconciled::Agreed);
                }
                let Some(mut ledger) = ledger else {
                    tx.upfront_ledgers()
                        .insert(&UpfrontLedger::new(payer, terms.credits_msat))?;
                    return Ok(Reconciled::Agreed);
                };
                let mut assessment = tx
                    .router_assessments()
                    .get(RouterKey(router.0))?
                    .unwrap_or_else(|| RouterAssessment::new(router.0));
                let reconciled = assessment.reconcile(&mut ledger, terms, now);
                tx.upfront_ledgers().update(&ledger)?;
                tx.router_assessments().upsert(&assessment)?;
                Ok::<_, orangedb::Error>(reconciled)
            })
            .map_err(db_error)
    }

    /// What to refuel each hop of `route` with, planned as `plan`: see
    /// [`refueling_msat`].
    fn refuelings(
        &self,
        route: &[RouteAnnouncement],
        plan: &RoutePlan,
        ledgers: &[Option<UpfrontLedger>],
    ) -> Vec<u64> {
        let now = unix_now();
        route
            .iter()
            .zip(ledgers)
            .enumerate()
            .map(|(i, (hop, ledger))| {
                let Some(ledger) = ledger else {
                    return 0;
                };
                let secs = plan.expiries[i + 1].saturating_sub(now);
                let fee = hop
                    .upfront_fee_msat()
                    .saturating_add(hop.hold_fee_msat(plan.amounts[i + 1], secs));
                let multiple = self
                    .assessment(&hop.node_pubkey)
                    .map_or(BASE_PREPAYMENT_MULTIPLE, |a| a.prepayment_multiple(now));
                refueling_msat(
                    ledger.least_credits(now),
                    fee,
                    multiple,
                    plan.amounts[i + 1],
                )
            })
            .collect()
    }

    fn has_pending_payment(&self, hash: &[u8; 32]) -> bool {
        self.db()
            .pending_payments()
            .contains(PendingPaymentHash(*hash))
            .unwrap_or(true)
    }

    /// What this node knows of `router`.
    fn assessment(&self, router: &XOnlyPubKey) -> Option<RouterAssessment> {
        self.db()
            .router_assessments()
            .get(RouterKey(router.0))
            .ok()
            .flatten()
    }

    /// Apply `change` to the assessment of `router`, and keep it.
    fn assess<T>(
        &self,
        router: &XOnlyPubKey,
        change: impl FnOnce(&mut RouterAssessment) -> T,
    ) -> Result<T, String> {
        self.db()
            .write(|tx| {
                let mut assessment = tx
                    .router_assessments()
                    .get(RouterKey(router.0))?
                    .unwrap_or_else(|| RouterAssessment::new(router.0));
                let changed = change(&mut assessment);
                tx.router_assessments().upsert(&assessment)?;
                Ok::<_, orangedb::Error>(changed)
            })
            .map_err(db_error)
    }

    /// [`Node::assess`], logging a failure to keep it.
    /// Record a failure of `hop`'s router with `failed`, logging the
    /// blacklisting it brings about, if any.
    fn note_failure(
        &self,
        hop: &RouteAnnouncement,
        failed: impl FnOnce(&mut RouterAssessment) -> Option<String>,
    ) {
        match self.assess(&hop.node_pubkey, failed) {
            Ok(Some(reason)) => warn!("blacklisting {}: {reason}", hop.autoname()),
            Ok(None) => {}
            Err(error) => warn!("assessing {}: {error}", hop.autoname()),
        }
    }

    fn note(&self, router: &XOnlyPubKey, change: impl FnOnce(&mut RouterAssessment)) {
        if let Err(error) = self.assess(router, change) {
            warn!("assessing router {}: {error}", router.to_hex());
        }
    }

    /// Turn the pending payment of `htlc` on `network` into an outgoing
    /// transaction: the payee claimed it with `preimage`. The routers it
    /// went through owe their refunds from now on.
    pub(super) fn complete_payment(
        &self,
        hash: Bytes32,
        network: &NetworkId,
        htlc: &Htlc,
        preimage: Bytes32,
    ) -> Result<(), String> {
        self.db()
            .write(|tx| {
                tx.pending_payments().delete(PendingPaymentHash(hash.0))?;
                let now = unix_now();
                for mut ledger in tx.upfront_ledgers().all()? {
                    if ledger.succeeded(&hash.0, now + REFUND_GRACE_SECS, now) {
                        tx.upfront_ledgers().update(&ledger)?;
                    }
                }
                tx.transactions().insert(&Transaction {
                    payment_hash: TransactionHash(hash.0),
                    direction: Direction::Outgoing,
                    amount_msat: htlc.amount_msat,
                    network: network.0.clone(),
                    preimage: preimage.0,
                    at: unix_now(),
                })
            })
            .map_err(db_error)
    }

    /// Whether `invoice`, verified or built by this wallet, can be paid
    /// by it: `Some` report when it already paid it.
    fn check_payable(&self, invoice: &Invoice) -> Result<Option<PayReport>, String> {
        let hash = invoice.body.payment_hash;
        // The payee and payer journals both key on the payment hash, so
        // a wallet cannot be both ends of one payment: claiming would
        // record the incoming transaction only after the outgoing one was
        // already journaled, or the other way around.
        if invoice.receiver.payee() == &endpoint_public_key(&self.keys().iroh) {
            return Err("this wallet issued the invoice and cannot pay itself".into());
        }
        if invoice.body.amount_msat == 0 {
            return Err("invoice amount is zero".into());
        }
        if invoice.body.expires_at <= unix_now() {
            return Err("invoice expired".into());
        }
        if let Some(previous) = self
            .db()
            .transactions()
            .get(TransactionHash(hash.0))
            .map_err(db_error)?
        {
            return match previous.direction {
                Direction::Outgoing => Ok(Some(PayReport::paid(
                    Vec::new(),
                    Bytes32(previous.preimage),
                ))),
                Direction::Incoming => Err("this wallet was paid this invoice".into()),
            };
        }
        if let Some(previous) = self
            .db()
            .pending_payments()
            .get(PendingPaymentHash(hash.0))
            .map_err(db_error)?
        {
            return Err(format!(
                "an earlier attempt is still locked until {}",
                previous.htlc.expiry
            ));
        }
        Ok(None)
    }

    /// Send `request` to `peer` again and again while it answers
    /// [`Response::Pending`], until `deadline` (unix seconds). Once the
    /// peer has accepted the request, connection failures are retried
    /// too: the work goes on without us.
    async fn request_until_done(
        &self,
        peer: &PeerAddr,
        request: &Request,
        deadline: u64,
    ) -> Result<Response, String> {
        let mut accepted = false;
        loop {
            match self.request(peer, request).await {
                Ok(Response::Pending) => accepted = true,
                Err(error) if accepted => warn!("asking {} again: {error}", peer.id),
                other => return other,
            }
            if unix_now() >= deadline {
                return Err("still pending at its deadline".into());
            }
            cassis_core::rt::sleep(POLL_INTERVAL).await;
        }
    }

    async fn discard_hops(&self, hops: &[Hop]) {
        join_all(hops.iter().map(|hop| {
            let discard = Request::Discard(Discard {
                payment_hash: hop.prepare.payment_hash,
                operation_id: hop.prepare.operation_id,
            });
            async move {
                let _ = self.request(&hop.peer, &discard).await;
            }
        }))
        .await;
    }
}

struct Hop {
    peer: PeerAddr,
    prepare: Prepare,
}

impl Hop {
    /// The most `announcement` lets its router charge for holding this
    /// hop, asked about now.
    fn max_hold_fee_msat(&self, announcement: &RouteAnnouncement) -> u64 {
        let secs = self.prepare.outgoing_expiry.saturating_sub(unix_now());
        announcement.hold_fee_msat(
            self.prepare.outgoing_amount_msat,
            secs.saturating_add(CLOCK_SKEW_SECS),
        )
    }

    /// The hop as a router's assessment records it.
    fn routed(&self, error: Option<String>) -> RoutedPayment {
        RoutedPayment {
            payment_hash: self.prepare.payment_hash.0,
            amount_msat: self.prepare.amount_msat,
            outgoing_amount_msat: self.prepare.outgoing_amount_msat,
            incoming_network: self.prepare.incoming_network.0.clone(),
            outgoing_network: self.prepare.outgoing_network.0.clone(),
            error,
            at: unix_now(),
        }
    }
}

/// The PREPAREs of the hops of `route` for `plan`, each under a fresh
/// operation id.
fn plan_hops(
    route: &[RouteAnnouncement],
    plan: &RoutePlan,
    payment_hash: Bytes32,
    ledgers: &[Option<UpfrontLedger>],
) -> Result<Vec<Hop>, String> {
    route
        .iter()
        .enumerate()
        .map(|(i, announcement)| {
            let id =
                announcement.iroh_peer_id.trim().parse().map_err(|e| {
                    format!("hop {} peer id {}: {e}", i + 1, announcement.iroh_peer_id)
                })?;
            Ok(Hop {
                peer: PeerAddr {
                    id,
                    relay: announcement.iroh_relay.clone(),
                },
                prepare: Prepare {
                    payment_hash,
                    operation_id: OperationId::random(),
                    amount_msat: plan.amounts[i],
                    outgoing_amount_msat: plan.amounts[i + 1],
                    incoming_network: announcement.from.clone(),
                    outgoing_network: announcement.to.clone(),
                    incoming_expiry: plan.expiries[i],
                    outgoing_expiry: plan.expiries[i + 1],
                    upfront_refueling_msat: plan.upfront_refuelings_msat[i],
                    upfront_pending: ledgers[i]
                        .as_ref()
                        .map(UpfrontLedger::pending_ids)
                        .unwrap_or_default(),
                },
            })
        })
        .collect()
}

fn peer_id_of(announcement: &RouteAnnouncement) -> Result<PublicKey, String> {
    announcement
        .iroh_peer_id
        .trim()
        .parse()
        .map_err(|e| format!("{}: {e}", announcement.iroh_peer_id))
}

/// The invoice paying `amount_msat` of upfront credits to the router of
/// `hop`, as its PREPARE answer `prepared` has them bought: direct and
/// unsigned, at the hop's incoming target, which on every network but
/// Lightning is the router's claim key whatever the payment.
fn upfront_invoice(
    hop: &RouteAnnouncement,
    prepared: &Prepared,
    amount_msat: u64,
) -> Result<Invoice, String> {
    if matches!(prepared.target, InvoiceTarget::Lightning { .. }) {
        return Err(format!(
            "they cannot be bought on {}, whose targets are per payment",
            hop.from
        ));
    }
    let (payment_hash, metadata) = prepared.upfront.payment(amount_msat)?;
    let payee = hop
        .iroh_peer_id
        .trim()
        .parse()
        .map_err(|e| format!("peer id {}: {e}", hop.iroh_peer_id))?;
    Ok(Invoice {
        body: InvoiceBody {
            payment_hash,
            amount_msat,
            expires_at: unix_now() + UPFRONT_INVOICE_SECS,
            networks: vec![InvoiceNetwork {
                target: prepared.target.clone(),
                incoming_delta_secs: prepared.incoming_delta_secs,
            }],
            description: Some("upfront credits".into()),
            metadata: Some(metadata),
            iroh_relay: hop.iroh_relay.clone(),
        },
        receiver: InvoiceReceiver::Direct(DirectReceiver {
            payee,
            payee_signature: None,
        }),
    })
}

/// Human-readable account of a reply that was not the expected one.
fn unexpected(reply: Result<Response, String>) -> String {
    match reply {
        Ok(Response::Error(error)) | Err(error) => error,
        Ok(other) => format!("unexpected answer {other:?}"),
    }
}
