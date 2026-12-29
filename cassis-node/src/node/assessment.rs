//! What a payer makes of a router: the upfront credits it holds there
//! ([`UpfrontLedger`]), whether to believe those the router reports, when
//! to blacklist it, and how many credits to buy at once.
//!
//! **Credits.** Every purchase and EXECUTE is journaled as pending before
//! the router hears of it. PREPARE names the pending ones and the router
//! answers what each changed ([`UpfrontTerms`]), so a lost answer or
//! another payment in flight explains itself. The credits reported may be
//! more than that adds up to, but not less than what the payer knows of
//! each entry allows: a hop that funded nothing charges nothing, and one
//! that settled gives its refunds back within [`REFUND_GRACE_SECS`].
//! A shortfall within one upfront fee is a tweak: the router is taken at
//! its word. A larger one, or a second tweak within
//! [`TWEAK_MIN_ATTEMPTS`] executed attempts, blacklists the router.
//!
//! **Demerits.** Every failure and tweak counts against the router, by
//! how much it says about it ([`PREPARE_FAILURE_DEMERITS`],
//! [`EXECUTE_FAILURE_DEMERITS`], [`TWEAK_DEMERITS`]) and decayed by its
//! age, halving every [`HALF_LIFE_SECS`]. Those since the last
//! blacklisting reaching [`BLACKLIST_DEMERITS`] blacklist the router.
//!
//! Blacklistings last [`BLACKLIST_SECS`], doubled for every earlier one
//! still in the history, up to 32 times.
//!
//! **Prepayment.** Credits are bought at
//! `max(multiple * the highest upfront fee of the route up to the
//! router, MIN_UPFRONT_PAYMENT_MSAT)`, with a multiple that grows with
//! trust (see [`RouterAssessment::prepayment_multiple`]). Trust weighs
//! the router's successes, failures, tweaks and blacklistings, decayed
//! by age. Payments top the credits up as they run low (see
//! [`refueling_msat`]).

use crate::db::{
    BalanceTweak, Blacklisting, RoutedPayment, RouterAssessment, RouterKey, UpfrontEntry,
    UpfrontEvent, UpfrontLedger, UpfrontLedgerKey, UpfrontPaymentRecord,
};
use cassis_core::protocol::{MAX_UPFRONT_PENDING, UpfrontPending, UpfrontTerms};
use cassis_core::routing::held_fee_msat;
use cassis_core::{Bytes32, OperationId};

/// Events kept per list.
pub const HISTORY: usize = 20;
/// Fewest attempts the router must EXECUTE between two tweaks of the
/// credits it reports before the second one blacklists it.
pub const TWEAK_MIN_ATTEMPTS: u64 = 5;
/// How long a first blacklisting lasts.
pub const BLACKLIST_SECS: u64 = 24 * 60 * 60;
/// Least credits bought at once: 20 sat.
pub const MIN_UPFRONT_PAYMENT_MSAT: u64 = 20_000;
/// Upfront fees' worth of credits bought from a router not yet trusted.
pub const BASE_PREPAYMENT_MULTIPLE: u64 = 2;
const TRUSTED_PREPAYMENT_MULTIPLE: u64 = 10;
const BUSY_PREPAYMENT_MULTIPLE: u64 = 20;
/// Most of a payment to add for refueling a router, as a fraction of it.
const MAX_REFUELING_FRACTION: u64 = 100;
/// How long after a payment succeeded a router may take to give the
/// refund part of its upfront fee back: it learns the preimage from
/// the payer right away, else once the next hop claims.
pub const REFUND_GRACE_SECS: u64 = 60 * 60;
/// How fast the history is forgotten.
pub const HALF_LIFE_SECS: u64 = 14 * 24 * 60 * 60;
/// Demerits of a PREPARE failure: nothing was locked yet.
pub const PREPARE_FAILURE_DEMERITS: f64 = 0.25;
/// Demerits of an EXECUTE failure: funds stay locked until expiry.
pub const EXECUTE_FAILURE_DEMERITS: f64 = 2.0;
/// Demerits of a tweak of the credits the router reports.
pub const TWEAK_DEMERITS: f64 = 3.0;
/// Demerits of a blacklisting, which only weigh on trust.
pub const BLACKLISTING_DEMERITS: f64 = 10.0;
/// Decayed demerits since the last blacklisting that blacklist the
/// router: five recent EXECUTE failures, say.
pub const BLACKLIST_DEMERITS: f64 = 10.0;
/// Decayed successes a router needs to be trusted.
const TRUSTED_SUCCESSES: f64 = 10.0;
/// How many decayed successes each decayed demerit offsets for a router
/// to be trusted.
const TRUSTED_RATIO: f64 = 5.0;
/// A trusted router is busy when the whole success history fits in this.
const BUSY_SECS: u64 = 24 * 60 * 60;

/// What came of comparing the credits a router reported with those
/// expected.
#[derive(Debug, PartialEq, Eq)]
pub enum Reconciled {
    /// As expected, or the first time the router is asked.
    Agreed,
    /// Short within one upfront fee: the router's figure is taken.
    Followed,
    /// The router is blacklisted, for this reason.
    Blacklisted(String),
}

impl RouterAssessment {
    pub fn new(router: [u8; 32]) -> Self {
        Self {
            router: RouterKey(router),
            successes: Vec::new(),
            prepare_failures: Vec::new(),
            execute_failures: Vec::new(),
            upfront_payments: Vec::new(),
            balance_tweaks: Vec::new(),
            blacklisted_until: None,
            blacklistings: Vec::new(),
            executed_attempts: 0,
        }
    }

    pub fn blacklisted(&self, now: u64) -> bool {
        self.blacklisted_until.is_some_and(|until| until > now)
    }

    /// Compare the credits `terms` reports with those `ledger` allows,
    /// and bring the ledger up to them.
    pub fn reconcile(
        &mut self,
        ledger: &mut UpfrontLedger,
        terms: &UpfrontTerms,
        now: u64,
    ) -> Reconciled {
        let least = ledger.reconcile(terms, now);
        let reported = terms.credits_msat;
        if reported >= least {
            return Reconciled::Agreed;
        }
        if least - reported > terms.fee_msat() {
            return self.blacklist(
                format!("reported {reported} msat of credits, at least {least} msat expected"),
                now,
            );
        }
        let payer = ledger.payer.0;
        let previous = self
            .balance_tweaks
            .iter()
            .rev()
            .find(|tweak| tweak.payer == payer)
            .map(|tweak| tweak.executed_attempts);
        push(
            &mut self.balance_tweaks,
            BalanceTweak {
                payer,
                expected_msat: least,
                reported_msat: reported,
                executed_attempts: self.executed_attempts,
                at: now,
            },
        );
        match previous {
            Some(previous) if self.executed_attempts - previous < TWEAK_MIN_ATTEMPTS => self
                .blacklist(
                    format!(
                        "credits short twice within {TWEAK_MIN_ATTEMPTS} executed attempts: \
                         {reported} msat reported, at least {least} msat expected"
                    ),
                    now,
                ),
            _ => match self.check_demerits(now) {
                Some(reason) => Reconciled::Blacklisted(reason),
                None => Reconciled::Followed,
            },
        }
    }

    /// The failures and tweaks since the router's last blacklisting,
    /// decayed to `now`.
    pub fn demerits(&self, now: u64) -> f64 {
        let since = self.blacklistings.last().map_or(0, |b| b.at);
        let decayed = |ats: &mut dyn Iterator<Item = u64>| -> f64 {
            ats.filter(|at| *at > since).map(|at| decay(now, at)).sum()
        };
        PREPARE_FAILURE_DEMERITS * decayed(&mut self.prepare_failures.iter().map(|p| p.at))
            + EXECUTE_FAILURE_DEMERITS * decayed(&mut self.execute_failures.iter().map(|p| p.at))
            + TWEAK_DEMERITS * decayed(&mut self.balance_tweaks.iter().map(|t| t.at))
    }

    /// Blacklist the router if its [`RouterAssessment::demerits`] reach
    /// [`BLACKLIST_DEMERITS`], unless it already is: why, if it does.
    fn check_demerits(&mut self, now: u64) -> Option<String> {
        if self.blacklisted(now) {
            return None;
        }
        let demerits = self.demerits(now);
        if demerits < BLACKLIST_DEMERITS {
            return None;
        }
        let reason = format!("{demerits:.1} demerits since its last blacklisting");
        self.blacklist(reason.clone(), now);
        Some(reason)
    }

    /// Leave the router out of routes, for longer the more often it was.
    pub fn blacklist(&mut self, reason: String, now: u64) -> Reconciled {
        let earlier = self.blacklistings.len().min(5) as u32;
        let until = now.saturating_add(BLACKLIST_SECS << earlier);
        push(
            &mut self.blacklistings,
            Blacklisting {
                reason: reason.clone(),
                at: now,
                until,
            },
        );
        self.blacklisted_until = Some(until);
        Reconciled::Blacklisted(reason)
    }

    pub fn bought(&mut self, record: UpfrontPaymentRecord) {
        push(&mut self.upfront_payments, record);
    }

    /// The router answered an EXECUTE with its outcome.
    pub fn executed(&mut self) {
        self.executed_attempts += 1;
    }

    pub fn succeeded(&mut self, payment: RoutedPayment) {
        push(&mut self.successes, payment);
    }

    /// Why the failure blacklisted the router, if it did.
    pub fn failed_prepare(&mut self, payment: RoutedPayment) -> Option<String> {
        let now = payment.at;
        push(&mut self.prepare_failures, payment);
        self.check_demerits(now)
    }

    /// Why the failure blacklisted the router, if it did.
    pub fn failed_execute(&mut self, payment: RoutedPayment) -> Option<String> {
        let now = payment.at;
        push(&mut self.execute_failures, payment);
        self.check_demerits(now)
    }

    /// Upfront fees' worth of credits to buy at once:
    /// [`BASE_PREPAYMENT_MULTIPLE`] (2), 10 for a trusted router, 20 for
    /// a trusted one whose last [`HISTORY`] successes all came within
    /// a day.
    ///
    /// A router is trusted when its decayed successes are at least
    /// [`TRUSTED_SUCCESSES`] and [`TRUSTED_RATIO`] times all its decayed
    /// demerits: [`PREPARE_FAILURE_DEMERITS`] per PREPARE failure,
    /// [`EXECUTE_FAILURE_DEMERITS`] per EXECUTE failure,
    /// [`TWEAK_DEMERITS`] per tweak of its credits and
    /// [`BLACKLISTING_DEMERITS`] per blacklisting.
    pub fn prepayment_multiple(&self, now: u64) -> u64 {
        let decayed =
            |ats: &mut dyn Iterator<Item = u64>| -> f64 { ats.map(|at| decay(now, at)).sum() };
        let successes = decayed(&mut self.successes.iter().map(|p| p.at));
        let demerits = PREPARE_FAILURE_DEMERITS
            * decayed(&mut self.prepare_failures.iter().map(|p| p.at))
            + EXECUTE_FAILURE_DEMERITS * decayed(&mut self.execute_failures.iter().map(|p| p.at))
            + TWEAK_DEMERITS * decayed(&mut self.balance_tweaks.iter().map(|t| t.at))
            + BLACKLISTING_DEMERITS * decayed(&mut self.blacklistings.iter().map(|b| b.at));
        let trusted = successes >= TRUSTED_SUCCESSES && successes >= TRUSTED_RATIO * demerits;
        let busy = self.successes.len() >= HISTORY
            && self
                .successes
                .first()
                .is_some_and(|oldest| now.saturating_sub(oldest.at) <= BUSY_SECS);
        match (trusted, busy) {
            (true, true) => BUSY_PREPAYMENT_MULTIPLE,
            (true, false) => TRUSTED_PREPAYMENT_MULTIPLE,
            (false, _) => BASE_PREPAYMENT_MULTIPLE,
        }
    }
}

impl UpfrontEntry {
    /// The least this may have changed the credits by, whatever the
    /// router says.
    fn least(&self, now: u64) -> i128 {
        let due = self.due_at.filter(|due| *due <= now);
        match self.event {
            UpfrontEvent::Purchase { amount_msat } => match due {
                Some(_) => amount_msat as i128,
                None => 0,
            },
            UpfrontEvent::Hop { .. } if self.unfunded => 0,
            UpfrontEvent::Hop {
                always_outgoing_fee_msat,
                failure_fee_msat,
                hold_fee_msat,
                refueling_msat,
                ..
            } => match due {
                Some(due) => {
                    let window = self.until.saturating_sub(self.at);
                    let held = held_fee_msat(hold_fee_msat, window, due.saturating_sub(self.at));
                    refueling_msat as i128 - always_outgoing_fee_msat as i128 - held as i128
                }
                None => {
                    -(always_outgoing_fee_msat as i128
                        + failure_fee_msat as i128
                        + hold_fee_msat as i128)
                }
            },
        }
    }

    /// What `terms` says this changed the credits by, and whether that is
    /// final; `None` if the router does not know of it.
    fn reported(&self, terms: &UpfrontTerms) -> Option<(i128, bool)> {
        match self.event {
            UpfrontEvent::Purchase { amount_msat } => terms
                .credited
                .contains(&Bytes32(self.payment_hash))
                .then_some((amount_msat as i128, true)),
            UpfrontEvent::Hop { operation_id, .. } => terms
                .charges
                .iter()
                .find(|charge| charge.operation_id.0 == operation_id)
                .map(|charge| {
                    (
                        charge.given_back_msat as i128 - charge.charged_msat as i128,
                        charge.closed,
                    )
                }),
        }
    }
}

impl UpfrontLedger {
    /// The ledger of `payer` with a router reporting `credits_msat` the
    /// first time it is asked.
    pub fn new(payer: [u8; 32], credits_msat: u64) -> Self {
        Self {
            payer: UpfrontLedgerKey(payer),
            balance_msat: credits_msat,
            pending: Vec::new(),
            revision: 0,
        }
    }

    /// The entries to ask the router about.
    pub fn pending_ids(&self) -> UpfrontPending {
        let mut ids = UpfrontPending::default();
        for entry in &self.pending {
            match entry.event {
                UpfrontEvent::Purchase { .. } => ids.payments.push(Bytes32(entry.payment_hash)),
                UpfrontEvent::Hop { operation_id, .. } => {
                    ids.operations.push(OperationId(operation_id))
                }
            }
        }
        ids
    }

    /// The credits held at least, as far as this wallet knows.
    pub fn least_credits(&self, now: u64) -> u64 {
        clamp(
            self.pending
                .iter()
                .fold(self.balance_msat as i128, |sum, entry| {
                    sum + entry.least(now)
                }),
        )
    }

    /// Take the credits `terms` reports, dropping the entries it closes,
    /// and return the least they should have been.
    fn reconcile(&mut self, terms: &UpfrontTerms, now: u64) -> u64 {
        let mut least = self.balance_msat as i128;
        let mut left = 0;
        self.pending.retain(|entry| {
            let reported = entry.reported(terms);
            let change = reported.map_or(0, |(change, _)| change);
            let allowed = entry.least(now);
            least += change.max(allowed);
            let over = match reported {
                Some((_, closed)) => closed,
                None => now >= entry.until.saturating_add(REFUND_GRACE_SECS),
            };
            // One found short is settled by taking the router's word.
            if over || change < allowed {
                return false;
            }
            left += change;
            true
        });
        self.balance_msat = clamp(terms.credits_msat as i128 - left);
        self.revision += 1;
        clamp(least)
    }

    /// Journal `entry`, forgetting the oldest beyond what a router is
    /// asked about.
    pub fn add(&mut self, entry: UpfrontEntry) {
        self.pending.push(entry);
        if self.pending.len() > MAX_UPFRONT_PENDING {
            self.pending.remove(0);
        }
        self.revision += 1;
    }

    /// The payment under `payment_hash` succeeded: the router must show
    /// it by `due_at`. Entries of earlier attempts, over by now, are left.
    /// Whether there was any.
    pub fn succeeded(&mut self, payment_hash: &[u8; 32], due_at: u64, now: u64) -> bool {
        self.change(|entry| {
            let matches = entry.payment_hash == *payment_hash && entry.until > now;
            if matches {
                entry.due_at = Some(due_at);
            }
            matches
        })
    }

    /// The hop `operation_id` funded nothing.
    pub fn unfunded(&mut self, operation_id: &OperationId) -> bool {
        self.change(|entry| {
            let matches = matches!(
                entry.event,
                UpfrontEvent::Hop { operation_id: id, .. } if id == operation_id.0
            );
            entry.unfunded |= matches;
            matches
        })
    }

    /// The purchase under `payment_hash` was never funded.
    pub fn cancel_purchase(&mut self, payment_hash: &[u8; 32]) {
        self.pending.retain(|entry| {
            !(entry.payment_hash == *payment_hash
                && matches!(entry.event, UpfrontEvent::Purchase { .. }))
        });
        self.revision += 1;
    }

    fn change(&mut self, change: impl FnMut(&mut UpfrontEntry) -> bool) -> bool {
        let changed = self.pending.iter_mut().map(change).filter(|c| *c).count() > 0;
        self.revision += changed as u64;
        changed
    }
}

fn clamp(msat: i128) -> u64 {
    msat.clamp(0, u64::MAX as i128) as u64
}

/// How much more to have a hop receive, of a payment of `amount_msat`, for
/// the credits left once its `upfront_fee_msat` is charged: up to what
/// [`upfront_payment_msat`] would buy, once they are below half of it.
pub fn refueling_msat(
    credits_msat: u64,
    upfront_fee_msat: u64,
    multiple: u64,
    amount_msat: u64,
) -> u64 {
    if upfront_fee_msat == 0 {
        return 0;
    }
    let target = upfront_payment_msat(multiple, upfront_fee_msat);
    let left = credits_msat.saturating_sub(upfront_fee_msat);
    if left >= target / 2 {
        return 0;
    }
    (target - left).min(amount_msat / MAX_REFUELING_FRACTION)
}

/// Credits to buy from a router `multiple` times over, on a route whose
/// highest upfront fee up to that router is `max_upfront_fee_msat`.
pub fn upfront_payment_msat(multiple: u64, max_upfront_fee_msat: u64) -> u64 {
    multiple
        .saturating_mul(max_upfront_fee_msat)
        .max(MIN_UPFRONT_PAYMENT_MSAT)
}

/// What an event at `at` weighs at `now`: 1, halving every
/// [`HALF_LIFE_SECS`].
fn decay(now: u64, at: u64) -> f64 {
    0.5f64.powf(now.saturating_sub(at) as f64 / HALF_LIFE_SECS as f64)
}

/// Append `event`, dropping the oldest beyond [`HISTORY`].
fn push<T>(events: &mut Vec<T>, event: T) {
    events.push(event);
    if events.len() > HISTORY {
        events.drain(..events.len() - HISTORY);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cassis_core::protocol::UpfrontCharge;

    const PAYER: [u8; 32] = [1; 32];
    const DAY: u64 = 24 * 60 * 60;

    fn payment(at: u64) -> RoutedPayment {
        RoutedPayment {
            payment_hash: [0; 32],
            amount_msat: 1_000,
            outgoing_amount_msat: 1_000,
            incoming_network: "cashu::a".into(),
            outgoing_network: "cashu::b".into(),
            error: None,
            at,
        }
    }

    fn terms(credits_msat: u64) -> UpfrontTerms {
        UpfrontTerms {
            always_outgoing_fee_msat: 500,
            failure_fee_msat: 500,
            hold_fee_msat: 0,
            credits_msat,
            credited: Vec::new(),
            charges: Vec::new(),
            payment_hash: None,
            payment_metadata: None,
        }
    }

    fn charge(id: u8, charged_msat: u64, given_back_msat: u64, closed: bool) -> UpfrontCharge {
        UpfrontCharge {
            operation_id: OperationId([id; 16]),
            charged_msat,
            given_back_msat,
            closed,
        }
    }

    fn purchase(id: u8, amount_msat: u64) -> UpfrontEntry {
        UpfrontEntry {
            payment_hash: [id; 32],
            event: UpfrontEvent::Purchase { amount_msat },
            at: 0,
            until: DAY,
            due_at: None,
            unfunded: false,
        }
    }

    fn hop(id: u8, hold_fee_msat: u64) -> UpfrontEntry {
        UpfrontEntry {
            event: UpfrontEvent::Hop {
                operation_id: [id; 16],
                always_outgoing_fee_msat: 500,
                failure_fee_msat: 500,
                hold_fee_msat,
                refueling_msat: 0,
            },
            ..purchase(id, 0)
        }
    }

    fn pair(credits_msat: u64) -> (RouterAssessment, UpfrontLedger) {
        (
            RouterAssessment::new([2; 32]),
            UpfrontLedger::new(PAYER, credits_msat),
        )
    }

    #[test]
    fn pays_a_multiple_of_the_route_s_highest_upfront_fee_or_20_sat() {
        assert_eq!(upfront_payment_msat(2, 1_000), 20_000);
        assert_eq!(upfront_payment_msat(10, 5_000), 50_000);
    }

    #[test]
    fn a_purchase_whose_answer_was_lost_is_taken() {
        let (mut router, mut ledger) = pair(0);
        ledger.add(purchase(1, 20_000));
        assert_eq!(
            router.reconcile(&mut ledger, &terms(0), 10),
            Reconciled::Agreed
        );
        assert_eq!(ledger.pending.len(), 1);
        let credited = UpfrontTerms {
            credited: vec![Bytes32([1; 32])],
            ..terms(20_000)
        };
        assert_eq!(
            router.reconcile(&mut ledger, &credited, 20),
            Reconciled::Agreed
        );
        assert!(ledger.pending.is_empty());
        assert_eq!(ledger.balance_msat, 20_000);
    }

    #[test]
    fn a_purchase_never_credited_blacklists_once() {
        let (mut router, mut ledger) = pair(0);
        ledger.add(purchase(1, 20_000));
        assert!(ledger.succeeded(&[1; 32], 10, 10));
        assert!(matches!(
            router.reconcile(&mut ledger, &terms(0), 10),
            Reconciled::Blacklisted(_)
        ));
        assert_eq!(
            router.reconcile(&mut ledger, &terms(0), 20),
            Reconciled::Agreed
        );
    }

    #[test]
    fn overlapping_payments_explain_themselves() {
        let (mut router, mut ledger) = pair(20_000);
        ledger.add(hop(1, 0));
        ledger.add(hop(2, 0));
        let both = UpfrontTerms {
            charges: vec![charge(1, 1_000, 0, false), charge(2, 1_000, 0, false)],
            ..terms(18_000)
        };
        assert_eq!(router.reconcile(&mut ledger, &both, 10), Reconciled::Agreed);
        assert_eq!(ledger.balance_msat, 20_000);
        // The first settles after the payer gave up on it.
        let one = UpfrontTerms {
            charges: vec![charge(1, 1_000, 500, true), charge(2, 1_000, 0, false)],
            ..terms(18_500)
        };
        assert_eq!(router.reconcile(&mut ledger, &one, 20), Reconciled::Agreed);
        assert_eq!(ledger.pending.len(), 1);
        assert_eq!(ledger.balance_msat, 19_500);
        assert!(router.balance_tweaks.is_empty());
    }

    #[test]
    fn follows_a_surplus() {
        let (mut router, mut ledger) = pair(1_000);
        assert_eq!(
            router.reconcile(&mut ledger, &terms(90_000), 0),
            Reconciled::Agreed
        );
        assert_eq!(ledger.balance_msat, 90_000);
    }

    #[test]
    fn a_hop_that_funded_nothing_charges_nothing() {
        let (mut router, mut ledger) = pair(20_000);
        ledger.add(hop(1, 0));
        assert!(ledger.unfunded(&OperationId([1; 16])));
        let charged = UpfrontTerms {
            charges: vec![charge(1, 1_000, 0, true)],
            ..terms(19_000)
        };
        assert_eq!(
            router.reconcile(&mut ledger, &charged, 10),
            Reconciled::Followed
        );
    }

    #[test]
    fn a_settled_hop_gives_back_within_the_grace() {
        let kept = UpfrontTerms {
            charges: vec![charge(1, 25_000, 0, false)],
            ..terms(75_000)
        };
        let (mut router, mut ledger) = pair(100_000);
        ledger.add(hop(1, 24_000));
        assert!(ledger.succeeded(&[1; 32], REFUND_GRACE_SECS, 0));
        assert_eq!(router.reconcile(&mut ledger, &kept, 10), Reconciled::Agreed);
        // An hour of the day it could be held: 1 of 24 sat, and 0.5 sat.
        let mut honest = ledger.clone();
        let back = UpfrontTerms {
            charges: vec![charge(1, 25_000, 23_500, true)],
            ..terms(98_500)
        };
        assert_eq!(
            router.reconcile(&mut honest, &back, REFUND_GRACE_SECS),
            Reconciled::Agreed
        );
        assert!(matches!(
            router.reconcile(&mut ledger, &kept, REFUND_GRACE_SECS),
            Reconciled::Blacklisted(_)
        ));
    }

    #[test]
    fn a_retry_does_not_mark_the_attempts_before_it() {
        let (_, mut ledger) = pair(20_000);
        ledger.add(hop(1, 0));
        assert!(!ledger.succeeded(&[1; 32], 2 * DAY, DAY));
    }

    #[test]
    fn blacklists_a_second_tweak_within_five_executed_attempts() {
        let (mut router, mut ledger) = pair(20_000);
        assert_eq!(
            router.reconcile(&mut ledger, &terms(19_000), 0),
            Reconciled::Followed
        );
        for _ in 0..5 {
            router.executed();
        }
        assert_eq!(
            router.reconcile(&mut ledger, &terms(18_000), 0),
            Reconciled::Followed
        );
        for _ in 0..4 {
            router.executed();
        }
        assert!(matches!(
            router.reconcile(&mut ledger, &terms(17_000), 0),
            Reconciled::Blacklisted(_)
        ));
        // Blacklisted again: twice as long.
        router.blacklist("again".into(), 0);
        assert_eq!(router.blacklisted_until, Some(2 * DAY));
    }

    #[test]
    fn refuels_below_half_and_never_past_a_hundredth_of_the_payment() {
        assert_eq!(refueling_msat(20_000, 1_000, 2, 10_000_000), 0);
        assert_eq!(refueling_msat(10_000, 1_000, 2, 10_000_000), 11_000);
        assert_eq!(refueling_msat(10_000, 1_000, 2, 100_000), 1_000);
        assert_eq!(refueling_msat(0, 0, 2, 100_000), 0);
    }

    #[test]
    fn blacklists_on_demerits_since_the_last_blacklisting() {
        let now = 100 * DAY;
        let mut router = RouterAssessment::new([2; 32]);
        // PREPARE failures alone never reach it within the history.
        for _ in 0..HISTORY {
            assert_eq!(router.failed_prepare(payment(now)), None);
        }
        assert_eq!(router.demerits(now), 5.0);
        // Two EXECUTE failures more: 9 demerits.
        for _ in 0..2 {
            assert_eq!(router.failed_execute(payment(now)), None);
        }
        assert!(router.failed_execute(payment(now)).is_some());
        assert!(router.blacklisted(now));
        // Once it expires, the demerits before it no longer count.
        let later = now + 2 * DAY;
        assert_eq!(router.demerits(later), 0.0);
        assert_eq!(router.failed_execute(payment(later)), None);
        assert!(!router.blacklisted(later));
    }

    #[test]
    fn prepays_more_to_trusted_and_busy_routers() {
        let now = 200 * DAY;
        let mut router = RouterAssessment::new([2; 32]);
        assert_eq!(router.prepayment_multiple(now), 2);
        // Ten successes spread over the last ten days: trusted.
        for day in 0..10 {
            router.succeeded(payment(now - day * DAY));
        }
        router.successes.reverse();
        assert_eq!(router.prepayment_multiple(now), 2);
        for day in 0..10 {
            router.successes.insert(0, payment(now - (10 + day) * DAY));
        }
        assert_eq!(router.prepayment_multiple(now), 10);
        // A recent blacklisting undoes it.
        let mut blacklisted = router.clone();
        blacklisted.blacklist("off".into(), now);
        assert_eq!(blacklisted.prepayment_multiple(now), 2);
        // An old one barely counts.
        let mut forgiven = router.clone();
        forgiven.blacklist("off".into(), now - 120 * DAY);
        assert_eq!(forgiven.prepayment_multiple(now), 10);
        // Twenty successes within the last day: busy.
        let mut busy = RouterAssessment::new([2; 32]);
        for hour in (0..20).rev() {
            busy.succeeded(payment(now - hour * 60 * 60));
        }
        assert_eq!(busy.prepayment_multiple(now), 20);
    }
}
