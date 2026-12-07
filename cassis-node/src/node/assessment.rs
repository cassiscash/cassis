//! What a payer makes of a router from its [`RouterAssessment`]: whether
//! to believe the upfront credits it reports, when to blacklist it, and
//! how many upfront fees' worth of credits to buy from it at once.
//!
//! **Credits.** The payer expects what it bought, less one upfront fee
//! per hop the router EXECUTEd and may have funded an outgoing HTLC for
//! (see [`FailReason::keeps_upfront_fee`](cassis_core::protocol::FailReason::keeps_upfront_fee)),
//! plus the failure fee of every hop that settled
//! ([`UpfrontTerms::failure_fee_msat`](cassis_core::protocol::UpfrontTerms::failure_fee_msat))
//! and the upfront refueling it was paid
//! ([`Prepare::upfront_refueling_msat`](cassis_core::protocol::Prepare::upfront_refueling_msat)).
//! The router gives that back once it learns the preimage: the payer
//! takes any of it the credits reported show, and expects all of it
//! [`REFUND_GRACE_SECS`] after the payment succeeded. A router reporting other credits within
//! one upfront fee of that (a DISCARD or an EXECUTE answer lost on the
//! way, say) is taken at its word, and the tweak recorded; further off,
//! or tweaked again within [`TWEAK_MIN_ATTEMPTS`] executed attempts, it
//! is blacklisted.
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
//! router, MIN_UPFRONT_PAYMENT_MSAT)`. The multiple is
//! [`BASE_PREPAYMENT_MULTIPLE`], doubled for a trusted router and doubled
//! again for one that is also busy (see
//! [`RouterAssessment::prepayment_multiple`]). Trust weighs the
//! decayed successes against all the demerits, blacklistings included
//! ([`BLACKLISTING_DEMERITS`]).

use crate::db::{
    BalanceTweak, Blacklisting, OwedRefund, RoutedPayment, RouterAssessment, RouterKey,
    UpfrontAccount, UpfrontPaymentRecord,
};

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
pub const BASE_PREPAYMENT_MULTIPLE: u64 = 5;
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
    /// Within one upfront fee: the router's figure is taken.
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
            accounts: Vec::new(),
            owed_refunds: Vec::new(),
            balance_tweaks: Vec::new(),
            blacklisted_until: None,
            blacklistings: Vec::new(),
            executed_attempts: 0,
        }
    }

    pub fn blacklisted(&self, now: u64) -> bool {
        self.blacklisted_until.is_some_and(|until| until > now)
    }

    /// The credits `payer` expects to hold, unless it never asked.
    pub fn expected_credits(&self, payer: &[u8; 32]) -> Option<u64> {
        self.accounts
            .iter()
            .find(|account| account.payer == *payer)
            .map(|account| account.expected_msat)
    }

    fn set_expected_credits(&mut self, payer: &[u8; 32], expected_msat: u64) {
        match self.accounts.iter_mut().find(|a| a.payer == *payer) {
            Some(account) => account.expected_msat = expected_msat,
            None => self.accounts.push(UpfrontAccount {
                payer: *payer,
                expected_msat,
            }),
        }
    }

    /// Compare the credits the router `reported` holding for `payer`
    /// with those expected, for a hop charging `upfront_fee_msat`.
    pub fn reconcile(
        &mut self,
        payer: &[u8; 32],
        reported: u64,
        upfront_fee_msat: u64,
        now: u64,
    ) -> Reconciled {
        let Some(expected) = self.expected_credits(payer) else {
            self.owed_refunds.retain(|owed| owed.payer != *payer);
            self.set_expected_credits(payer, reported);
            return Reconciled::Agreed;
        };
        let expected = expected.saturating_add(self.given_back(payer, reported, expected, now));
        self.set_expected_credits(payer, expected);
        if reported == expected {
            return Reconciled::Agreed;
        }
        if reported.abs_diff(expected) > upfront_fee_msat {
            return self.blacklist(
                format!("reported {reported} msat of credits, {expected} msat expected"),
                now,
            );
        }
        let previous = self
            .balance_tweaks
            .iter()
            .rev()
            .find(|tweak| tweak.payer == *payer)
            .map(|tweak| tweak.executed_attempts);
        push(
            &mut self.balance_tweaks,
            BalanceTweak {
                payer: *payer,
                expected_msat: expected,
                reported_msat: reported,
                executed_attempts: self.executed_attempts,
                at: now,
            },
        );
        self.set_expected_credits(payer, reported);
        match previous {
            Some(previous) if self.executed_attempts - previous < TWEAK_MIN_ATTEMPTS => self
                .blacklist(
                    format!(
                        "credits off twice within {TWEAK_MIN_ATTEMPTS} executed attempts: \
                         {reported} msat reported, {expected} msat expected"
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

    /// How much of the refunds owed to `payer` to count as given back,
    /// for credits `reported` against `expected`: what they show, but
    /// at least those past [`REFUND_GRACE_SECS`]. Those counted are no
    /// longer owed, the oldest first.
    fn given_back(&mut self, payer: &[u8; 32], reported: u64, expected: u64, now: u64) -> u64 {
        let owed = |due: bool| -> u64 {
            self.owed_refunds
                .iter()
                .filter(|owed| owed.payer == *payer)
                .filter(|owed| !due || owed.at.saturating_add(REFUND_GRACE_SECS) <= now)
                .map(|owed| owed.amount_msat)
                .fold(0, u64::saturating_add)
        };
        let given = reported
            .saturating_sub(expected)
            .clamp(owed(true), owed(false));
        let mut left = given;
        self.owed_refunds.retain_mut(|owed| {
            if owed.payer != *payer || left == 0 {
                return true;
            }
            let taken = owed.amount_msat.min(left);
            left -= taken;
            owed.amount_msat -= taken;
            owed.amount_msat > 0
        });
        given
    }

    /// A hop through the router for `payer` settled: it owes the credits
    /// `credited_msat` back, the failure fee of its upfront fees and
    /// the upfront refueling it was paid.
    pub fn settled(&mut self, payer: &[u8; 32], credited_msat: u64, now: u64) {
        if credited_msat > 0 {
            self.owed_refunds.push(OwedRefund {
                payer: *payer,
                amount_msat: credited_msat,
                at: now,
            });
        }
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

    /// `payer` bought `amount_msat` of credits.
    pub fn bought(&mut self, payer: &[u8; 32], record: UpfrontPaymentRecord) {
        let expected = self.expected_credits(payer).unwrap_or(0);
        self.set_expected_credits(payer, expected.saturating_add(record.amount_msat));
        push(&mut self.upfront_payments, record);
    }

    /// The router EXECUTEd a hop for `payer`, charging `upfront_fee_msat`.
    pub fn executed(&mut self, payer: &[u8; 32], upfront_fee_msat: u64) {
        self.executed_attempts += 1;
        if upfront_fee_msat > 0 {
            let expected = self.expected_credits(payer).unwrap_or(0);
            self.set_expected_credits(payer, expected.saturating_sub(upfront_fee_msat));
        }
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
    /// [`BASE_PREPAYMENT_MULTIPLE`] (5), 10 for a trusted router, 20 for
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
            (true, true) => 4 * BASE_PREPAYMENT_MULTIPLE,
            (true, false) => 2 * BASE_PREPAYMENT_MULTIPLE,
            (false, _) => BASE_PREPAYMENT_MULTIPLE,
        }
    }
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

    fn bought(router: &mut RouterAssessment, amount_msat: u64) {
        router.bought(
            &PAYER,
            UpfrontPaymentRecord {
                payment_hash: [0; 32],
                amount_msat,
                network: "cashu::a".into(),
                at: 0,
            },
        );
    }

    #[test]
    fn pays_five_times_the_route_s_highest_upfront_fee_or_20_sat() {
        assert_eq!(upfront_payment_msat(5, 1_000), 20_000);
        assert_eq!(upfront_payment_msat(5, 5_000), 25_000);
        assert_eq!(upfront_payment_msat(5, 50_000), 250_000);
    }

    #[test]
    fn follows_the_router_within_one_upfront_fee_and_blacklists_beyond() {
        let mut router = RouterAssessment::new([2; 32]);
        assert_eq!(router.reconcile(&PAYER, 0, 1_000, 0), Reconciled::Agreed);
        bought(&mut router, 20_000);
        router.executed(&PAYER, 1_000);
        assert_eq!(router.expected_credits(&PAYER), Some(19_000));
        // An EXECUTE we did not hear back from.
        assert_eq!(
            router.reconcile(&PAYER, 18_000, 1_000, 10),
            Reconciled::Followed
        );
        assert_eq!(router.expected_credits(&PAYER), Some(18_000));
        assert!(!router.blacklisted(10));
        assert!(matches!(
            router.reconcile(&PAYER, 16_000, 1_000, 20),
            Reconciled::Blacklisted(_)
        ));
        assert!(router.blacklisted(20));
        assert!(!router.blacklisted(20 + DAY));
    }

    #[test]
    fn expects_the_refund_part_back_after_a_settled_hop() {
        let mut router = RouterAssessment::new([2; 32]);
        assert_eq!(router.reconcile(&PAYER, 0, 2_000, 0), Reconciled::Agreed);
        bought(&mut router, 20_000);
        // Two hops charged 2 sat each, of which 1 sat pays for a refund.
        router.executed(&PAYER, 2_000);
        router.executed(&PAYER, 2_000);
        router.settled(&PAYER, 1_000, 100);
        router.settled(&PAYER, 1_000, 200);
        // Not given back yet, within the grace: as expected.
        assert_eq!(
            router.reconcile(&PAYER, 16_000, 2_000, 300),
            Reconciled::Agreed
        );
        // One given back: taken, the other still owed.
        assert_eq!(
            router.reconcile(&PAYER, 17_000, 2_000, 400),
            Reconciled::Agreed
        );
        assert_eq!(router.expected_credits(&PAYER), Some(17_000));
        assert_eq!(router.owed_refunds.len(), 1);
        // The other one past the grace and still not given back: off.
        assert_eq!(
            router.reconcile(&PAYER, 17_000, 2_000, 200 + REFUND_GRACE_SECS),
            Reconciled::Followed
        );
        assert!(router.owed_refunds.is_empty());
    }

    #[test]
    fn blacklists_a_second_tweak_within_five_executed_attempts() {
        let mut router = RouterAssessment::new([2; 32]);
        bought(&mut router, 20_000);
        assert_eq!(
            router.reconcile(&PAYER, 19_000, 1_000, 0),
            Reconciled::Followed
        );
        for _ in 0..5 {
            router.executed(&PAYER, 1_000);
        }
        assert_eq!(
            router.reconcile(&PAYER, 13_000, 1_000, 0),
            Reconciled::Followed
        );
        for _ in 0..4 {
            router.executed(&PAYER, 1_000);
        }
        assert!(matches!(
            router.reconcile(&PAYER, 10_000, 1_000, 0),
            Reconciled::Blacklisted(_)
        ));
        // Blacklisted again: twice as long.
        router.blacklist("again".into(), 0);
        assert_eq!(router.blacklisted_until, Some(2 * DAY));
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
        assert_eq!(router.prepayment_multiple(now), 5);
        // Ten successes spread over the last ten days: trusted.
        for day in 0..10 {
            router.succeeded(payment(now - day * DAY));
        }
        router.successes.reverse();
        assert_eq!(router.prepayment_multiple(now), 5);
        for day in 0..10 {
            router.successes.insert(0, payment(now - (10 + day) * DAY));
        }
        assert_eq!(router.prepayment_multiple(now), 10);
        // A recent blacklisting undoes it.
        let mut blacklisted = router.clone();
        blacklisted.blacklist("off".into(), now);
        assert_eq!(blacklisted.prepayment_multiple(now), 5);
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
