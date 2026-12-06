//! `<data dir>/router.redb`: the hops the router routes, next to its
//! wallet's `wallet.redb` (see [`cassis_wallet::db`]).
//!
//! A [`Hop`] is journaled once EXECUTEd and kept for good: in flight
//! while its [`HopState`] is, then settled or failed.
//!
//! An [`Account`] per payer holds the upfront credits upfront fees are
//! charged from, with the payer's last upfront payments and attempts.
//! Every [`UpfrontPayment`] credited is kept for good, so none is
//! credited twice.

pub use db_schema::*;

#[orangedb::schema]
pub mod db_schema {
    use super::v1;
    use cassis_wallet::stored::{StoredFailReason, StoredHtlc, StoredInvoiceTarget};

    /// Hops, whose stored HTLCs and targets gained the variants of new
    /// networks.
    #[migrate]
    fn hop_from_v1(old: v1::Hop) -> orangedb::Result<Hop> {
        Ok(Hop {
            operation_id: HopId(old.operation_id.0),
            owner: old.owner,
            payment_hash: old.payment_hash,
            incoming_network: old.incoming_network,
            incoming: old.incoming.into(),
            outgoing_network: old.outgoing_network,
            outgoing_amount_msat: old.outgoing_amount_msat,
            outgoing_expiry: old.outgoing_expiry,
            outgoing_target: old.outgoing_target.into(),
            outgoing: old.outgoing.map(Into::into),
            preimage: old.preimage,
            state: match old.state {
                v1::HopState::Verifying => HopState::Verifying,
                v1::HopState::Funding => HopState::Funding,
                v1::HopState::Forwarded => HopState::Forwarded,
                v1::HopState::Settled => HopState::Settled,
                v1::HopState::Failed { reason } => HopState::Failed {
                    reason: reason.into(),
                },
            },
            created_at: old.created_at,
            ended_at: old.ended_at,
        })
    }

    /// Where a hop is.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum HopState {
        /// Waiting for the incoming HTLC to verify (to confirm, say).
        /// Nothing is funded yet.
        Verifying,
        /// Funding the outgoing HTLC.
        Funding,
        /// The outgoing HTLC is funded.
        Forwarded,
        /// The incoming HTLC is claimed.
        Settled,
        /// Over without the incoming HTLC claimed.
        Failed { reason: StoredFailReason },
    }

    impl HopState {
        pub fn in_flight(&self) -> bool {
            matches!(self, Self::Verifying | Self::Funding | Self::Forwarded)
        }
    }

    /// One hop, from its EXECUTE on.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    #[index(in_flight: bool = |hop| matches!(
        hop.state,
        HopState::Verifying | HopState::Funding | HopState::Forwarded
    ))]
    pub struct Hop {
        #[id([u8; 16])]
        pub operation_id: HopId,
        /// Iroh key of the payer that prepared and executed the hop.
        pub owner: [u8; 32],
        #[index]
        pub payment_hash: [u8; 32],
        pub incoming_network: String,
        pub incoming: StoredHtlc,
        /// What the PREPARE asked to forward, and EXECUTE where to.
        pub outgoing_network: String,
        pub outgoing_amount_msat: u64,
        pub outgoing_expiry: u64,
        pub outgoing_target: StoredInvoiceTarget,
        /// The outgoing HTLC, funded in exchange for the incoming one.
        /// Known once [`HopState::Forwarded`], and already while
        /// [`HopState::Funding`] on networks that can tell it before
        /// funding (see `Network::outgoing_descriptor`).
        pub outgoing: Option<StoredHtlc>,
        /// Learned from downstream or the payer; claims the incoming
        /// HTLC.
        pub preimage: Option<[u8; 32]>,
        pub state: HopState,
        pub created_at: u64,
        /// When it settled or failed.
        pub ended_at: Option<u64>,
    }

    impl Hop {
        /// What a settled hop earned.
        pub fn fee_msat(&self) -> u64 {
            self.incoming
                .amount_msat
                .saturating_sub(self.outgoing_amount_msat)
        }
    }

    /// Upfront credits a payer bought, as its [`Account`] lists them.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Credited {
        pub payment_hash: [u8; 32],
        pub amount_msat: u64,
        pub network: String,
        pub at: u64,
    }

    /// How an attempt through the router ended, so far.
    #[embed]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AttemptOutcome {
        InFlight,
        Settled,
        Failed,
    }

    /// A hop a payer had this router EXECUTE.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Attempt {
        pub operation_id: [u8; 16],
        pub payment_hash: [u8; 32],
        pub incoming_network: String,
        pub outgoing_network: String,
        pub amount_msat: u64,
        /// The upfront fee charged for it.
        pub upfront_fee_msat: u64,
        /// The part of the fee to give back once it settles, until it
        /// is.
        pub upfront_refund_msat: u64,
        /// What the payer had PREPARE set aside for its credits, to add
        /// once it settles, until it does.
        pub upfront_refueling_msat: u64,
        pub outcome: AttemptOutcome,
        pub at: u64,
    }

    /// A payer, by the iroh key it PREPAREs from.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct Account {
        #[id([u8; 32])]
        pub payer: AccountKey,
        /// Upfront credits: bought, less the upfront fees charged.
        pub balance_msat: u64,
        /// The last 20, oldest first.
        pub upfront_payments: Vec<Credited>,
        /// The last 20, and older ones still in flight, whose fee may
        /// be given back ([`Account::refund`]); oldest first.
        pub attempts: Vec<Attempt>,
        pub created_at: u64,
    }

    /// An upfront payment credited to a payer.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct UpfrontPayment {
        #[id([u8; 32])]
        pub payment_hash: UpfrontPaymentHash,
        /// Iroh key of the payer credited.
        #[index]
        pub payer: [u8; 32],
        pub amount_msat: u64,
        pub network: String,
        pub at: u64,
    }

    impl Account {
        /// Events kept per list.
        pub const HISTORY: usize = 20;

        pub fn new(payer: [u8; 32], now: u64) -> Self {
            Self {
                payer: AccountKey(payer),
                balance_msat: 0,
                upfront_payments: Vec::new(),
                attempts: Vec::new(),
                created_at: now,
            }
        }

        pub fn credit(&mut self, credited: Credited) {
            self.balance_msat = self.balance_msat.saturating_add(credited.amount_msat);
            push(&mut self.upfront_payments, credited);
        }

        /// Charge `attempt` its upfront fee, if the credits cover it.
        pub fn charge(&mut self, attempt: Attempt) -> Result<(), String> {
            self.balance_msat = self
                .balance_msat
                .checked_sub(attempt.upfront_fee_msat)
                .ok_or_else(|| {
                    format!(
                        "{} msat of upfront credits do not cover the {} msat fee",
                        self.balance_msat, attempt.upfront_fee_msat
                    )
                })?;
            self.attempts.push(attempt);
            self.trim_attempts();
            Ok(())
        }

        /// Record how the attempt of `operation_id` ended, if still
        /// listed.
        pub fn ended(&mut self, operation_id: [u8; 16], outcome: AttemptOutcome) {
            if let Some(attempt) = self
                .attempts
                .iter_mut()
                .find(|attempt| attempt.operation_id == operation_id)
            {
                attempt.outcome = outcome;
            }
            self.trim_attempts();
        }

        /// Give the attempt of `operation_id` its upfront fee back: it
        /// failed before funding an outgoing HTLC. Its fee is then 0.
        pub fn refund(&mut self, operation_id: [u8; 16]) {
            if let Some(attempt) = self
                .attempts
                .iter_mut()
                .find(|attempt| attempt.operation_id == operation_id)
            {
                self.balance_msat = self.balance_msat.saturating_add(attempt.upfront_fee_msat);
                attempt.upfront_fee_msat = 0;
                attempt.upfront_refund_msat = 0;
                attempt.upfront_refueling_msat = 0;
            }
        }

        /// Give the attempt of `operation_id` the refund part of its
        /// upfront fee back, and add its refueling: it learned the
        /// preimage, so it settles.
        pub fn settling(&mut self, operation_id: [u8; 16]) {
            if let Some(attempt) = self
                .attempts
                .iter_mut()
                .find(|attempt| attempt.operation_id == operation_id)
            {
                self.balance_msat = self
                    .balance_msat
                    .saturating_add(attempt.upfront_refund_msat)
                    .saturating_add(attempt.upfront_refueling_msat);
                attempt.upfront_fee_msat -= attempt.upfront_refund_msat;
                attempt.upfront_refund_msat = 0;
                attempt.upfront_refueling_msat = 0;
            }
        }

        /// Drop the oldest ended attempts past [`Account::HISTORY`].
        fn trim_attempts(&mut self) {
            let mut excess = self.attempts.len().saturating_sub(Self::HISTORY);
            self.attempts.retain(|attempt| {
                let drop = excess > 0 && attempt.outcome != AttemptOutcome::InFlight;
                excess -= drop as usize;
                !drop
            });
        }
    }

    fn push<T>(events: &mut Vec<T>, event: T) {
        events.push(event);
        if events.len() > Account::HISTORY {
            events.drain(..events.len() - Account::HISTORY);
        }
    }
}

/// The schema before Citrea, WBTC on Starknet and WBTC on Solana, whose
/// stored HTLCs and targets [`db_schema`] migrates from. Frozen: only
/// what decides how rows are stored, and the indexes orangedb needs.
#[orangedb::schema]
pub mod v1 {
    use cassis_wallet::stored::v1::{StoredFailReason, StoredHtlc, StoredInvoiceTarget};

    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum HopState {
        Verifying,
        Funding,
        Forwarded,
        Settled,
        Failed { reason: StoredFailReason },
    }

    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct Hop {
        #[id([u8; 16])]
        pub operation_id: HopId,
        pub owner: [u8; 32],
        #[index]
        pub payment_hash: [u8; 32],
        pub incoming_network: String,
        pub incoming: StoredHtlc,
        pub outgoing_network: String,
        pub outgoing_amount_msat: u64,
        pub outgoing_expiry: u64,
        pub outgoing_target: StoredInvoiceTarget,
        pub outgoing: Option<StoredHtlc>,
        pub preimage: Option<[u8; 32]>,
        pub state: HopState,
        pub created_at: u64,
        pub ended_at: Option<u64>,
    }
}
