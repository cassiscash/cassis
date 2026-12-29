//! `<home>/wallet.redb`: what a wallet keeps of its payments.
//!
//! * [`Invoice`]s it issued, direct or delegated to a gateway and a
//!   preimage server group, until settled or expired.
//! * [`Transaction`]s: money that moved in or out, by payment hash.
//! * [`PendingPayment`]s: HTLCs it funded that are neither claimed nor
//!   refunded yet.
//! * [`FullDelegation`]s: the gateways it lets issue invoices in its
//!   name, whose preimage servers it asks for payments to claim, with
//!   the links to configure them.
//! * [`RouterAssessment`]s: how each router it paid through behaved,
//!   and whether it is blacklisted.
//! * [`UpfrontLedger`]s: the upfront credits it holds with each router.

pub use db_schema::*;

/// The assessments as they were while they held the expected credits.
#[orangedb::schema]
mod db_schema_v1 {
    use super::db_schema::{BalanceTweak, Blacklisting, RoutedPayment, UpfrontPaymentRecord};

    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UpfrontAccount {
        pub payer: [u8; 32],
        pub expected_msat: u64,
    }

    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct OwedRefund {
        pub payer: [u8; 32],
        pub amount_msat: u64,
        pub at: u64,
    }

    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct RouterAssessment {
        #[id([u8; 32])]
        pub router: RouterKey,
        pub successes: Vec<RoutedPayment>,
        pub prepare_failures: Vec<RoutedPayment>,
        pub execute_failures: Vec<RoutedPayment>,
        pub upfront_payments: Vec<UpfrontPaymentRecord>,
        pub accounts: Vec<UpfrontAccount>,
        pub owed_refunds: Vec<OwedRefund>,
        pub balance_tweaks: Vec<BalanceTweak>,
        pub blacklisted_until: Option<u64>,
        pub blacklistings: Vec<Blacklisting>,
        pub executed_attempts: u64,
    }
}

#[orangedb::schema]
pub mod db_schema {
    use super::db_schema_v1 as v1;
    use crate::stored::{
        StoredHtlc, StoredInvoiceNetwork, StoredPayeeGatewayReceiveAuthorization, StoredPeerAddr,
    };

    /// Whether an invoice may still be paid.
    #[embed]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum InvoiceState {
        /// Live, waiting for its payment.
        Waiting,
        Settled,
        Expired,
    }

    /// The gateway an invoice is paid to in this wallet's place, and the
    /// preimage server group that holds its preimage and logs the HTLC
    /// the gateway pays this wallet on with.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Delegation {
        /// Iroh key.
        pub gateway: [u8; 32],
        pub gateway_relay: Option<String>,
        /// Every server of the group, in the authorization's order.
        pub preimage_servers: Vec<StoredPeerAddr>,
        pub authorization: StoredPayeeGatewayReceiveAuthorization,
    }

    /// An invoice this wallet issued.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    #[index(to_check_on_preimage_servers: u8 = |r| r.to_check_on_preimage_servers().then_some(1))]
    #[index(waiting_until: u64 = |r| (r.state == InvoiceState::Waiting).then(|| r.expires_after()))]
    pub struct Invoice {
        #[id([u8; 32])]
        pub payment_hash: InvoiceHash,
        pub amount_msat: u64,
        pub expires_at: u64,
        pub networks: Vec<StoredInvoiceNetwork>,
        pub description: Option<String>,
        pub metadata: Option<Vec<u8>>,
        /// Known for a direct invoice; a delegated one's is with its
        /// preimage servers.
        pub preimage: Option<[u8; 32]>,
        pub delegation: Option<Delegation>,
        pub state: InvoiceState,
        pub created_at: u64,
        pub settled_at: Option<u64>,
    }

    impl Invoice {
        /// Whether to ask this invoice's preimage servers for its
        /// payment: a delegated invoice still waiting for it.
        pub fn to_check_on_preimage_servers(&self) -> bool {
            self.delegation.is_some() && self.state == InvoiceState::Waiting
        }

        /// When a waiting invoice expires: at its expiry, or for a
        /// delegated one, once the HTLC a gateway paid it on with before
        /// then may have been refunded, so its payment is looked for
        /// until it cannot be claimed anymore.
        pub fn expires_after(&self) -> u64 {
            match &self.delegation {
                Some(delegation) => self
                    .expires_at
                    .saturating_add(delegation.authorization.min_final_timeout_secs),
                None => self.expires_at,
            }
        }
    }

    /// Which way money moved.
    #[embed]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Direction {
        Incoming,
        Outgoing,
    }

    impl Direction {
        /// As an index key.
        pub fn key(self) -> u8 {
            match self {
                Direction::Incoming => 0,
                Direction::Outgoing => 1,
            }
        }
    }

    /// Money that moved: an HTLC this wallet claimed, or one it funded
    /// that was claimed. One per payment hash: a second one for the
    /// same hash is refused, as something went wrong.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    #[index(direction: u8 = |r| r.direction.key())]
    pub struct Transaction {
        #[id([u8; 32])]
        pub payment_hash: TransactionHash,
        pub direction: Direction,
        pub amount_msat: u64,
        pub network: String,
        /// The proof of payment.
        pub preimage: [u8; 32],
        #[index]
        pub at: u64,
    }

    /// An HTLC this wallet funded to pay an invoice, until it is claimed
    /// (it becomes a [`Transaction`]) or refunded.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct PendingPayment {
        #[id([u8; 32])]
        pub payment_hash: PendingPaymentHash,
        pub network: String,
        pub htlc: StoredHtlc,
        pub created_at: u64,
    }

    /// What a [`DelegationLink`] configures.
    #[embed]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum DelegationLinkKind {
        /// The gateway, as the app that picked it handed it over.
        Gateway,
        /// The preimage server group, as the app that picked it handed
        /// it over.
        PreimageServers,
        /// The gateway's own management link for this wallet, from its
        /// answer to the authorization.
        Management,
        /// Where payers pay this wallet through the gateway, from the
        /// same answer. To hand out, unlike the others.
        #[appended]
        Portal,
    }

    /// A link to configure a party of a delegation further: an `http:`
    /// or `https:` URL, carrying its own authorization token, for the
    /// user to open, or a `cop:` or `hyperb:` one the wallet opens.
    /// Whoever holds it may change the party's settings, never where the
    /// payments go.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DelegationLink {
        pub kind: DelegationLinkKind,
        pub url: String,
    }

    /// A gateway this wallet lets issue invoices in its name while it is
    /// offline, under a standing authorization. The preimage servers of
    /// every one are asked for new payments to claim.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct FullDelegation {
        /// [`PayeeGatewayReceiveAuthorization::id`](cassis_core::offline::PayeeGatewayReceiveAuthorization::id).
        #[id([u8; 32])]
        pub authorization_id: FullDelegationId,
        /// Iroh key.
        pub gateway: [u8; 32],
        pub gateway_relay: Option<String>,
        /// Every server of the group, in the authorization's order.
        pub preimage_servers: Vec<StoredPeerAddr>,
        pub authorization: StoredPayeeGatewayReceiveAuthorization,
        /// Where to configure the gateway and the preimage servers.
        pub links: Vec<DelegationLink>,
        pub created_at: u64,
    }

    /// One hop a router was asked for, as this wallet saw it.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct RoutedPayment {
        pub payment_hash: [u8; 32],
        /// What the router was to receive, and to forward.
        pub amount_msat: u64,
        pub outgoing_amount_msat: u64,
        pub incoming_network: String,
        pub outgoing_network: String,
        /// Why it failed; `None` for a success.
        pub error: Option<String>,
        pub at: u64,
    }

    /// Credits this wallet bought from a router.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UpfrontPaymentRecord {
        pub payment_hash: [u8; 32],
        pub amount_msat: u64,
        /// Where it was paid from.
        pub network: String,
        pub at: u64,
    }

    /// What a payment does to the credits held with a router.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum UpfrontEvent {
        /// Credits bought.
        Purchase { amount_msat: u64 },
        /// A hop EXECUTEd, and the most it charges.
        Hop {
            operation_id: [u8; 16],
            always_outgoing_fee_msat: u64,
            failure_fee_msat: u64,
            hold_fee_msat: u64,
            refueling_msat: u64,
        },
    }

    /// An [`UpfrontEvent`] whose effect on the credits is not final, as
    /// far as this wallet knows.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UpfrontEntry {
        pub payment_hash: [u8; 32],
        pub event: UpfrontEvent,
        /// Journaled then, before the router was asked.
        pub at: u64,
        /// The router cannot act on it for the first time after this.
        pub until: u64,
        /// By when the router must have credited it, once its payment
        /// succeeded.
        pub due_at: Option<u64>,
        /// The router said it funded nothing, so it charges nothing.
        pub unfunded: bool,
    }

    /// The upfront credits held with a router, by the iroh key this
    /// wallet talks to it from, which is another for every router.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct UpfrontLedger {
        #[id([u8; 32])]
        pub payer: UpfrontLedgerKey,
        /// The credits last reported, less what `pending` had changed.
        pub balance_msat: u64,
        pub pending: Vec<UpfrontEntry>,
        /// Counts the changes, to tell reports asked for before one.
        pub revision: u64,
    }

    /// A time the router reported other credits than expected, within
    /// one upfront fee, and the wallet took its word for it.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct BalanceTweak {
        /// Iroh key.
        pub payer: [u8; 32],
        pub expected_msat: u64,
        pub reported_msat: u64,
        /// [`RouterAssessment::executed_attempts`] at the time.
        pub executed_attempts: u64,
        pub at: u64,
    }

    /// A time the wallet stopped routing through the router.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Blacklisting {
        pub reason: String,
        pub at: u64,
        pub until: u64,
    }

    /// How a router this wallet paid through behaved, by its node key.
    /// Every list keeps the last 20 events, oldest first.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct RouterAssessment {
        /// Node key (x-only), as it announces its routes.
        #[id([u8; 32])]
        pub router: RouterKey,
        pub successes: Vec<RoutedPayment>,
        /// It refused PREPARE, or did not answer it.
        pub prepare_failures: Vec<RoutedPayment>,
        /// It failed to forward once EXECUTEd.
        pub execute_failures: Vec<RoutedPayment>,
        pub upfront_payments: Vec<UpfrontPaymentRecord>,
        pub balance_tweaks: Vec<BalanceTweak>,
        /// Left out of routes until then.
        pub blacklisted_until: Option<u64>,
        pub blacklistings: Vec<Blacklisting>,
        /// Attempts that EXECUTEd the router, ever.
        pub executed_attempts: u64,
    }

    /// Drops the expected credits, asked again from each router, and the
    /// blacklistings over them, which honest routers got too.
    #[migrate]
    fn router_assessment_from_v1(old: v1::RouterAssessment) -> orangedb::Result<RouterAssessment> {
        let over_credits = |b: &Blacklisting| {
            b.reason.starts_with("reported ") || b.reason.starts_with("credits off ")
        };
        let lifted = old.blacklistings.last().is_some_and(over_credits);
        Ok(RouterAssessment {
            router: RouterKey(old.router.0),
            successes: old.successes,
            prepare_failures: old.prepare_failures,
            execute_failures: old.execute_failures,
            upfront_payments: old.upfront_payments,
            balance_tweaks: Vec::new(),
            blacklisted_until: old.blacklisted_until.filter(|_| !lifted),
            blacklistings: old
                .blacklistings
                .into_iter()
                .filter(|b| !over_credits(b))
                .collect(),
            executed_attempts: old.executed_attempts,
        })
    }
}
