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
//!   the upfront credits it expects to hold there, and whether it is
//!   blacklisted.

pub use db_schema::*;

#[orangedb::schema]
pub mod db_schema {
    use super::v2;
    use crate::stored::{
        StoredHtlc, StoredInvoiceNetwork, StoredPayeeGatewayReceiveAuthorization, StoredPeerAddr,
    };

    // Rows whose authorizations named a single preimage server, which
    // becomes a group of one.

    #[migrate]
    fn invoice_from_v2(old: v2::Invoice) -> orangedb::Result<Invoice> {
        Ok(Invoice {
            payment_hash: InvoiceHash(old.payment_hash.0),
            amount_msat: old.amount_msat,
            expires_at: old.expires_at,
            networks: old.networks,
            description: old.description,
            metadata: old.metadata,
            preimage: old.preimage,
            delegation: old.delegation.map(|delegation| Delegation {
                gateway: delegation.gateway,
                gateway_relay: delegation.gateway_relay,
                preimage_servers: vec![StoredPeerAddr {
                    id: delegation.preimage_server,
                    relay: delegation.preimage_server_relay,
                }],
                authorization: delegation.authorization.into(),
            }),
            state: match old.state {
                v2::InvoiceState::Waiting => InvoiceState::Waiting,
                v2::InvoiceState::Settled => InvoiceState::Settled,
                v2::InvoiceState::Expired => InvoiceState::Expired,
            },
            created_at: old.created_at,
            settled_at: old.settled_at,
        })
    }

    #[migrate]
    fn full_delegation_from_v2(old: v2::FullDelegation) -> orangedb::Result<FullDelegation> {
        Ok(FullDelegation {
            authorization_id: FullDelegationId(old.authorization_id.0),
            gateway: old.gateway,
            gateway_relay: old.gateway_relay,
            preimage_servers: vec![StoredPeerAddr {
                id: old.preimage_server,
                relay: old.preimage_server_relay,
            }],
            authorization: old.authorization.into(),
            links: Vec::new(),
            created_at: old.created_at,
        })
    }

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

    /// The credits this wallet expects to hold with a router under one
    /// of its endpoint keys: routers keep them by the key that PREPAREs.
    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UpfrontAccount {
        /// Iroh key.
        pub payer: [u8; 32],
        pub expected_msat: u64,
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
        pub accounts: Vec<UpfrontAccount>,
        pub balance_tweaks: Vec<BalanceTweak>,
        /// Left out of routes until then.
        pub blacklisted_until: Option<u64>,
        pub blacklistings: Vec<Blacklisting>,
        /// Attempts that EXECUTEd the router, ever.
        pub executed_attempts: u64,
    }
}

/// The schema before preimage server groups, whose delegations named a
/// single preimage server, which [`db_schema`] migrates from. Frozen:
/// only what decides how rows are stored, without the indexes of the
/// entities that changed since.
#[orangedb::schema]
pub mod v2 {
    use super::v1;
    use crate::stored::v2::StoredPayeeGatewayReceiveAuthorization;
    use crate::stored::{StoredHtlc, StoredInvoiceNetwork};

    #[migrate]
    fn invoice_from_v1(old: v1::Invoice) -> orangedb::Result<Invoice> {
        Ok(Invoice {
            payment_hash: InvoiceHash(old.payment_hash.0),
            amount_msat: old.amount_msat,
            expires_at: old.expires_at,
            networks: old.networks.into_iter().map(Into::into).collect(),
            description: old.description,
            metadata: old.metadata,
            preimage: old.preimage,
            delegation: old.delegation.map(|delegation| Delegation {
                gateway: delegation.gateway,
                gateway_relay: delegation.gateway_relay,
                preimage_server: delegation.preimage_server,
                preimage_server_relay: delegation.preimage_server_relay,
                authorization: delegation.authorization.into(),
            }),
            state: match old.state {
                v1::InvoiceState::Waiting => InvoiceState::Waiting,
                v1::InvoiceState::Settled => InvoiceState::Settled,
                v1::InvoiceState::Expired => InvoiceState::Expired,
            },
            created_at: old.created_at,
            settled_at: old.settled_at,
        })
    }

    #[migrate]
    fn pending_payment_from_v1(old: v1::PendingPayment) -> orangedb::Result<PendingPayment> {
        Ok(PendingPayment {
            payment_hash: PendingPaymentHash(old.payment_hash.0),
            network: old.network,
            htlc: old.htlc.into(),
            created_at: old.created_at,
        })
    }

    #[migrate]
    fn full_delegation_from_v1(old: v1::FullDelegation) -> orangedb::Result<FullDelegation> {
        Ok(FullDelegation {
            authorization_id: FullDelegationId(old.authorization_id.0),
            gateway: old.gateway,
            gateway_relay: old.gateway_relay,
            preimage_server: old.preimage_server,
            preimage_server_relay: old.preimage_server_relay,
            authorization: old.authorization.into(),
            created_at: old.created_at,
        })
    }

    #[embed]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum InvoiceState {
        Waiting,
        Settled,
        Expired,
    }

    #[embed]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Direction {
        Incoming,
        Outgoing,
    }

    impl Direction {
        pub fn key(self) -> u8 {
            match self {
                Direction::Incoming => 0,
                Direction::Outgoing => 1,
            }
        }
    }

    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Delegation {
        pub gateway: [u8; 32],
        pub gateway_relay: Option<String>,
        pub preimage_server: [u8; 32],
        pub preimage_server_relay: Option<String>,
        pub authorization: StoredPayeeGatewayReceiveAuthorization,
    }

    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct Invoice {
        #[id([u8; 32])]
        pub payment_hash: InvoiceHash,
        pub amount_msat: u64,
        pub expires_at: u64,
        pub networks: Vec<StoredInvoiceNetwork>,
        pub description: Option<String>,
        pub metadata: Option<Vec<u8>>,
        pub preimage: Option<[u8; 32]>,
        pub delegation: Option<Delegation>,
        pub state: InvoiceState,
        pub created_at: u64,
        pub settled_at: Option<u64>,
    }

    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    #[index(direction: u8 = |r| r.direction.key())]
    pub struct Transaction {
        #[id([u8; 32])]
        pub payment_hash: TransactionHash,
        pub direction: Direction,
        pub amount_msat: u64,
        pub network: String,
        pub preimage: [u8; 32],
        #[index]
        pub at: u64,
    }

    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct PendingPayment {
        #[id([u8; 32])]
        pub payment_hash: PendingPaymentHash,
        pub network: String,
        pub htlc: StoredHtlc,
        pub created_at: u64,
    }

    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct FullDelegation {
        #[id([u8; 32])]
        pub authorization_id: FullDelegationId,
        pub gateway: [u8; 32],
        pub gateway_relay: Option<String>,
        pub preimage_server: [u8; 32],
        pub preimage_server_relay: Option<String>,
        pub authorization: StoredPayeeGatewayReceiveAuthorization,
        pub created_at: u64,
    }
}

/// The schema before Citrea, WBTC on Starknet and WBTC on Solana, whose
/// stored HTLCs and targets [`v2`] migrates from. Frozen: only
/// what decides how rows are stored, without indexes.
#[orangedb::schema]
pub mod v1 {
    use crate::stored::v1::{
        StoredHtlc, StoredInvoiceNetwork, StoredPayeeGatewayReceiveAuthorization,
    };

    #[embed]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum InvoiceState {
        Waiting,
        Settled,
        Expired,
    }

    #[embed]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Direction {
        Incoming,
        Outgoing,
    }

    impl Direction {
        pub fn key(self) -> u8 {
            match self {
                Direction::Incoming => 0,
                Direction::Outgoing => 1,
            }
        }
    }

    #[embed]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Delegation {
        pub gateway: [u8; 32],
        pub gateway_relay: Option<String>,
        pub preimage_server: [u8; 32],
        pub preimage_server_relay: Option<String>,
        pub authorization: StoredPayeeGatewayReceiveAuthorization,
    }

    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct Invoice {
        #[id([u8; 32])]
        pub payment_hash: InvoiceHash,
        pub amount_msat: u64,
        pub expires_at: u64,
        pub networks: Vec<StoredInvoiceNetwork>,
        pub description: Option<String>,
        pub metadata: Option<Vec<u8>>,
        pub preimage: Option<[u8; 32]>,
        pub delegation: Option<Delegation>,
        pub state: InvoiceState,
        pub created_at: u64,
        pub settled_at: Option<u64>,
    }

    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    #[index(direction: u8 = |r| r.direction.key())]
    pub struct Transaction {
        #[id([u8; 32])]
        pub payment_hash: TransactionHash,
        pub direction: Direction,
        pub amount_msat: u64,
        pub network: String,
        pub preimage: [u8; 32],
        #[index]
        pub at: u64,
    }

    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct PendingPayment {
        #[id([u8; 32])]
        pub payment_hash: PendingPaymentHash,
        pub network: String,
        pub htlc: StoredHtlc,
        pub created_at: u64,
    }

    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct FullDelegation {
        #[id([u8; 32])]
        pub authorization_id: FullDelegationId,
        pub gateway: [u8; 32],
        pub gateway_relay: Option<String>,
        pub preimage_server: [u8; 32],
        pub preimage_server_relay: Option<String>,
        pub authorization: StoredPayeeGatewayReceiveAuthorization,
        pub created_at: u64,
    }
}
