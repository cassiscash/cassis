//! `<dir>/gateway.redb`: what a gateway keeps.
//!
//! * [`HandledDelegation`]s: the standing authorizations payees gave it,
//!   under which it issues invoices in their name.
//! * [`HandledProfile`]s: what its portal shows of payees.
//! * [`PayeeHtlc`]s: the HTLCs it paid payees on with, each presented to
//!   the payee's preimage servers, with the payer's HTLC it claims once
//!   the preimage is released.
//!
//! It keeps no invoice: an invoice it issued carries its terms sealed
//! in its metadata, signed by the gateway (see
//! [`GatewayMetadata`](cassis_core::offline::GatewayMetadata)), which
//! payers hand back with PREPARE and COMMIT.

pub use db_schema::*;

#[orangedb::schema]
pub mod db_schema {
    use cassis_core::network::NetworkId;
    use cassis_node::stored::{StoredHtlc, StoredPayeeGatewayReceiveAuthorization, StoredPeerAddr};

    /// A standing authorization a payee gave this gateway.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct HandledDelegation {
        /// [`PayeeGatewayReceiveAuthorization::id`](cassis_core::offline::PayeeGatewayReceiveAuthorization::id).
        #[id([u8; 32])]
        pub authorization_id: HandledDelegationId,
        /// The payee's iroh key.
        #[index]
        pub payee: [u8; 32],
        pub authorization: StoredPayeeGatewayReceiveAuthorization,
        /// Where the payee said its preimage servers are.
        pub preimage_server_addrs: Vec<StoredPeerAddr>,
        pub registered_at: u64,
    }

    /// How a payee asked to be shown.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    pub struct HandledProfile {
        /// The payee's iroh key.
        #[id([u8; 32])]
        pub payee: HandledProfileId,
        pub name: Option<String>,
        pub image: Option<String>,
        pub message: Option<String>,
    }

    /// What became of the HTLC to the payee.
    #[embed]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PayeeOutcome {
        Claimed,
        Refunded,
    }

    /// An HTLC this gateway funds to a payee, from the moment it starts
    /// funding it, for the payer's HTLC it was paid with. The HTLC is
    /// presented to the preimage server, whose preimage claims the
    /// payer's HTLC; it is refunded only if no preimage came back.
    #[entity]
    #[derive(Clone, Debug, PartialEq)]
    #[index(open: bool = |r| r.htlc.is_some() && r.outcome.is_none())]
    pub struct PayeeHtlc {
        /// The payment hash.
        #[id([u8; 32])]
        pub payment_hash: PayeeHtlcHash,
        /// The payee's iroh key.
        #[index]
        pub payee: [u8; 32],
        /// The payer's HTLC, to claim.
        #[fingerprint = "network_id"]
        pub incoming_network: NetworkId,
        pub incoming: StoredHtlc,
        /// The payer's HTLC must be claimed by then.
        pub claim_by: u64,
        /// The HTLC to the payee, once funded; while `None`, funding is
        /// under way, or was interrupted.
        #[fingerprint = "network_id"]
        pub network: NetworkId,
        pub htlc: Option<StoredHtlc>,
        pub outcome: Option<PayeeOutcome>,
        /// Released by the preimage server, or revealed by the payee.
        pub preimage: Option<[u8; 32]>,
        /// The payer's HTLC is claimed.
        #[index]
        pub settled: bool,
        /// Why the payer's HTLC will not be claimed, if so.
        pub failed: Option<String>,
        pub created_at: u64,
    }

    impl PayeeHtlc {
        /// Still needs its networks: to fund or claim, or to see the
        /// payee claim or refund.
        pub fn in_flight(&self) -> bool {
            let claiming = !self.settled && self.failed.is_none();
            claiming || (self.htlc.is_some() && self.outcome.is_none())
        }
    }
}
