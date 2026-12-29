//! The money is the host's: on each network it pays and is paid on, its
//! own wallet locks, claims and refunds the HTLCs through
//! [`HtlcWallet`], and the plugin does everything else (routes, hops,
//! invoices, the journal, settling).

use crate::error::CassisError;
use crate::types::hex;
use async_trait::async_trait;
use cassis_core::Bytes32;
use cassis_core::network::{
    Htlc, HtlcDescriptor, HtlcFunder, HtlcReceiver, HtlcRequest, InvoiceTarget, NetworkError,
    NetworkId, OutgoingHtlcs, OutgoingState,
};
use std::sync::Arc;

/// One HTLC, as both sides see it.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "camelCase")
)]
pub struct HtlcInfo {
    pub payment_hash: String,
    /// What the receiver must net. Networks with coarser units lock at
    /// least this much (rounded up).
    pub amount_msat: u64,
    /// Unix seconds before which it cannot be refunded.
    pub expiry: u64,
    /// The network's handle to the HTLC, as JSON: the receiver's key
    /// and what it needs to find and claim it (proofs, an outpoint, a
    /// contract), as `HtlcDescriptor` in `cassis-core` serializes:
    /// `{"Cashu": {"proofs_b64": [...], "target": "<x-only hex>"}}`.
    pub descriptor: String,
}

/// An HTLC to lock: `amount_msat` (plus whatever the network charges
/// the claimer) with `payment_hash` as its hash lock, claimable by
/// `target` with the preimage, and refundable by the host from `expiry`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "camelCase")
)]
pub struct FundRequest {
    pub payment_hash: String,
    pub amount_msat: u64,
    /// Unix seconds.
    pub expiry: u64,
    /// Who claims it, in the network's format: a key in hex (x-only or
    /// compressed, as the network's kind uses), a Starknet or Solana
    /// address, a BOLT11 hold invoice for Lightning.
    pub target: String,
}

/// What became of an HTLC the host funded.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(tag = "kind", rename_all = "camelCase")
)]
pub enum OutgoingStatus {
    /// Neither claimed nor refunded yet.
    Pending,
    /// The receiver claimed it, revealing this preimage (hex).
    Claimed { preimage: String },
    /// The money is back with the host (refunded, or never locked).
    Refunded,
}

/// The host's wallet on one network, as the plugin pays and is paid
/// through it. Register it with `Cassis::add_wallet`.
///
/// The plugin calls these from its own threads, any number at once, and
/// again after a restart for what it journaled: each must be safe to
/// repeat. Errors say what to do next: `Invalid` (never retried),
/// `NotYet` (asked again later), anything else (may be retried).
///
/// Every method is async: Kotlin, Swift, Python and React Native (ubrn)
/// await them as their own async functions.
#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
#[async_trait]
pub trait HtlcWallet: Send + Sync {
    /// Where payers lock the HTLC of an invoice of `amount_msat` with
    /// `payment_hash`, which cannot be refunded before `expiry`: the
    /// host's claim key (the same one every time is fine), or a hold
    /// invoice for that hash on Lightning. Registering with a gateway
    /// asks for a key once, for every payment, with a zero hash and
    /// amount. Same format as
    /// [`FundRequest::target`].
    async fn receive_target(
        &self,
        payment_hash: String,
        amount_msat: u64,
        expiry: u64,
    ) -> Result<String, CassisError>;

    /// The invoice of `payment_hash` will not be paid: drop what
    /// `receive_target` set up for it, if anything (a hold invoice).
    async fn cancel_receive(&self, payment_hash: String) -> Result<(), CassisError>;

    /// Check an incoming HTLC before the plugin reveals the preimage to
    /// claim it, and refuse it (`Invalid`, or `NotYet` while it is not
    /// final) unless it is real and locked as it says: worth
    /// `amount_msat` to the host once claimed, locked to
    /// `payment_hash`, not refundable before `expiry`, and unspent. The
    /// plugin already checked it is addressed to the target the host
    /// gave.
    ///
    /// One a gateway locked while the host was closed may be past its
    /// refund time: it comes with an `expiry` that is not in the future,
    /// and is fine while unspent.
    async fn verify_incoming(&self, htlc: HtlcInfo) -> Result<(), CassisError>;

    /// Claim a verified incoming HTLC with `preimage` (hex) into the
    /// host's wallet. Succeed also when an earlier call claimed it.
    async fn claim_incoming(&self, htlc: HtlcInfo, preimage: String) -> Result<(), CassisError>;

    /// Lock the first HTLC of a payment, with a refund path only the
    /// host can take, and return its descriptor (see
    /// [`HtlcInfo::descriptor`]). Return once the receiver can verify
    /// it.
    async fn fund(&self, request: FundRequest) -> Result<String, CassisError>;

    /// One look at an HTLC the host funded.
    async fn check_outgoing(&self, htlc: HtlcInfo) -> Result<OutgoingStatus, CassisError>;

    /// Take back an expired HTLC the host funded. Succeed also when an
    /// earlier call took it back.
    async fn refund_outgoing(&self, htlc: HtlcInfo) -> Result<(), CassisError>;
}

/// A host's [`HtlcWallet`], as what funds and receives a node's HTLCs
/// on its network.
pub(crate) struct HostWallet {
    pub network: NetworkId,
    pub wallet: Arc<dyn HtlcWallet>,
    pub incoming_delta_secs: u64,
}

fn info(htlc: &Htlc) -> Result<HtlcInfo, NetworkError> {
    Ok(HtlcInfo {
        payment_hash: hex(&htlc.payment_hash.0),
        amount_msat: htlc.amount_msat,
        expiry: htlc.expiry,
        descriptor: serde_json::to_string(&htlc.descriptor).map_err(NetworkError::invalid)?,
    })
}

#[async_trait]
impl OutgoingHtlcs for HostWallet {
    fn network_id(&self) -> NetworkId {
        self.network.clone()
    }

    async fn check_outgoing(&self, htlc: &Htlc) -> Result<OutgoingState, NetworkError> {
        Ok(match self.wallet.check_outgoing(info(htlc)?).await? {
            OutgoingStatus::Pending => OutgoingState::Pending,
            OutgoingStatus::Claimed { preimage } => {
                let preimage: Bytes32 = preimage.parse().map_err(NetworkError::invalid)?;
                if !htlc.payment_hash.matches_preimage(&preimage) {
                    return Err(NetworkError::invalid(
                        "the host reported a preimage of another hash",
                    ));
                }
                OutgoingState::Claimed(preimage)
            }
            OutgoingStatus::Refunded => OutgoingState::Refunded,
        })
    }

    async fn refund_outgoing(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        Ok(self.wallet.refund_outgoing(info(htlc)?).await?)
    }
}

#[async_trait]
impl HtlcFunder for HostWallet {
    async fn fund(&self, request: &HtlcRequest) -> Result<HtlcDescriptor, NetworkError> {
        let descriptor = self
            .wallet
            .fund(FundRequest {
                payment_hash: hex(&request.payment_hash.0),
                amount_msat: request.amount_msat,
                expiry: request.expiry,
                target: request.target.target_string(),
            })
            .await?;
        // The money is locked by now: an answer that does not describe
        // it is the host's bug, and only the host can refund it.
        let descriptor: HtlcDescriptor = serde_json::from_str(&descriptor)
            .map_err(|e| NetworkError::invalid(format!("the host's descriptor: {e}")))?;
        if !descriptor.pays(&request.target) {
            return Err(NetworkError::invalid(
                "the host funded an HTLC that does not pay the target asked for",
            ));
        }
        Ok(descriptor)
    }
}

#[async_trait]
impl HtlcReceiver for HostWallet {
    fn network_id(&self) -> NetworkId {
        self.network.clone()
    }

    fn incoming_delta_secs(&self) -> u64 {
        self.incoming_delta_secs
    }

    async fn incoming_target(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
    ) -> Result<InvoiceTarget, NetworkError> {
        let target = self
            .wallet
            .receive_target(hex(&payment_hash.0), amount_msat, expiry)
            .await?;
        InvoiceTarget::parse(self.network.clone(), &target).map_err(NetworkError::invalid)
    }

    async fn cancel_incoming(&self, payment_hash: Bytes32) -> Result<(), NetworkError> {
        Ok(self.wallet.cancel_receive(hex(&payment_hash.0)).await?)
    }

    async fn verify_incoming(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        Ok(self.wallet.verify_incoming(info(htlc)?).await?)
    }

    async fn claim_incoming(&self, htlc: &Htlc, preimage: Bytes32) -> Result<(), NetworkError> {
        Ok(self
            .wallet
            .claim_incoming(info(htlc)?, preimage.to_string())
            .await?)
    }
}
