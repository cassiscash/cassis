//! Spark network, through the wallet under
//! [Breez's SDK](https://github.com/breez/spark-sdk).
//!
//! HTLCs are Spark's preimage swaps, directly between two users:
//!
//! * **Lock**: the sender hands leaves to the receiver's Spark address in
//!   a transfer the operators hold until they see the preimage. Its id,
//!   derived from the terms before funding, is the descriptor.
//! * **Claim**: the receiver reveals the preimage to the operators, which
//!   complete the transfer and show the preimage to the sender.
//! * **Refund**: the operators return the leaves by themselves within
//!   about a minute of the expiry.
//!
//! **Trust.** The operators are trusted with all of the above, as by any
//! Spark user, and there are no unilateral exits here. The sender is not:
//! each leaf comes with its key encrypted to the receiver, which the
//! operators cannot read, so the receiver checks that it is the right one
//! before relying on the HTLC. Nobody else can, so there is no
//! [`Network::verify_htlc`] and offline payees are not paid on Spark.
//!
//! The operators hold one HTLC per payment hash and receiver, and never
//! another once it is claimed.
//!
//! The wallet keeps nothing on disk: its leaves are read from the
//! operators. Its keys are those of Spark's default account, so with the
//! same mnemonic it is the same wallet as `cassis-spark-lightning`'s.

use async_trait::async_trait;
use bitcoin::hashes::{Hash, HashEngine, sha256};
use bitcoin::secp256k1::{PublicKey, Secp256k1};
use cassis_core::keys::Mnemonic;
use cassis_core::{
    Bytes32, Htlc, HtlcDescriptor, InvoiceTarget, Network, NetworkError, NetworkId, OutgoingState,
    sats_for_msat, unix_now,
};
use spark::operator::OperatorPool;
use spark::operator::rpc::spark as rpc;
use spark::services::{
    InvoiceDescription, InvoicePreimage, LightningSendStatus, Transfer, TransferService,
};
use spark::ssp::LightningReceiveRequestStatus;
use spark::tree::TreeServiceError;
use spark_wallet::{
    DefaultConnectionManager, DefaultSigner, InMemorySessionStore, Network as SparkNetwork,
    Preimage, SecretSource, Signer, SparkAddress, SparkSigner, SparkSignerAdapter, SparkWallet,
    SparkWalletConfig, SparkWalletError, TransferId, TransferStatus, TransferType, WalletBuilder,
    account_master_key,
};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tracing::{Span, debug, info};

/// The operators refuse the claim of a leaf with a refund timelock of
/// fewer blocks, even in an HTLC they accepted.
const MIN_CLAIMABLE_TIMELOCK: u32 = 200;
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(5 * 60);
const LIGHTNING_POLL: Duration = Duration::from_secs(3);
const PAY_WAIT: Duration = Duration::from_secs(60);
const FUNDING_EXPIRY_SECS: u32 = 24 * 3600;

fn wallet_error(error: SparkWalletError) -> NetworkError {
    match error {
        SparkWalletError::InsufficientFunds
        | SparkWalletError::InvalidNetwork
        | SparkWalletError::SelfPaymentNotAllowed
        | SparkWalletError::TreeServiceError(TreeServiceError::InsufficientFunds) => {
            NetworkError::invalid(error)
        }
        _ => spark_error(error),
    }
}

fn spark_error(error: impl std::fmt::Display) -> NetworkError {
    NetworkError::network(format!("spark: {error}"))
}

pub struct SparkAdapter {
    id: NetworkId,
    network: SparkNetwork,
    wallet: SparkWallet,
    operators: Arc<OperatorPool>,
    transfers: TransferService,
    signer: Arc<DefaultSigner>,
    address: String,
    /// Keeps the ids of this wallet's transfers from being guessed, and
    /// taken, by others.
    id_secret: [u8; 32],
    span: Span,
}

impl SparkAdapter {
    /// Open the wallet of `id`, `spark` or `spark::regtest` (Lightspark's).
    pub async fn open(id: NetworkId, mnemonic: &Mnemonic, span: &Span) -> Result<Self, String> {
        let network = match id.param() {
            None => SparkNetwork::Mainnet,
            Some("regtest") => SparkNetwork::Regtest,
            Some(other) => return Err(format!("spark does not run on '{other}'")),
        };
        let master = account_master_key(&mnemonic.to_seed(""), network, None)
            .map_err(|e| format!("spark keys: {e}"))?;
        let id_secret = master.private_key.secret_bytes();
        let signer = Arc::new(DefaultSigner::from_master(master));
        let spark_signer: Arc<dyn SparkSigner> = Arc::new(SparkSignerAdapter::new(signer.clone()));

        let config = SparkWalletConfig::default_config(network);
        let connections = Arc::new(DefaultConnectionManager::new());
        let sessions = Arc::new(InMemorySessionStore::default());
        let operators = OperatorPool::connect(
            &config.operator_pool,
            connections.clone(),
            sessions.clone(),
            spark_signer.clone(),
            None,
        )
        .await
        .map_err(|e| format!("connect to the spark operators: {e}"))?;
        let operators = Arc::new(operators);
        let transfers = TransferService::new(
            spark_signer.clone(),
            network,
            config.split_secret_threshold,
            operators.clone(),
            None,
            config.fee_ladder_enabled,
        );
        let wallet = WalletBuilder::new(config, spark_signer)
            .with_connection_manager(connections)
            .with_session_store(sessions)
            .build()
            .await
            .map_err(|e| format!("open spark wallet: {e}"))?;
        wallet
            .sync()
            .await
            .map_err(|e| format!("sync spark wallet: {e}"))?;
        wallet.start_background_processing().await;
        let address = wallet
            .get_spark_address()
            .and_then(|address| Ok(address.to_address_string()?))
            .map_err(|e| format!("spark address: {e}"))?;
        let adapter = Self {
            span: cassis_core::network_span(span, &id),
            id,
            network,
            wallet,
            operators,
            transfers,
            signer,
            address,
            id_secret,
        };
        debug!(parent: &adapter.span, "spark wallet ready");
        Ok(adapter)
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    /// Sats that can be sent right now.
    pub async fn balance_sats(&self) -> Result<u64, NetworkError> {
        self.wallet.get_balance().await.map_err(wallet_error)
    }

    /// Send `sats` to a Spark address. Returns the id of the transfer.
    pub async fn send(&self, to: &str, sats: u64) -> Result<String, NetworkError> {
        let to = self.parse_address(to.trim())?;
        let transfer = self
            .wallet
            .transfer(sats, &to, None)
            .await
            .map_err(wallet_error)?;
        Ok(transfer.id.to_string())
    }

    /// An invoice of `sats` to fund the wallet over Lightning, and its id
    /// for [`Self::claim_funding`].
    pub async fn funding_invoice(&self, sats: u64) -> Result<(String, String), NetworkError> {
        let receive = self
            .wallet
            .create_lightning_invoice(
                sats,
                Some(InvoiceDescription::Memo("cassis".to_string())),
                InvoicePreimage::FromSigner,
                None,
                Some(FUNDING_EXPIRY_SECS),
                false,
            )
            .await
            .map_err(wallet_error)?;
        Ok((receive.invoice, receive.id))
    }

    /// Wait until a funding invoice is paid to the wallet, or expires.
    pub async fn claim_funding(&self, id: &str) -> Result<(), NetworkError> {
        let expires = unix_now() + u64::from(FUNDING_EXPIRY_SECS);
        loop {
            let receive = self
                .wallet
                .fetch_lightning_receive_payment(id)
                .await
                .map_err(wallet_error)?;
            if let Some(receive) = receive
                && matches!(
                    receive.status,
                    LightningReceiveRequestStatus::TransferCompleted
                        | LightningReceiveRequestStatus::LightningPaymentReceived
                )
            {
                self.collect().await;
                return Ok(());
            }
            if unix_now() > expires {
                return Err(NetworkError::invalid("the invoice expired unpaid"));
            }
            tokio::time::sleep(LIGHTNING_POLL).await;
        }
    }

    /// Pay `invoice` over Lightning, waiting up to a minute for it to
    /// settle. Returns whether it did.
    pub async fn pay_invoice(&self, invoice: &str) -> Result<bool, NetworkError> {
        let mut payment = self
            .wallet
            .pay_lightning_invoice(invoice.trim(), None, None, false, None)
            .await
            .map_err(wallet_error)?
            .lightning_payment;
        let started = tokio::time::Instant::now();
        while let Some(current) = payment {
            match current.status {
                _ if current.payment_preimage.is_some() => return Ok(true),
                LightningSendStatus::LightningPaymentSucceeded
                | LightningSendStatus::PreimageProvided
                | LightningSendStatus::TransferCompleted => return Ok(true),
                LightningSendStatus::LightningPaymentFailed
                | LightningSendStatus::UserTransferValidationFailed
                | LightningSendStatus::TransferFailed
                | LightningSendStatus::PendingUserSwapReturn
                | LightningSendStatus::UserSwapReturned
                | LightningSendStatus::UserSwapReturnFailed => {
                    return Err(NetworkError::network("the payment failed"));
                }
                _ => {}
            }
            if started.elapsed() > PAY_WAIT {
                break;
            }
            tokio::time::sleep(LIGHTNING_POLL).await;
            payment = self
                .wallet
                .fetch_lightning_send_payment(&current.id)
                .await
                .map_err(wallet_error)?;
        }
        Ok(false)
    }

    fn parse_address(&self, address: &str) -> Result<SparkAddress, NetworkError> {
        let parsed = SparkAddress::from_str(address)
            .map_err(|e| NetworkError::invalid(format!("not a Spark address: {e}")))?;
        if parsed.is_invoice() {
            return Err(NetworkError::invalid("a Spark invoice, not an address"));
        }
        if parsed.network != self.network {
            return Err(NetworkError::invalid(
                "the Spark address is of another network",
            ));
        }
        Ok(parsed)
    }

    fn claim_target(&self) -> InvoiceTarget {
        InvoiceTarget::Spark {
            network: self.id.clone(),
            target: self.address.clone(),
        }
    }

    /// The HTLC of `transfer_id` as the operators have it, if this wallet
    /// has the `role` in it.
    async fn preimage_request(
        &self,
        transfer_id: &str,
        role: rpc::PreimageRequestRole,
    ) -> Result<Option<rpc::PreimageRequestWithTransfer>, NetworkError> {
        let response = self
            .operators
            .get_coordinator()
            .client
            .query_htlc(rpc::QueryHtlcRequest {
                payment_hashes: Vec::new(),
                identity_public_key: self.wallet.get_identity_public_key().serialize().to_vec(),
                status: None,
                limit: 1,
                offset: 0,
                transfer_ids: vec![transfer_id.to_string()],
                match_role: role.into(),
            })
            .await
            .map_err(spark_error)?;
        Ok(response.preimage_requests.into_iter().next())
    }

    /// What the transfer is worth, checking that this wallet can claim
    /// every leaf of it once the operators see the preimage.
    async fn claimable_sats(&self, transfer: rpc::Transfer) -> Result<u64, NetworkError> {
        let owner_keys: Vec<Option<PublicKey>> =
            transfer.leaves.iter().map(new_owner_key).collect();
        let transfer = Transfer::try_from(transfer).map_err(NetworkError::invalid)?;
        if transfer.leaves.is_empty() {
            return Err(NetworkError::invalid("the transfer has no leaves"));
        }
        let secrets = self
            .transfers
            .verify_pending_transfer(&transfer)
            .await
            .map_err(NetworkError::invalid)?;
        for (leaf, owner_key) in transfer.leaves.iter().zip(owner_keys) {
            let id = &leaf.leaf.id;
            let timelock = leaf
                .leaf
                .refund_tx
                .as_ref()
                .and_then(|tx| tx.input.first())
                .map_or(0, |input| input.sequence.to_consensus_u32() & 0xffff);
            if timelock < MIN_CLAIMABLE_TIMELOCK {
                return Err(NetworkError::invalid(format!(
                    "leaf {id} must be renewed before it can be claimed"
                )));
            }
            let secret = secrets
                .get(id)
                .ok_or_else(|| NetworkError::invalid(format!("leaf {id} comes with no key")))?;
            let key = self
                .signer
                .public_key_from_secret(&SecretSource::Encrypted(secret.clone()))
                .await
                .map_err(NetworkError::invalid)?;
            if owner_key != Some(key) {
                return Err(NetworkError::invalid(format!(
                    "leaf {id} comes with the wrong key"
                )));
            }
        }
        Ok(transfer.leaves.iter().map(|leaf| leaf.leaf.value).sum())
    }

    fn transfer_id(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
        target: &str,
    ) -> TransferId {
        derive_transfer_id(&self.id_secret, payment_hash, amount_msat, expiry, target)
    }

    /// Take completed transfers into the wallet. They are the wallet's
    /// already, so a failure is left to maintenance.
    async fn collect(&self) {
        if let Err(error) = self.wallet.claim_pending_transfers().await {
            debug!(parent: &self.span, "claiming transfers: {error}; retrying later");
        }
    }
}

/// The key a leaf is owned under once its transfer completes. The
/// verifying key is the owner's plus the operators', to which completing
/// adds the pending tweak.
fn new_owner_key(leaf: &rpc::TransferLeaf) -> Option<PublicKey> {
    let node = leaf.leaf.as_ref()?;
    let verifying = PublicKey::from_slice(&node.verifying_public_key).ok()?;
    let operators = PublicKey::from_slice(&node.signing_keyshare.as_ref()?.public_key).ok()?;
    let tweak = PublicKey::from_slice(&leaf.pending_key_tweak_public_key).ok()?;
    let secp = Secp256k1::verification_only();
    verifying
        .combine(&operators.negate(&secp))
        .and_then(|owner| owner.combine(&tweak.negate(&secp)))
        .ok()
}

fn derive_transfer_id(
    secret: &[u8; 32],
    payment_hash: Bytes32,
    amount_msat: u64,
    expiry: u64,
    target: &str,
) -> TransferId {
    let mut engine = sha256::Hash::engine();
    engine.input(b"cassis/spark/transfer/v1");
    engine.input(secret);
    engine.input(&payment_hash.0);
    engine.input(&amount_msat.to_be_bytes());
    engine.input(&expiry.to_be_bytes());
    engine.input(target.as_bytes());
    TransferId::from_name(&sha256::Hash::from_engine(engine).to_string())
}

fn transfer_of(descriptor: &HtlcDescriptor) -> Result<&str, NetworkError> {
    match descriptor {
        HtlcDescriptor::Spark { transfer_id, .. } => Ok(transfer_id),
        _ => Err(NetworkError::invalid("not a Spark HTLC")),
    }
}

#[async_trait]
impl Network for SparkAdapter {
    fn id(&self) -> NetworkId {
        self.id.clone()
    }

    async fn receive_target(
        &self,
        _payment_hash: Bytes32,
        _amount_msat: u64,
        _expiry: u64,
    ) -> Result<InvoiceTarget, NetworkError> {
        Ok(self.claim_target())
    }

    async fn cancel_receive(&self, _payment_hash: Bytes32) -> Result<(), NetworkError> {
        Ok(())
    }

    async fn verify_incoming_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        let transfer_id = transfer_of(&htlc.descriptor)?;
        if !htlc.descriptor.pays(&self.claim_target()) {
            return Err(NetworkError::invalid("HTLC is not addressed to this node"));
        }
        let request = self
            .preimage_request(transfer_id, rpc::PreimageRequestRole::Receiver)
            .await?
            .ok_or_else(|| NetworkError::invalid("the operators have no such HTLC to this node"))?;
        if request.payment_hash != htlc.payment_hash.0 {
            return Err(NetworkError::invalid("HTLC is for another payment hash"));
        }
        let waiting = request.status() == rpc::PreimageRequestStatus::WaitingForPreimage;
        let transfer = request
            .transfer
            .ok_or_else(|| NetworkError::invalid("the HTLC has no transfer"))?;
        let expires = transfer
            .expiry_time
            .as_ref()
            .and_then(|time| u64::try_from(time.seconds).ok())
            .unwrap_or(0);
        if expires < htlc.expiry {
            return Err(NetworkError::invalid(format!(
                "HTLC expires at {expires}, before {}",
                htlc.expiry
            )));
        }
        let status = TransferStatus::from(transfer.status());
        let locked = matches!(
            status,
            TransferStatus::SenderKeyTweakPending | TransferStatus::SenderInitiatedCoordinator
        );
        if !waiting
            || !locked
            || TransferType::from(transfer.r#type()) != TransferType::PreimageSwap
        {
            return Err(NetworkError::invalid(format!(
                "the transfer is not a locked HTLC: {status}"
            )));
        }
        let locked = self.claimable_sats(transfer).await?;
        let sats = sats_for_msat(htlc.amount_msat);
        if locked < sats {
            return Err(NetworkError::invalid(format!(
                "HTLC locks {locked} sat, not {sats}"
            )));
        }
        Ok(())
    }

    async fn claim_incoming_htlc(
        &self,
        htlc: &Htlc,
        preimage: Bytes32,
    ) -> Result<(), NetworkError> {
        let transfer_id = transfer_of(&htlc.descriptor)?;
        let revealed = Preimage::try_from(preimage.0.to_vec()).map_err(NetworkError::invalid)?;
        if let Err(error) = self.wallet.claim_htlc(&revealed).await {
            // The operators may have taken the preimage, now or before.
            let request = self
                .preimage_request(transfer_id, rpc::PreimageRequestRole::Receiver)
                .await?;
            if !request.is_some_and(|r| r.status() == rpc::PreimageRequestStatus::PreimageShared) {
                return Err(wallet_error(error));
            }
        }
        info!(parent: &self.span, "claimed {}", htlc.payment_hash.short());
        self.collect().await;
        Ok(())
    }

    async fn create_outgoing_htlc(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
        target: &InvoiceTarget,
    ) -> Result<HtlcDescriptor, NetworkError> {
        let InvoiceTarget::Spark {
            target: receiver, ..
        } = target
        else {
            return Err(NetworkError::invalid("Spark HTLCs pay to a Spark address"));
        };
        let address = self.parse_address(receiver)?;
        let transfer_id = self.transfer_id(payment_hash, amount_msat, expiry, receiver);
        let sats = sats_for_msat(amount_msat);
        let lifetime = Duration::from_secs(expiry.saturating_sub(unix_now()));
        let created = self
            .wallet
            .create_htlc(
                sats,
                &address,
                &sha256::Hash::from_byte_array(payment_hash.0),
                lifetime,
                Some(transfer_id.clone()),
            )
            .await;
        let transfer_id = transfer_id.to_string();
        if let Err(error) = created {
            // An earlier attempt may have locked it.
            let request = self
                .preimage_request(&transfer_id, rpc::PreimageRequestRole::Sender)
                .await?;
            if !request.is_some_and(|r| r.status() != rpc::PreimageRequestStatus::Returned) {
                return Err(wallet_error(error));
            }
        }
        info!(parent: &self.span, "locked {sats} sat for {}", payment_hash.short());
        Ok(HtlcDescriptor::Spark {
            transfer_id,
            target: receiver.clone(),
        })
    }

    fn outgoing_descriptor(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
        target: &InvoiceTarget,
    ) -> Option<HtlcDescriptor> {
        let InvoiceTarget::Spark { target, .. } = target else {
            return None;
        };
        Some(HtlcDescriptor::Spark {
            transfer_id: self
                .transfer_id(payment_hash, amount_msat, expiry, target)
                .to_string(),
            target: target.clone(),
        })
    }

    async fn check_outgoing_htlc(&self, htlc: &Htlc) -> Result<OutgoingState, NetworkError> {
        let transfer_id = transfer_of(&htlc.descriptor)?;
        let Some(request) = self
            .preimage_request(transfer_id, rpc::PreimageRequestRole::Sender)
            .await?
        else {
            return Ok(OutgoingState::Pending);
        };
        match request.status() {
            rpc::PreimageRequestStatus::WaitingForPreimage => Ok(OutgoingState::Pending),
            rpc::PreimageRequestStatus::PreimageShared => {
                let preimage = request
                    .preimage
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .ok_or_else(|| NetworkError::network("claimed, but no preimage yet"))?;
                Ok(OutgoingState::Claimed(Bytes32(preimage)))
            }
            rpc::PreimageRequestStatus::Returned => {
                if let Err(error) = self.wallet.sync().await {
                    debug!(parent: &self.span, "syncing after a refund: {error}");
                }
                Ok(OutgoingState::Refunded)
            }
        }
    }

    async fn refund_outgoing_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        let transfer_id = transfer_of(&htlc.descriptor)?;
        let request = self
            .preimage_request(transfer_id, rpc::PreimageRequestRole::Sender)
            .await?;
        match request.map(|request| request.status()) {
            // Never funded, and the operators lock nothing past its expiry.
            None | Some(rpc::PreimageRequestStatus::Returned) => Ok(()),
            Some(rpc::PreimageRequestStatus::PreimageShared) => {
                Err(NetworkError::invalid("the HTLC was claimed"))
            }
            Some(rpc::PreimageRequestStatus::WaitingForPreimage) => Err(NetworkError::network(
                "the operators return expired HTLCs by themselves shortly",
            )),
        }
    }

    async fn can_send(&self, amount_msat: u64) -> Result<(), NetworkError> {
        let needed = sats_for_msat(amount_msat);
        let available = self.balance_sats().await?;
        if available < needed {
            return Err(NetworkError::invalid(format!(
                "need {needed} sats, wallet has {available} sats"
            )));
        }
        Ok(())
    }

    /// Claims are free.
    async fn can_receive(&self, _amount_msat: u64) -> Result<(), NetworkError> {
        Ok(())
    }

    fn maintenance_interval(&self) -> Option<Duration> {
        Some(MAINTENANCE_INTERVAL)
    }

    /// Take in returned HTLCs, and transfers the event stream missed.
    async fn maintain(&self) -> Result<(), NetworkError> {
        self.wallet.sync().await.map_err(wallet_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_ids_follow_the_terms() {
        let id = |secret: u8, hash: u8, amount, expiry, target| {
            derive_transfer_id(&[secret; 32], Bytes32([hash; 32]), amount, expiry, target)
        };
        let base = id(1, 2, 3, 4, "a");
        assert_eq!(base, id(1, 2, 3, 4, "a"));
        for other in [
            id(9, 2, 3, 4, "a"),
            id(1, 9, 3, 4, "a"),
            id(1, 2, 9, 4, "a"),
            id(1, 2, 3, 9, "a"),
            id(1, 2, 3, 4, "b"),
        ] {
            assert_ne!(base, other);
        }
    }

    #[test]
    fn new_owner_key_undoes_the_tweak() {
        use bitcoin::secp256k1::{Scalar, SecretKey};
        let secp = Secp256k1::new();
        let secret = |byte: u8| SecretKey::from_slice(&[byte; 32]).unwrap();
        let add = |a: SecretKey, b: SecretKey| a.add_tweak(&Scalar::from(b)).unwrap();
        let (old, new, operators) = (secret(5), secret(3), secret(7));
        let bytes = |key: SecretKey| key.public_key(&secp).serialize().to_vec();
        let leaf = rpc::TransferLeaf {
            leaf: Some(rpc::TreeNode {
                verifying_public_key: bytes(add(old, operators)),
                signing_keyshare: Some(rpc::SigningKeyshare {
                    public_key: bytes(operators),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            pending_key_tweak_public_key: bytes(add(old, new.negate())),
            ..Default::default()
        };
        assert_eq!(new_owner_key(&leaf), Some(new.public_key(&secp)));
    }
}
