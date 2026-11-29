//! Unilateral exits of VHTLCs.
//!
//! Anyone holding a VTXO's virtual transactions can publish them onchain
//! ("unroll" it), after which the operator no longer co-signs its spends
//! and only the VHTLC's unilateral paths remain, both counted from the
//! VTXO's confirmation:
//!
//! * the receiver claims with the preimage after
//!   `unilateral_claim_delay`;
//! * the sender takes it back alone after
//!   `unilateral_refund_without_receiver_delay`, later, so that the
//!   receiver keeps a head start.
//!
//! Whoever exits may have to finish the unroll first. Each step broadcasts
//! the next virtual transaction of the VTXO's branch with a child paying
//! its fee through the P2A anchor, from the onchain wallet: that wallet
//! needs some sats for unilateral exits to work.
//!
//! An onchain claim opens only once the VTXO confirms and closes when the
//! sender's refund opens, typically past the HTLC expiry, after which
//! callers stop retrying claims. Claims are therefore journaled and driven
//! by [`cassis_core::Network::maintain`]; refunds are retried by their
//! callers until they go through.

use crate::{ArkadeAdapter, exit_delay_secs, htlc};
use ark_client::Blockchain;
use ark_client::wallet::OnchainWallet;
use ark_core::server::VirtualTxOutPoint;
use ark_core::unilateral_exit::{UnilateralExitTree, finalize_unilateral_exit_tree};
use ark_core::vhtlc::{VhtlcOptions, VhtlcScript};
use bitcoin::hashes::Hash;
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1::Message;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash};
use bitcoin::{
    Amount, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness, absolute, transaction,
};
use cassis_core::{Bytes32, Htlc, NetworkError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;
use tracing::{debug, error, info, warn};

/// The unilateral path we take out of an unrolled VHTLC.
#[derive(Clone, Copy)]
pub(crate) enum Exit {
    /// As receiver, revealing the preimage.
    Claim([u8; 32]),
    /// As sender, alone.
    Refund,
}

/// Where an exit stands after one step.
pub(crate) enum ExitStep {
    /// Not spendable yet, for the reason given.
    Waiting(String),
    /// Spent onchain, through our exit leaf or not.
    Spent { txid: Txid, ours: bool },
}

/// A claim to finish onchain: the HTLC and the preimage that claims it.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ClaimJob {
    pub htlc: Htlc,
    pub preimage: Bytes32,
}

/// The onchain claims in progress, saved to a JSON file so that a
/// restart resumes them.
pub(crate) struct ClaimJournal {
    path: PathBuf,
    jobs: Mutex<Vec<ClaimJob>>,
}

impl ClaimJournal {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        let jobs = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("read {}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        };
        Ok(Self {
            path,
            jobs: Mutex::new(jobs),
        })
    }

    pub fn jobs(&self) -> Vec<ClaimJob> {
        self.lock().clone()
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Journal `job`, once per payment hash.
    pub fn add(&self, job: ClaimJob) -> Result<(), NetworkError> {
        let mut jobs = self.lock();
        if jobs
            .iter()
            .any(|known| known.htlc.payment_hash == job.htlc.payment_hash)
        {
            return Ok(());
        }
        jobs.push(job);
        self.save(&jobs)
    }

    pub fn remove(&self, payment_hash: &Bytes32) -> Result<(), NetworkError> {
        let mut jobs = self.lock();
        jobs.retain(|job| job.htlc.payment_hash != *payment_hash);
        self.save(&jobs)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<ClaimJob>> {
        self.jobs.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, jobs: &[ClaimJob]) -> Result<(), NetworkError> {
        let write = || {
            let bytes = serde_json::to_vec(jobs).map_err(|e| e.to_string())?;
            let temporary = self.path.with_extension("json.tmp");
            std::fs::write(&temporary, bytes).map_err(|e| e.to_string())?;
            std::fs::rename(&temporary, &self.path).map_err(|e| e.to_string())
        };
        write().map_err(|e| NetworkError::network(format!("save onchain claims: {e}")))
    }
}

impl ArkadeAdapter {
    /// The unrolled VTXOs at the VHTLC address worth at least `amount`,
    /// largest first.
    pub(crate) async fn unrolled_vtxos_at(
        &self,
        options: &VhtlcOptions,
        amount: Amount,
    ) -> Result<Vec<VirtualTxOutPoint>, NetworkError> {
        let vhtlc = self.script_for(options)?;
        let mut unrolled: Vec<VirtualTxOutPoint> = self
            .outpoints_at_address(&vhtlc)
            .await?
            .into_iter()
            .filter(|o| o.is_unrolled && o.amount >= amount)
            .collect();
        unrolled.sort_by_key(|vtxo| std::cmp::Reverse(vtxo.amount));
        Ok(unrolled)
    }

    /// Journal an onchain claim of `htlc`, whose VHTLC was unrolled, and
    /// take its first step.
    pub(crate) async fn claim_onchain(
        &self,
        htlc: &Htlc,
        preimage: Bytes32,
    ) -> Result<(), NetworkError> {
        self.claims.add(ClaimJob {
            htlc: htlc.clone(),
            preimage,
        })?;
        info!(
            parent: &self.span,
            "claiming {} onchain: its VHTLC was unrolled",
            htlc.payment_hash.short()
        );
        self.step_claims().await;
        Ok(())
    }

    /// Take one step on every journaled onchain claim, dropping the ones
    /// that are over.
    pub(crate) async fn step_claims(&self) {
        for job in self.claims.jobs() {
            let hash = job.htlc.payment_hash.short();
            match self.step_claim(&job).await {
                Ok(ExitStep::Waiting(why)) => {
                    debug!(parent: &self.span, "onchain claim of {hash}: {why}");
                    continue;
                }
                Ok(ExitStep::Spent { txid, ours: true }) => {
                    info!(parent: &self.span, "claimed {hash} onchain: tx {txid}");
                }
                Ok(ExitStep::Spent { txid, ours: false }) => {
                    error!(
                        parent: &self.span,
                        "{hash} was refunded onchain by tx {txid} before we could claim it"
                    );
                }
                Err(error) => {
                    warn!(parent: &self.span, "onchain claim of {hash}: {error}; retrying");
                    continue;
                }
            }
            if let Err(error) = self.claims.remove(&job.htlc.payment_hash) {
                warn!(parent: &self.span, "{error}");
            }
        }
    }

    async fn step_claim(&self, job: &ClaimJob) -> Result<ExitStep, NetworkError> {
        let options = self.vhtlc_options(&job.htlc)?;
        let amount = crate::sat_amount(job.htlc.amount_msat);
        let vtxo = self
            .unrolled_vtxos_at(&options, amount)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| NetworkError::network("no unrolled VTXO at the VHTLC address"))?;
        self.step_exit(&options, &vtxo, Exit::Claim(job.preimage.0))
            .await
    }

    /// One step towards spending the unrolled VHTLC output `vtxo` onchain
    /// through our unilateral leaf: finish the unroll, wait out the leaf's
    /// CSV delay, then broadcast the spend.
    pub(crate) async fn step_exit(
        &self,
        options: &VhtlcOptions,
        vtxo: &VirtualTxOutPoint,
        exit: Exit,
    ) -> Result<ExitStep, NetworkError> {
        let vhtlc = self.script_for(options)?;
        let (script, delay) = match exit {
            Exit::Claim(_) => (
                vhtlc.unilateral_claim_script(),
                options.unilateral_claim_delay,
            ),
            Exit::Refund => (
                vhtlc.unilateral_refund_without_receiver_script(),
                options.unilateral_refund_without_receiver_delay,
            ),
        };
        if let Some((txid, witness)) = self
            .chain
            .spending_witness(vtxo.outpoint)
            .await
            .map_err(NetworkError::network)?
        {
            let ours = witness
                .taproot_leaf_script()
                .is_some_and(|leaf| leaf.script == script.as_script());
            return Ok(ExitStep::Spent { txid, ours });
        }
        let confirmed_at = self
            .chain
            .get_tx_status(&vtxo.outpoint.txid)
            .await
            .map_err(htlc)?
            .confirmed_at;
        let Some(confirmed_at) = confirmed_at else {
            self.advance_unroll(vtxo).await?;
            return Ok(ExitStep::Waiting(format!("unrolling {}", vtxo.outpoint)));
        };
        let opens_at = u64::try_from(confirmed_at)
            .unwrap_or(0)
            .saturating_add(u64::from(exit_delay_secs(delay)));
        let tip_time = self.tip_time().await?;
        if tip_time < opens_at {
            return Ok(ExitStep::Waiting(format!(
                "{} spendable onchain from {opens_at}, the chain's median time past is {tip_time}",
                vtxo.outpoint
            )));
        }
        let tx = self
            .exit_transaction(&vhtlc, vtxo, &script, delay, exit)
            .await?;
        let txid = tx.compute_txid();
        match self.chain.broadcast(&tx).await {
            Ok(()) => Ok(ExitStep::Spent { txid, ours: true }),
            // The chain counts relative timelocks from the median time of
            // past blocks, which trails the tip's own timestamp.
            Err(error) if error.to_string().contains("non-BIP68-final") => Ok(ExitStep::Waiting(
                format!("{} not spendable onchain yet", vtxo.outpoint),
            )),
            Err(error) => Err(NetworkError::network(format!("broadcast {txid}: {error}"))),
        }
    }

    /// Broadcast the next virtual transaction of every branch leading to
    /// `vtxo`, each once its parent confirmed.
    async fn advance_unroll(&self, vtxo: &VirtualTxOutPoint) -> Result<(), NetworkError> {
        // The anchor fees come from the onchain wallet.
        self.wallet
            .sync()
            .await
            .map_err(|e| NetworkError::network(format!("sync onchain wallet: {e}")))?;
        for branch in self.exit_branches(vtxo).await? {
            for tx in &branch {
                let txid = tx.compute_txid();
                let status = self.chain.get_tx_status(&txid).await.map_err(htlc)?;
                if status.confirmed_at.is_some() {
                    continue;
                }
                if self.chain.find_tx(&txid).await.map_err(htlc)?.is_some() {
                    // In the mempool: its child must wait until it confirms.
                    break;
                }
                let child = self
                    .client
                    .bump_tx(tx)
                    .await
                    .map_err(|e| NetworkError::network(format!("fee bump of {txid}: {e}")))?;
                self.chain
                    .broadcast_package(&[tx, &child])
                    .await
                    .map_err(|e| NetworkError::network(format!("broadcast {txid}: {e}")))?;
                info!(parent: &self.span, "unrolling {}: broadcast {txid}", vtxo.outpoint);
                break;
            }
        }
        Ok(())
    }

    /// The virtual transactions leading from `vtxo`'s commitment
    /// transactions to it, one branch per path, finalized.
    async fn exit_branches(
        &self,
        vtxo: &VirtualTxOutPoint,
    ) -> Result<Vec<Vec<Transaction>>, NetworkError> {
        let network = self.client.network_client();
        let timeout = Duration::from_secs(crate::RPC_TIMEOUT_SECS);
        let chain = tokio::time::timeout(
            timeout,
            network.get_vtxo_chain(Some(vtxo.outpoint), None, None, None),
        )
        .await
        .map_err(|_| NetworkError::network("get_vtxo_chain timed out"))?
        .map_err(htlc)?;
        let paths = ark_core::build_unilateral_exit_tree_txids(&chain.chains, vtxo.outpoint.txid)
            .map_err(htlc)?;
        let txids: BTreeSet<Txid> = paths.iter().flatten().copied().collect();
        let psbts = tokio::time::timeout(
            timeout,
            network.get_virtual_txs(txids.iter().map(ToString::to_string).collect(), None, None),
        )
        .await
        .map_err(|_| NetworkError::network("get_virtual_txs timed out"))?
        .map_err(htlc)?
        .txs;
        let paths = paths
            .into_iter()
            .map(|path| {
                path.into_iter()
                    .map(|txid| {
                        psbts
                            .iter()
                            .find(|psbt| psbt.unsigned_tx.compute_txid() == txid)
                            .cloned()
                            .ok_or_else(|| {
                                NetworkError::network(format!("virtual tx {txid} not found"))
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut commitment_txs = Vec::new();
        for txid in &vtxo.commitment_txids {
            let tx = self
                .chain
                .find_tx(txid)
                .await
                .map_err(htlc)?
                .ok_or_else(|| NetworkError::network(format!("commitment tx {txid} not found")))?;
            commitment_txs.push(tx);
        }
        let tree = UnilateralExitTree::new(vtxo.commitment_txids.clone(), paths);
        finalize_unilateral_exit_tree(&tree, &commitment_txs).map_err(htlc)
    }

    /// The signed spend of `vtxo` through the unilateral leaf `script`,
    /// paying it to our onchain wallet minus the fee.
    async fn exit_transaction(
        &self,
        vhtlc: &VhtlcScript,
        vtxo: &VirtualTxOutPoint,
        script: &ScriptBuf,
        delay: Sequence,
        exit: Exit,
    ) -> Result<Transaction, NetworkError> {
        let control_block = vhtlc
            .taproot_spend_info()
            .control_block(&(script.clone(), LeafVersion::TapScript))
            .ok_or_else(|| NetworkError::network("control block missing for VHTLC leaf"))?;
        let destination = self
            .client
            .get_onchain_address()
            .map_err(|e| NetworkError::network(format!("get_onchain_address: {e}")))?
            .script_pubkey();
        let prevout = TxOut {
            value: vtxo.amount,
            script_pubkey: vhtlc.script_pubkey(),
        };
        let mut tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: vtxo.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: delay,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: vtxo.amount,
                script_pubkey: destination,
            }],
        };
        // A placeholder signature weighs as much as the real one.
        tx.input[0].witness = exit_witness(&[0; 64], exit, script, &control_block);
        let fee_rate = self.chain.get_fee_rate().await.map_err(htlc)?;
        let fee = Amount::from_sat((tx.vsize() as f64 * fee_rate).ceil() as u64);
        let value = vtxo
            .amount
            .checked_sub(fee)
            .filter(|value| *value >= tx.output[0].script_pubkey.minimal_non_dust())
            .ok_or_else(|| {
                NetworkError::network(format!(
                    "{} sats do not cover the {fee} fee of an onchain exit",
                    vtxo.amount.to_sat()
                ))
            })?;
        tx.output[0].value = value;
        let leaf_hash = TapLeafHash::from_script(script, LeafVersion::TapScript);
        let sighash = SighashCache::new(&tx)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[prevout]),
                leaf_hash,
                TapSighashType::Default,
            )
            .map_err(htlc)?;
        let message = Message::from_digest(sighash.to_byte_array());
        let signature = Secp256k1::new().sign_schnorr_no_aux_rand(&message, &self.keypair);
        tx.input[0].witness = exit_witness(signature.as_ref(), exit, script, &control_block);
        Ok(tx)
    }
}

/// The witness of a unilateral exit: our signature, then the preimage
/// for a claim, which the leaf's `OP_HASH160` takes off the top.
fn exit_witness(
    signature: &[u8],
    exit: Exit,
    script: &ScriptBuf,
    control_block: &ControlBlock,
) -> Witness {
    let mut witness = Witness::new();
    witness.push(signature);
    if let Exit::Claim(preimage) = exit {
        witness.push(preimage);
    }
    witness.push(script.as_bytes());
    witness.push(control_block.serialize());
    witness
}
