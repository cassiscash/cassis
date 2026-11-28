//! Minimal [`ark_client::Blockchain`] implementation over an Esplora
//! REST endpoint, used by the arkade adapter to satisfy the
//! `ark_client::Client` type bounds. Blockchain lookups only matter
//! for boarding and onchain flows, unilateral exits included; the
//! offchain HTLC paths never touch it.

use ark_client::Blockchain;
use ark_client::Error;
use ark_client::SpendStatus;
use ark_client::TxStatus;
use ark_core::ExplorerUtxo;
use bitcoin::Address;
use bitcoin::Amount;
use bitcoin::OutPoint;
use bitcoin::Transaction;
use bitcoin::Txid;
use bitcoin::Witness;
use esplora_client::OutputStatus;

pub struct EsploraBlockchain {
    client: esplora_client::AsyncClient,
}

impl Blockchain for EsploraBlockchain {
    async fn find_outpoints(&self, address: &Address) -> Result<Vec<ExplorerUtxo>, Error> {
        let current_block_height = self.client.get_height().await.map_err(Error::consumer)?;

        let script_pubkey = address.script_pubkey();
        let txs = self
            .client
            .scripthash_txs(&script_pubkey, None)
            .await
            .map_err(Error::consumer)?;

        let spent_outpoints: std::collections::HashSet<OutPoint> = txs
            .iter()
            .flat_map(|tx| {
                tx.vin
                    .iter()
                    .filter(|input| {
                        input
                            .prevout
                            .as_ref()
                            .is_some_and(|prevout| prevout.scriptpubkey == script_pubkey)
                    })
                    .map(|input| OutPoint {
                        txid: input.txid,
                        vout: input.vout,
                    })
            })
            .collect();

        let utxos = txs
            .into_iter()
            .flat_map(|tx| {
                let txid = tx.txid;
                tx.vout
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| v.scriptpubkey == script_pubkey)
                    .map(|(i, v)| {
                        let outpoint = OutPoint {
                            txid,
                            vout: i as u32,
                        };
                        let confirmations = match tx.status.block_height {
                            Some(confirmation_block_height) => current_block_height
                                .checked_sub(confirmation_block_height)
                                .and_then(|diff| diff.checked_add(1))
                                .unwrap_or(0),
                            None => 0,
                        };

                        ExplorerUtxo {
                            outpoint,
                            amount: Amount::from_sat(v.value),
                            confirmation_blocktime: tx.status.block_time,
                            confirmations: confirmations as u64,
                            is_spent: spent_outpoints.contains(&outpoint),
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();

        Ok(utxos)
    }

    async fn find_tx(&self, txid: &Txid) -> Result<Option<Transaction>, Error> {
        let option = self.client.get_tx(txid).await.map_err(Error::consumer)?;
        Ok(option)
    }

    async fn get_tx_status(&self, txid: &Txid) -> Result<TxStatus, Error> {
        let info = self
            .client
            .get_tx_info(txid)
            .await
            .map_err(Error::consumer)?;

        Ok(TxStatus {
            confirmed_at: info.and_then(|s| s.status.block_time.map(|t| t as i64)),
        })
    }

    async fn get_output_status(&self, txid: &Txid, vout: u32) -> Result<SpendStatus, Error> {
        let status = self
            .client
            .get_output_status(txid, vout as u64)
            .await
            .map_err(Error::consumer)?;

        Ok(SpendStatus {
            spend_txid: status.as_ref().and_then(|s| s.txid),
        })
    }

    async fn broadcast(&self, tx: &Transaction) -> Result<(), Error> {
        self.client.broadcast(tx).await.map_err(Error::consumer)?;
        Ok(())
    }

    /// Feerate (sat/vB) to confirm within [`FEE_TARGET_BLOCKS`]. Chains
    /// without estimates, like a fresh regtest, get the relay minimum.
    async fn get_fee_rate(&self) -> Result<f64, Error> {
        let estimates = self
            .client
            .get_fee_estimates()
            .await
            .map_err(Error::consumer)?;
        let rate = esplora_client::convert_fee_rate(FEE_TARGET_BLOCKS, estimates)
            .map_or(MIN_FEE_RATE, f64::from);
        Ok(rate.max(MIN_FEE_RATE))
    }

    /// Submit a parent and its fee-paying child together, as unilateral
    /// exits do: the parent pays no fee of its own.
    async fn broadcast_package(&self, txs: &[&Transaction]) -> Result<(), Error> {
        let txs: Vec<Transaction> = txs.iter().map(|tx| (*tx).clone()).collect();
        let result = self
            .client
            .submit_package(&txs, None, None)
            .await
            .map_err(Error::consumer)?;
        if result.package_msg == "success" {
            return Ok(());
        }
        let errors: Vec<String> = result
            .tx_results
            .values()
            .filter_map(|tx| {
                tx.error
                    .as_ref()
                    .map(|error| format!("{}: {error}", tx.txid))
            })
            .collect();
        Err(Error::consumer(format!(
            "package rejected ({}): {}",
            result.package_msg,
            errors.join("; ")
        )))
    }
}

/// Blocks within which our onchain transactions should confirm. Most of
/// them are unilateral exits racing a timelock, so aim for a few blocks.
const FEE_TARGET_BLOCKS: usize = 3;
/// Floor of any feerate we use (sat/vB): the default relay minimum.
const MIN_FEE_RATE: f64 = 1.0;

impl EsploraBlockchain {
    pub fn new(url: &str) -> Result<Self, String> {
        let client = esplora_client::Builder::new(url)
            .build_async()
            .map_err(|e| format!("esplora client init ({url}): {e}"))?;
        Ok(Self { client })
    }
}

impl EsploraBlockchain {
    /// Median time past of the chain tip: the median timestamp of its
    /// last 11 blocks, which timelocks measured in time are held against
    /// (BIP113, BIP68), by the chain and by the operator alike. It trails
    /// the wall clock by about six blocks.
    pub async fn tip_time(&self) -> Result<u64, String> {
        let tip_hash = self
            .client
            .get_tip_hash()
            .await
            .map_err(|e| format!("get_tip_hash: {e}"))?;
        let tip = self
            .client
            .get_block_info(&tip_hash)
            .await
            .map_err(|e| format!("get_block_info: {e}"))?;
        Ok(tip.mediantime)
    }

    /// The transaction spending `outpoint` onchain, in the mempool or
    /// confirmed, and the witness of its input; `None` while unspent.
    pub async fn spending_witness(
        &self,
        outpoint: OutPoint,
    ) -> Result<Option<(Txid, Witness)>, String> {
        let status = self
            .client
            .get_output_status(&outpoint.txid, u64::from(outpoint.vout))
            .await
            .map_err(|e| format!("get_output_status: {e}"))?;
        let Some(OutputStatus {
            spent: true,
            txid: Some(txid),
            vin: Some(vin),
            ..
        }) = status
        else {
            return Ok(None);
        };
        let tx = self
            .client
            .get_tx(&txid)
            .await
            .map_err(|e| format!("get_tx: {e}"))?
            .ok_or_else(|| format!("spending transaction {txid} not found"))?;
        let input = usize::try_from(vin)
            .ok()
            .and_then(|vin| tx.input.get(vin))
            .ok_or_else(|| format!("{txid} has no input {vin}"))?;
        Ok(Some((txid, input.witness.clone())))
    }
}
