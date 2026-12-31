//! Ark network at a Second-style Ark server, through a
//! [bark](https://gitlab.com/ark-bitcoin/bark) wallet.
//!
//! HTLCs are bark's HTLC VTXOs, between two users with the server as a
//! neutral cosigner:
//!
//! * **Lockup**: the sender's wallet turns its VTXOs into HTLC VTXOs,
//!   offchain. The server delivers them to nobody, so the descriptor
//!   carries them whole.
//! * **Claim**: the receiver reveals the preimage to the server, which
//!   cosigns the claim and gives the preimage to the sender.
//! * **Refund**: the server cosigns it once the chain is past the HTLC's
//!   expiry, a bitcoin height. bark takes it by itself when it syncs.
//! * **Exit**: when the server does not cosign in time, bark publishes
//!   the HTLC VTXOs, their fees paid by the on-chain wallet, and
//!   [`Network::maintain`] sweeps them to it once they can be spent.
//!
//! **Timing.** A receiver can only exit with a claim if it starts the
//! server's exit delay before the HTLC expires, 144 blocks by default, and
//! bark gives up on the server for good at that point. This network's
//! incoming delta covers it, over a day. A VTXO expires too, after which
//! the server may sweep it: senders only lock coins that leave them the
//! time to exit after the HTLC's expiry.
//!
//! The server cosigns no refund of an HTLC that is on-chain, so a receiver
//! who exits it around its expiry can claim until the sender's own exit
//! delay is over. bark would only exit when the VTXO is about to expire:
//! [`Network::check_outgoing_htlc`] does it as soon as it can, and this
//! network's outgoing lag covers the delay.

mod store;

use async_trait::async_trait;
use bark::ark::bitcoin::constants::genesis_block;
use bark::ark::bitcoin::{self, Amount, Network as BitcoinNetwork};
use bark::ark::lightning::{PaymentHash, Preimage};
use bark::ark::vtxo::{Full, HtlcVtxoPolicy};
use bark::ark::{ProtocolEncoding, Vtxo, VtxoId};
use bark::exit::{ExitState, ExitVtxo};
use bark::lightning_invoice::Bolt11Invoice;
use bark::movement::{Movement, MovementStatus};
use bark::onchain::OnchainWallet;
use bark::subsystem::Subsystem;
use bark::vtxo::{VtxoLockHolder, VtxoStateKind, VtxoValidationError};
use bark::{AutoRefreshStrategy, Config, OpenWalletArgs, Wallet, WalletSeed};
use cassis_core::keys::Mnemonic;
use cassis_core::{
    Bytes32, Htlc, HtlcDescriptor, InvoiceTarget, MSAT_PER_SAT, Network, NetworkError, NetworkId,
    OutgoingState, PubKey, sats_for_msat, unix_now,
};
use std::collections::HashSet;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};
use tracing::{Span, debug, info, warn};

/// Second's public mainnet server.
pub const MAINNET_SERVER_URL: &str = "https://ark.second.tech";
/// Second's public signet server.
pub const SIGNET_SERVER_URL: &str = "https://ark.signet.2nd.dev";
const MAINNET_ESPLORA_URL: &str = "https://mempool.second.tech/api";
const SIGNET_ESPLORA_URL: &str = "https://esplora.signet.2nd.dev";

const BLOCK_SECS: u64 = 600;
/// Blocks an HTLC's expiry adds over its unix expiry, so that blocks
/// found before the receiver verifies it do not fail the check.
const EXPIRY_SLACK_BLOCKS: u32 = 3;
/// Blocks added to the time an exit takes, as blocks can come early.
const EXIT_SLACK_BLOCKS: u32 = 24;
/// The smallest output that can be exited on-chain.
const DUST_SATS: u64 = 330;
/// The key payers lock HTLCs to.
const CLAIM_KEY_INDEX: u32 = 0;
/// Holds coins that expire too early for the HTLC being funded.
const SHORT_LIVED_LOCK: &str = "cassis-short-lived";
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(10 * 60);

fn wallet_error(error: impl std::fmt::Display) -> NetworkError {
    NetworkError::network(format!("bark: {error:#}"))
}

pub struct BarkAdapter {
    id: NetworkId,
    wallet: Wallet,
    network: BitcoinNetwork,
    claim_key: PubKey,
    /// The server's delay between the exit of a VTXO and its spend.
    exit_delta: u32,
    /// Blocks between the server failing and an exited VTXO being spent.
    exit_blocks: u32,
    /// Blocks a VTXO of the server's rounds lives.
    vtxo_lifetime: u32,
    /// Held while coins are picked for an HTLC.
    funding: Mutex<()>,
    span: Span,
}

impl BarkAdapter {
    /// Open (or create) the wallet of `id` in `datadir`, its keys derived
    /// from `mnemonic` the way bark does. `id` is `bark`, `bark::signet`
    /// or `bark::<host>`, which needs an `esplora_url`.
    pub async fn open(
        id: NetworkId,
        mnemonic: &Mnemonic,
        datadir: &Path,
        esplora_url: Option<&str>,
        span: &Span,
    ) -> Result<Self, String> {
        // Several providers are compiled in, so rustls cannot pick one.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (server_url, esplora_url, network) = match id.param() {
            None => (
                MAINNET_SERVER_URL.to_string(),
                esplora_url.unwrap_or(MAINNET_ESPLORA_URL),
                BitcoinNetwork::Bitcoin,
            ),
            Some("signet") => (
                SIGNET_SERVER_URL.to_string(),
                esplora_url.unwrap_or(SIGNET_ESPLORA_URL),
                BitcoinNetwork::Signet,
            ),
            Some(_) => {
                let esplora_url =
                    esplora_url.ok_or_else(|| format!("{id} needs an esplora URL"))?;
                (id.host_url()?, esplora_url, chain_of(esplora_url).await?)
            }
        };
        let config = Config {
            server_address: server_url.clone(),
            esplora_address: Some(esplora_url.to_string()),
            // The other strategy makes maintenance wait for a round.
            auto_refresh_strategy: AutoRefreshStrategy::Delegated,
            ..Config::network_default(network)
        };
        let error = |e: &dyn std::fmt::Display| format!("open bark wallet: {e:#}");
        std::fs::create_dir_all(datadir).map_err(|e| error(&e))?;
        let seed = mnemonic.to_seed("");
        let persister = store::open(&datadir.join("bark.redb")).map_err(|e| error(&e))?;
        let onchain = OnchainWallet::load_or_create(network, seed, persister.clone())
            .await
            .map_err(|e| error(&e))?;
        let unscanned = onchain.latest_checkpoint().height() == 0;
        let onchain = Arc::new(RwLock::new(onchain));
        let wallet = Wallet::open(
            network,
            WalletSeed::new_from_seed(network, &seed),
            config,
            OpenWalletArgs {
                datadir: Some(datadir.to_path_buf()),
                persister: Some(persister),
                onchain: Some(onchain.clone()),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| error(&e))?;
        if unscanned {
            onchain
                .write()
                .await
                .initial_wallet_scan(wallet.chain(), None)
                .await
                .map_err(|e| error(&e))?;
        }
        wallet
            .release_action_locks(&SHORT_LIVED_LOCK.to_string())
            .await
            .map_err(|e| error(&e))?;
        let ark_info = wallet
            .require_ark_info()
            .await
            .map_err(|e| format!("Ark server {server_url}: {e:#}"))?;
        let claim_key = claim_key(&wallet).await?;
        let exit_delta = ark_info.vtxo_exit_delta.to_u32();
        let adapter = Self {
            span: cassis_core::network_span(span, &id),
            id,
            network,
            claim_key,
            exit_delta,
            exit_blocks: exit_delta + wallet.config().vtxo_exit_margin.to_u32() + EXIT_SLACK_BLOCKS,
            vtxo_lifetime: ark_info.vtxo_lifetime.to_u32(),
            funding: Mutex::new(()),
            wallet,
        };
        debug!(
            parent: &adapter.span,
            "bark wallet ready: server={server_url} exit={} blocks, board confirmations {}",
            adapter.exit_blocks,
            ark_info.required_board_confirmations
        );
        Ok(adapter)
    }

    /// Sats that can be sent right now, the others in the Ark (waiting for
    /// a refresh or in flight), and those of the on-chain wallet.
    pub async fn balance_sats(&self) -> Result<(u64, u64, u64), NetworkError> {
        self.wallet.sync().await;
        self.wallet.sync_onchain().await.map_err(wallet_error)?;
        let balance = self.wallet.balance().await.map_err(wallet_error)?.summary();
        let onchain = self.onchain()?.read().await.balance().await;
        Ok((
            balance.spendable.to_sat(),
            balance.total.to_sat() - balance.spendable.to_sat(),
            onchain.to_sat(),
        ))
    }

    /// New Ark and on-chain addresses of the wallet.
    pub async fn new_addresses(&self) -> Result<(String, String), NetworkError> {
        let ark = self.wallet.new_address().await.map_err(wallet_error)?;
        let onchain = self.onchain()?.write().await.address().await;
        Ok((ark.to_string(), onchain.map_err(wallet_error)?.to_string()))
    }

    /// Move the whole on-chain balance into the Ark. The coins are
    /// spendable once the returned transaction confirms.
    pub async fn onboard(&self) -> Result<String, NetworkError> {
        self.wallet.sync_onchain().await.map_err(wallet_error)?;
        let board = self.wallet.board_all().await.map_err(wallet_error)?;
        Ok(board.funding_tx.compute_txid().to_string())
    }

    /// Send `sats` to an Ark address, else on-chain to a bitcoin address
    /// of the server's chain. Returns the txid of an on-chain send.
    pub async fn send(&self, to: &str, sats: u64) -> Result<Option<String>, NetworkError> {
        let amount = Amount::from_sat(sats);
        if let Ok(address) = bark::ark::Address::from_str(to.trim()) {
            self.wallet
                .send_arkoor_payment(&address, amount)
                .await
                .map_err(wallet_error)?;
            return Ok(None);
        }
        let address = bitcoin::Address::from_str(to.trim())
            .map_err(|e| NetworkError::invalid(format!("not an Ark or bitcoin address: {e}")))?
            .require_network(self.network)
            .map_err(NetworkError::invalid)?;
        let offboard = self
            .wallet
            .send_onchain(address, amount)
            .await
            .map_err(wallet_error)?;
        Ok(Some(offboard.txid.to_string()))
    }

    /// Pay `invoice` through the server, waiting until it settles or fails.
    pub async fn pay_invoice(&self, invoice: &str) -> Result<(), NetworkError> {
        let invoice = Bolt11Invoice::from_str(invoice.trim()).map_err(NetworkError::invalid)?;
        self.wallet
            .pay_lightning_invoice(invoice, None, true)
            .await
            .map_err(wallet_error)?;
        Ok(())
    }

    /// An invoice of `sats` to fund the wallet over Lightning.
    pub async fn funding_invoice(&self, sats: u64) -> Result<String, NetworkError> {
        let invoice = self
            .wallet
            .bolt11_invoice_builder()
            .amount(Amount::from_sat(sats))
            .description("cassis".to_string())
            .build()
            .await
            .map_err(wallet_error)?;
        Ok(invoice.to_string())
    }

    /// Drive the receive of a funding invoice until it is claimed.
    pub async fn claim_funding(&self, invoice: &str) -> Result<(), NetworkError> {
        let invoice = Bolt11Invoice::from_str(invoice).map_err(NetworkError::invalid)?;
        self.wallet
            .try_claim_lightning_receive(PaymentHash::from(&invoice), true)
            .await
            .map_err(wallet_error)?;
        Ok(())
    }

    fn onchain(&self) -> Result<Arc<RwLock<dyn bark::onchain::OnchainWalletTrait>>, NetworkError> {
        self.wallet
            .onchain()
            .ok_or_else(|| NetworkError::network("no on-chain wallet"))
    }

    async fn tip(&self) -> Result<u32, NetworkError> {
        let tip = self.wallet.chain().tip().await.map_err(wallet_error)?;
        Ok(tip.to_u32())
    }

    /// The movement bark keeps of the HTLC made of `vtxos`: `send` for the
    /// one we funded, `receive` for the one we claim.
    async fn movement(
        &self,
        kind: &str,
        vtxos: &[Vtxo<Full>],
    ) -> Result<Option<Movement>, NetworkError> {
        let ids: HashSet<String> = vtxos.iter().map(|vtxo| vtxo.id().to_string()).collect();
        let movements = self.wallet.history().await.map_err(wallet_error)?;
        Ok(movements
            .into_iter()
            .filter(|m| m.subsystem.is_subsystem(Subsystem::HTLC) && m.subsystem.kind == kind)
            .filter(|m| {
                m.metadata
                    .get("htlc_vtxos")
                    .and_then(|held| held.as_array())
                    .is_some_and(|held| {
                        held.iter()
                            .any(|id| id.as_str().is_some_and(|id| ids.contains(id)))
                    })
            })
            .max_by_key(|m| m.id))
    }

    /// The preimage an on-chain spend of `vtxo` revealed.
    async fn onchain_preimage(
        &self,
        vtxo: &Vtxo<Full>,
        payment_hash: PaymentHash,
    ) -> Result<Option<Preimage>, NetworkError> {
        let chain = self.wallet.chain();
        let outpoint = vtxo.point();
        #[allow(deprecated)] // slow on bitcoind only
        let spends = chain
            .txs_spending_inputs([outpoint], 0.into())
            .await
            .map_err(wallet_error)?;
        let Some((txid, _)) = spends.get(&outpoint) else {
            return Ok(None);
        };
        let spend = chain
            .get_tx(txid)
            .await
            .map_err(wallet_error)?
            .ok_or_else(|| NetworkError::network(format!("{txid} is missing")))?;
        Ok(spend
            .input
            .iter()
            .filter(|input| input.previous_output == outpoint)
            .flat_map(|input| input.witness.iter())
            .find_map(|item| preimage_of(item, payment_hash)))
    }

    /// What became on-chain of an HTLC of ours that was not settled with
    /// the server. Exits it once expired, if the receiver published it.
    async fn onchain_state(
        &self,
        vtxos: &[Vtxo<Full>],
        policy: &HtlcVtxoPolicy,
    ) -> Result<OutgoingState, NetworkError> {
        let exits = self.wallet.exit_mgr();
        let expired = self.tip().await? > policy.htlc_expiry.to_u32();
        let mut refunded = true;
        for vtxo in vtxos {
            if let Some(preimage) = self.onchain_preimage(vtxo, policy.payment_hash).await? {
                return Ok(OutgoingState::Claimed(Bytes32(preimage.into())));
            }
            let exit = exits
                .get_exit_status(vtxo.id(), false, false)
                .await
                .map_err(wallet_error)?;
            refunded &= matches!(&exit, Some(exit) if matches!(exit.state, ExitState::Claimed(_)));
            if exit.is_none()
                && expired
                && self
                    .wallet
                    .chain()
                    .tx_confirmed(vtxo.point().txid)
                    .await
                    .map_err(wallet_error)?
                    .is_some()
            {
                warn!(
                    parent: &self.span,
                    "the receiver published expired HTLC VTXO {}: refunding it on-chain",
                    vtxo.id()
                );
                exits
                    .start_exit_for_vtxos_including_non_standard(&[vtxo.to_bare()])
                    .await
                    .map_err(wallet_error)?;
            }
        }
        Ok(match refunded {
            true => OutgoingState::Refunded,
            false => OutgoingState::Pending,
        })
    }

    /// Whether we already claimed `vtxos`, with the server or on-chain.
    async fn is_claimed(
        &self,
        vtxos: &[Vtxo<Full>],
        payment_hash: PaymentHash,
    ) -> Result<bool, NetworkError> {
        let Some(movement) = self.movement("receive", vtxos).await? else {
            return Ok(false);
        };
        if movement.status == MovementStatus::Successful {
            return Ok(true);
        }
        if movement.exited_vtxos.is_empty() {
            return Ok(false);
        }
        for vtxo in vtxos {
            if self.onchain_preimage(vtxo, payment_hash).await?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Move exits under way along, and sweep the exited VTXOs that can be
    /// spent to the on-chain wallet.
    async fn progress_exits(&self) -> Result<(), NetworkError> {
        let exits = self.wallet.exit_mgr();
        self.wallet.sync_exits().await.map_err(wallet_error)?;
        if exits.has_pending_exits().await {
            self.wallet.sync_onchain().await.map_err(wallet_error)?;
            self.wallet.progress_exits().await.map_err(wallet_error)?;
        }
        for exit in exits.list_claimable().await {
            let id = exit.id();
            match self.sweep(exit).await {
                Ok(txid) => info!(parent: &self.span, "swept exited VTXO {id} in {txid}"),
                Err(error) => warn!(parent: &self.span, "sweeping exited VTXO {id}: {error}"),
            }
        }
        Ok(())
    }

    async fn sweep(&self, exit: ExitVtxo) -> Result<bitcoin::Txid, NetworkError> {
        let address = self.onchain()?.write().await.address().await;
        let sweep = self
            .wallet
            .exit_mgr()
            .drain_exits(&[exit], &self.wallet, address.map_err(wallet_error)?, None)
            .await
            .map_err(wallet_error)?
            .extract_tx()
            .map_err(wallet_error)?;
        self.wallet
            .chain()
            .broadcast_tx(&sweep)
            .await
            .map_err(wallet_error)?;
        Ok(sweep.compute_txid())
    }

    /// Fund an HTLC expiring at height `htlc_expiry` with coins that leave
    /// the time to exit after it. bark itself only wants coins that expire
    /// no sooner than the HTLC.
    async fn fund(
        &self,
        amount: Amount,
        claim_key: bitcoin::secp256k1::PublicKey,
        payment_hash: PaymentHash,
        htlc_expiry: u32,
    ) -> Result<Vec<Vtxo<Full>>, NetworkError> {
        let _funding = self.funding.lock().await;
        let lock = SHORT_LIVED_LOCK.to_string();
        // Left locked if a previous call was dropped.
        self.wallet
            .release_action_locks(&lock)
            .await
            .map_err(wallet_error)?;

        let needed_expiry = htlc_expiry.saturating_add(self.exit_blocks);
        let coins = self.wallet.spendable_vtxos().await.map_err(wallet_error)?;
        let (lasting, short): (Vec<_>, Vec<_>) = coins
            .iter()
            .partition(|coin| coin.expiry_height().to_u32() >= needed_expiry);
        if lasting.iter().map(|coin| coin.amount()).sum::<Amount>() < amount {
            if coins.iter().map(|coin| coin.amount()).sum::<Amount>() < amount {
                return Err(NetworkError::invalid("not enough spendable coins"));
            }
            self.wallet
                .request_delegated_refresh(short.iter().map(|coin| coin.id()).collect(), None)
                .await
                .map_err(wallet_error)?;
            return Err(NetworkError::network(
                "the coins expire too soon for this HTLC: refreshing them in the next round",
            ));
        }

        let at_risk: Vec<VtxoId> = short
            .iter()
            .filter(|coin| coin.expiry_height().to_u32() >= htlc_expiry)
            .map(|coin| coin.id())
            .collect();
        if !at_risk.is_empty() {
            let holder = VtxoLockHolder::Action { id: lock.clone() };
            self.wallet
                .lock_vtxos(&at_risk, Some(holder))
                .await
                .map_err(wallet_error)?;
        }
        let funded = self
            .wallet
            .create_htlc(amount, claim_key, payment_hash, htlc_expiry.into())
            .await
            .map_err(wallet_error);
        if let Err(error) = self.wallet.release_action_locks(&lock).await {
            debug!(parent: &self.span, "releasing short-lived coins: {error:#}");
        }
        funded
    }
}

#[async_trait]
impl Network for BarkAdapter {
    fn id(&self) -> NetworkId {
        self.id.clone()
    }

    /// The time to claim on-chain when the server stops cooperating.
    fn incoming_delta_secs(&self) -> u64 {
        u64::from(self.exit_blocks) * BLOCK_SECS
    }

    async fn receive_target(
        &self,
        _payment_hash: Bytes32,
        _amount_msat: u64,
        _expiry: u64,
    ) -> Result<InvoiceTarget, NetworkError> {
        Ok(InvoiceTarget::Bark {
            network: self.id.clone(),
            target: self.claim_key,
        })
    }

    async fn cancel_receive(&self, _payment_hash: Bytes32) -> Result<(), NetworkError> {
        Ok(())
    }

    async fn verify_incoming_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        let (vtxos, policy) = parse_htlc(htlc)?;
        if policy.claim_pubkey.serialize() != *self.claim_key.as_bytes() {
            return Err(NetworkError::invalid("HTLC is not addressed to this node"));
        }
        for vtxo in &vtxos {
            if let Ok(known) = self.wallet.get_vtxo_by_id(vtxo.id()).await
                && known.state.kind() == VtxoStateKind::Spent
            {
                return Err(NetworkError::invalid("HTLC is already spent"));
            }
        }
        self.verify_htlc(htlc).await
    }

    /// Before its expiry an HTLC VTXO can only be spent with the preimage,
    /// by its receiver, so there is no spend to look for.
    async fn verify_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        let (vtxos, policy) = parse_htlc(htlc)?;
        let amount: Amount = vtxos.iter().map(|vtxo| vtxo.amount()).sum();
        if amount.to_sat() < sats_for_msat(htlc.amount_msat) {
            return Err(NetworkError::invalid(format!(
                "HTLC locks {amount}, less than it should"
            )));
        }
        let htlc_expiry = policy.htlc_expiry.to_u32();
        let needed = u64::from(self.tip().await?) + blocks_until(htlc.expiry);
        if u64::from(htlc_expiry) < needed {
            return Err(NetworkError::invalid(format!(
                "HTLC expires at height {htlc_expiry}, before {needed}"
            )));
        }
        // A longer delay would eat into the receiver's time to exit.
        if policy.claim_exit_delta.to_u32() > self.exit_delta {
            return Err(NetworkError::invalid(
                "HTLC delays exits longer than the server does",
            ));
        }
        let ark_info = self.wallet.require_ark_info().await.map_err(wallet_error)?;
        for vtxo in &vtxos {
            if vtxo.server_pubkey() != ark_info.server_pubkey {
                return Err(NetworkError::invalid("HTLC is at another server"));
            }
            if vtxo.expiry_height() < policy.htlc_expiry {
                return Err(NetworkError::invalid(
                    "the server can sweep the HTLC before it expires",
                ));
            }
            self.wallet.validate_vtxo(vtxo).await.map_err(|e| match e {
                VtxoValidationError::Chain(e) => wallet_error(e),
                VtxoValidationError::AnchorNotFound => {
                    NetworkError::not_yet("the HTLC's round is not on the chain")
                }
                e => NetworkError::invalid(format!("HTLC VTXO: {e}")),
            })?;
        }
        Ok(())
    }

    async fn claim_incoming_htlc(
        &self,
        htlc: &Htlc,
        preimage: Bytes32,
    ) -> Result<(), NetworkError> {
        let (vtxos, policy) = parse_htlc(htlc)?;
        if let Err(error) = self
            .wallet
            .claim_htlc(&vtxos, Preimage::from(preimage.0))
            .await
            && !self.is_claimed(&vtxos, policy.payment_hash).await?
        {
            return Err(wallet_error(error));
        }
        info!(parent: &self.span, "claimed {}", htlc.payment_hash.short());
        Ok(())
    }

    async fn create_outgoing_htlc(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
        target: &InvoiceTarget,
    ) -> Result<HtlcDescriptor, NetworkError> {
        let InvoiceTarget::Bark { target, .. } = target else {
            return Err(NetworkError::invalid("bark HTLCs are locked to a full key"));
        };
        let claim_key = bitcoin::secp256k1::PublicKey::from_slice(target.as_bytes())
            .map_err(NetworkError::invalid)?;
        let tip = self.tip().await?;
        let blocks = blocks_until(expiry) + u64::from(EXPIRY_SLACK_BLOCKS);
        if blocks + u64::from(self.exit_blocks) > u64::from(self.vtxo_lifetime) {
            return Err(NetworkError::invalid(format!(
                "the server's VTXOs live {} blocks, too few for an HTLC of {blocks}",
                self.vtxo_lifetime
            )));
        }
        let htlc_expiry = tip + blocks as u32;
        let vtxos = self
            .fund(
                Amount::from_sat(sats_for_msat(amount_msat)),
                claim_key,
                PaymentHash::from(payment_hash.0),
                htlc_expiry,
            )
            .await?;
        info!(
            parent: &self.span,
            "locked {amount_msat} msat for {} until height {htlc_expiry}",
            payment_hash.short()
        );
        Ok(HtlcDescriptor::Bark {
            vtxos: vtxos.iter().map(|vtxo| vtxo.serialize_hex()).collect(),
            target: *target,
        })
    }

    async fn check_outgoing_htlc(&self, htlc: &Htlc) -> Result<OutgoingState, NetworkError> {
        let (vtxos, policy) = parse_htlc(htlc)?;
        self.wallet
            .sync_pending_htlcs()
            .await
            .map_err(wallet_error)?;
        let movement = self
            .movement("send", &vtxos)
            .await?
            .ok_or_else(|| NetworkError::invalid("this wallet did not fund the HTLC"))?;
        match movement.status {
            MovementStatus::Successful => {
                let known = self
                    .wallet
                    .htlc_preimage(policy.payment_hash)
                    .await
                    .map_err(wallet_error)?;
                if let Some(preimage) = known {
                    return Ok(OutgoingState::Claimed(Bytes32(preimage.into())));
                }
                match self.onchain_state(&vtxos, &policy).await? {
                    claimed @ OutgoingState::Claimed(_) => Ok(claimed),
                    _ => Err(NetworkError::network(
                        "HTLC was claimed, but the server hides its preimage",
                    )),
                }
            }
            MovementStatus::Pending => {
                let tip = self.tip().await?;
                if tip.saturating_add(self.exit_blocks) < policy.htlc_expiry.to_u32() {
                    return Ok(OutgoingState::Pending);
                }
                self.onchain_state(&vtxos, &policy).await
            }
            _ if movement.exited_vtxos.is_empty() => Ok(OutgoingState::Refunded),
            _ => self.onchain_state(&vtxos, &policy).await,
        }
    }

    /// bark takes the refund as it checks the HTLC.
    async fn refund_outgoing_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        match self.check_outgoing_htlc(htlc).await? {
            OutgoingState::Refunded => Ok(()),
            OutgoingState::Claimed(_) => Err(NetworkError::invalid("the HTLC was claimed")),
            OutgoingState::Pending => Err(NetworkError::network(
                "the HTLC is not refundable until its expiry height has passed",
            )),
        }
    }

    fn min_htlc_msat(&self) -> u64 {
        DUST_SATS * MSAT_PER_SAT
    }

    async fn can_send(&self, amount_msat: u64) -> Result<(), NetworkError> {
        let needed = sats_for_msat(amount_msat);
        let balance = self.wallet.balance().await.map_err(wallet_error)?;
        let available = balance.spendable.to_sat();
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

    /// bark's own upkeep, which settles HTLCs and refreshes VTXOs close to
    /// expiry, and the end of its exits.
    async fn maintain(&self) -> Result<(), NetworkError> {
        let maintained = self.wallet.maintenance().await.map_err(wallet_error);
        self.progress_exits().await?;
        maintained
    }
}

/// The chain an Esplora API serves, by its genesis block.
async fn chain_of(esplora_url: &str) -> Result<BitcoinNetwork, String> {
    let genesis = esplora_client::Builder::new(esplora_url)
        .build_async()
        .map_err(|e| format!("esplora {esplora_url}: {e}"))?
        .get_block_hash(0)
        .await
        .map_err(|e| format!("esplora {esplora_url}: {e}"))?;
    [
        BitcoinNetwork::Bitcoin,
        BitcoinNetwork::Signet,
        BitcoinNetwork::Regtest,
    ]
    .into_iter()
    .find(|network| genesis_block(network).block_hash() == genesis)
    .ok_or_else(|| format!("esplora {esplora_url} serves an unknown chain"))
}

async fn claim_key(wallet: &Wallet) -> Result<PubKey, String> {
    let key = match wallet.peek_keypair(CLAIM_KEY_INDEX).await {
        Ok(key) => key,
        Err(_) => {
            let (key, index) = wallet
                .derive_store_next_keypair()
                .await
                .map_err(|e| format!("bark claim key: {e:#}"))?;
            if index != CLAIM_KEY_INDEX {
                return Err("bark claim key: the wallet has other keys, but not it".into());
            }
            key
        }
    };
    PubKey::from_bytes(key.public_key().serialize()).map_err(|e| format!("bark claim key: {e}"))
}

fn blocks_until(expiry: u64) -> u64 {
    expiry.saturating_sub(unix_now()).div_ceil(BLOCK_SECS)
}

fn preimage_of(item: &[u8], payment_hash: PaymentHash) -> Option<Preimage> {
    let preimage = Preimage::from(<[u8; 32]>::try_from(item).ok()?);
    (preimage.compute_payment_hash() == payment_hash).then_some(preimage)
}

/// The distinct HTLC VTXOs of `htlc` and the one policy they share, which
/// pays the descriptor's target under the payment hash.
fn parse_htlc(htlc: &Htlc) -> Result<(Vec<Vtxo<Full>>, HtlcVtxoPolicy), NetworkError> {
    let HtlcDescriptor::Bark { vtxos, target } = &htlc.descriptor else {
        return Err(NetworkError::invalid("not a bark HTLC"));
    };
    let vtxos = vtxos
        .iter()
        .map(|vtxo| Vtxo::<Full>::deserialize_hex(vtxo))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| NetworkError::invalid(format!("HTLC VTXO: {e}")))?;
    let policy = vtxos
        .first()
        .and_then(|vtxo| vtxo.policy().as_htlc())
        .ok_or_else(|| NetworkError::invalid("no HTLC VTXOs"))?
        .clone();
    if vtxos
        .iter()
        .any(|vtxo| vtxo.policy().as_htlc() != Some(&policy))
    {
        return Err(NetworkError::invalid("the VTXOs are of different HTLCs"));
    }
    let ids: HashSet<VtxoId> = vtxos.iter().map(|vtxo| vtxo.id()).collect();
    if ids.len() != vtxos.len() {
        return Err(NetworkError::invalid("the same VTXO is listed twice"));
    }
    if policy.claim_pubkey.serialize() != *target.as_bytes() {
        return Err(NetworkError::invalid("HTLC does not pay its target"));
    }
    if policy.payment_hash != PaymentHash::from(htlc.payment_hash.0) {
        return Err(NetworkError::invalid("HTLC is for another payment hash"));
    }
    Ok((vtxos, policy))
}
