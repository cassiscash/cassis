//! Licash network: hash locks at one licash hub.
//!
//! * **Lock**: lock notes at the hub to the payee's licash address,
//!   paid on the preimage of the payment hash until a bitcoin height.
//!   The hub certifies the lock; its proposal id is the descriptor.
//! * **Verify**: the hub shows the lock, certified and unsettled, paying
//!   this wallet at least the amount under the hash, until a height the
//!   expiry does not reach.
//! * **Claim**: reveal the preimage to the hub, which issues the notes.
//! * **Watch**: the hub settles the lock, paid with the preimage or
//!   refunded.
//! * **Refund**: the hub refunds a lock expired at depth by itself; the
//!   wallet takes the refund as it follows the lock.
//!
//! Expiries are bitcoin heights, the hub's: unix expiries are turned into
//! heights at the chain's block time, as fedimint does.
//!
//! The wallet is a licash wallet file, `<data_dir>/wallet.sqlite`, whose
//! seed is derived from the BIP39 seed. It records every lock before its
//! hub hears of it, so a lock whose funding a restart interrupted is
//! followed, and refunded, by upkeep.

mod transport;

use async_trait::async_trait;
use cassis_core::keys::Mnemonic;
use cassis_core::{
    Bytes32, Htlc, HtlcDescriptor, InvoiceTarget, LicashAddress, Network, NetworkError, NetworkId,
    OutgoingState, unix_now,
};
use licash::address::Address;
use licash_wallet::{CLAIM_MARGIN, Error, LockState, Msat};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;
use tracing::{Span, info};
pub use transport::HttpTransport;

pub type Wallet = licash_wallet::Wallet<HttpTransport>;

/// Domain separator of the licash seed, hashed with the BIP39 seed.
const SEED_DOMAIN: &[u8] = b"cassis/licash/seed/v1";
/// Blocks a lock's expiry adds over the expiry's blocks and the claim
/// margin, so the hub's scan moving on before the payee verifies does not
/// fail the check.
const LOCK_MARGIN_BLOCKS: u64 = 2;
/// Blocks of margin a payee needs to get its claim in before the
/// lock's expiry, which may come early.
const INCOMING_MARGIN_BLOCKS: u64 = 4;
/// The least margin, for chains of fast blocks: covers the hub's scan
/// lagging the chain.
const MIN_INCOMING_DELTA_SECS: u64 = 10 * 60;
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(5 * 60);

pub struct LicashAdapter {
    id: NetworkId,
    hub_url: String,
    wallet: Wallet,
    address: LicashAddress,
    span: Span,
}

impl LicashAdapter {
    /// Open the wallet of hub `id` (`licash::<host>`) under `data_dir`,
    /// creating it for the hub's chain the first time.
    pub async fn open(
        id: NetworkId,
        mnemonic: &Mnemonic,
        data_dir: &Path,
        span: &Span,
    ) -> Result<Self, String> {
        let hub_url = id.host_url()?;
        let seed = licash_seed(mnemonic);
        let path = data_dir.join("wallet.sqlite");
        let transport = HttpTransport::new()?;
        let wallet = if path.exists() {
            Wallet::open_with_seed(&path, &seed, transport).map_err(|e| e.to_string())?
        } else {
            let network = transport.hub_network(&hub_url).await?;
            std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
            Wallet::create(&path, &seed, network, transport).map_err(|e| e.to_string())?
        };
        let trusted = wallet.hubs().map_err(|e| e.to_string())?;
        if !trusted.iter().any(|(url, _)| *url == hub_url) {
            wallet
                .add_hub(&hub_url)
                .await
                .map_err(|e| format!("adding hub {hub_url}: {e}"))?;
        }
        let address = LicashAddress(wallet.address().to_bytes());
        Ok(Self {
            span: cassis_core::network_span(span, &id),
            id,
            hub_url,
            wallet,
            address,
        })
    }

    pub fn wallet(&self) -> &Wallet {
        &self.wallet
    }

    pub fn hub_url(&self) -> &str {
        &self.hub_url
    }

    /// Notes spendable at the hub, in msat.
    pub fn balance_msat(&self) -> Result<u64, String> {
        Ok(self.balance()?.0)
    }

    /// Notes spendable at the hub, and those held by payments and locks
    /// under way, in msat.
    pub fn balance(&self) -> Result<(u64, u64), String> {
        let balances = self.wallet.balance().map_err(|e| e.to_string())?;
        Ok(balances
            .iter()
            .filter(|b| b.hub == self.hub_url)
            .fold((0, 0), |(available, pending), b| {
                (available + b.available.msat(), pending + b.pending.msat())
            }))
    }

    /// Take `amount_msat` out of the wallet as a bearer note, written as
    /// text anyone holding it may take.
    pub async fn make_bearer(&self, amount_msat: u64) -> Result<String, String> {
        let bearer = self
            .wallet
            .make_bearer(&self.hub_url, Msat::from_msat(amount_msat))
            .await
            .map_err(|e| e.to_string())?;
        bearer
            .text
            .ok_or_else(|| format!("bearer note {} is not in limbo", bearer.id))
    }

    /// Take the bearer note `text` into the wallet. Returns the amount
    /// received, in msat.
    pub async fn take_bearer(&self, text: &str) -> Result<u64, String> {
        let note = text
            .trim()
            .parse::<licash_wallet::BearerNote>()
            .map_err(|e| format!("invalid bearer note: {e}"))?;
        let taken = self
            .wallet
            .take_bearer(&note)
            .await
            .map_err(|e| e.to_string())?;
        Ok(taken.received.amount.msat())
    }

    fn claim_target(&self) -> InvoiceTarget {
        InvoiceTarget::Licash {
            network: self.id.clone(),
            target: self.address,
        }
    }

    fn block_secs(&self) -> u64 {
        u64::from(self.wallet.network().block_seconds())
    }

    /// Blocks until `expiry` (unix seconds), rounded up.
    fn blocks_until(&self, expiry: u64) -> u64 {
        expiry
            .saturating_sub(unix_now())
            .div_ceil(self.block_secs())
    }

    /// The height the hub's scan has reached.
    async fn hub_height(&self) -> Result<u32, NetworkError> {
        let info = self
            .wallet
            .hub_info(&self.hub_url)
            .await
            .map_err(network_error)?;
        info.locks
            .map(|locks| locks.height)
            .ok_or_else(|| NetworkError::network("the hub follows no chain: it takes no locks"))
    }

    /// The lock of an earlier attempt to fund this HTLC, if any is not
    /// given up or refunded.
    fn earlier_lock(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        payee: &Address,
    ) -> Result<Option<licash_wallet::Lock>, NetworkError> {
        let locks = self.wallet.locks().map_err(network_error)?;
        Ok(locks.into_iter().find(|lock| {
            lock.hub == self.hub_url
                && lock.hash == payment_hash.0
                && lock.point.is_none()
                && !lock.tx
                && lock.amount.msat() == amount_msat
                && lock.payee == *payee
                && !matches!(lock.state, LockState::Refunded | LockState::Abandoned(_))
        }))
    }

    async fn follow(&self, lock: &Bytes32) -> Result<licash_wallet::Lock, NetworkError> {
        self.wallet
            .follow_lock(&lock.to_string())
            .await
            .map_err(network_error)
    }
}

/// The licash wallet's seed: `SHA-256(SEED_DOMAIN || BIP39 seed)`.
pub fn licash_seed(mnemonic: &Mnemonic) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SEED_DOMAIN);
    hasher.update(mnemonic.to_seed(""));
    hasher.finalize().into()
}

fn lock_of(descriptor: &HtlcDescriptor) -> Result<(Bytes32, LicashAddress), NetworkError> {
    match descriptor {
        HtlcDescriptor::Licash { lock, target } => Ok((*lock, *target)),
        _ => Err(NetworkError::invalid("not a licash lock")),
    }
}

fn network_error(error: Error) -> NetworkError {
    match error {
        Error::Unavailable { .. } | Error::Pending { .. } | Error::Storage(_) => {
            NetworkError::network(error)
        }
        _ => NetworkError::invalid(error),
    }
}

#[async_trait]
impl Network for LicashAdapter {
    fn id(&self) -> NetworkId {
        self.id.clone()
    }

    fn incoming_delta_secs(&self) -> u64 {
        (INCOMING_MARGIN_BLOCKS * self.block_secs()).max(MIN_INCOMING_DELTA_SECS)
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
        if !htlc.descriptor.pays(&self.claim_target()) {
            return Err(NetworkError::invalid("HTLC is not addressed to this node"));
        }
        let (lock, _) = lock_of(&htlc.descriptor)?;
        let incoming = self
            .wallet
            .incoming(&self.hub_url, &lock.to_string())
            .await
            .map_err(network_error)?;
        if incoming.point.is_some() || incoming.hash != htlc.payment_hash.0 {
            return Err(NetworkError::invalid("lock is not under the payment hash"));
        }
        if incoming.amount.msat() < htlc.amount_msat {
            return Err(NetworkError::invalid("lock pays less than the HTLC"));
        }
        if incoming.settled.is_some() {
            return Err(NetworkError::invalid("lock is settled already"));
        }
        let needed =
            u64::from(incoming.height) + self.blocks_until(htlc.expiry) + u64::from(CLAIM_MARGIN);
        if u64::from(incoming.expiry) < needed {
            return Err(NetworkError::invalid("lock expires before the expiry"));
        }
        Ok(())
    }

    async fn claim_incoming_htlc(
        &self,
        htlc: &Htlc,
        preimage: Bytes32,
    ) -> Result<(), NetworkError> {
        let (lock, _) = lock_of(&htlc.descriptor)?;
        let id = lock.to_string();
        info!(parent: &self.span, "revealing preimage to the hub for {}", htlc.payment_hash.short());
        let claimed = self
            .wallet
            .claim_paying(
                &self.hub_url,
                &id,
                &preimage.0,
                Msat::from_msat(htlc.amount_msat),
                None,
            )
            .await;
        match claimed {
            Ok(_) => Ok(()),
            Err(error) => {
                // An earlier attempt whose answer was lost claimed it.
                let incoming = self.wallet.incoming(&self.hub_url, &id).await;
                match incoming {
                    Ok(incoming) if incoming.preimage == Some(preimage.0) => Ok(()),
                    _ => Err(network_error(error)),
                }
            }
        }
    }

    async fn create_outgoing_htlc(
        &self,
        payment_hash: Bytes32,
        amount_msat: u64,
        expiry: u64,
        target: &InvoiceTarget,
    ) -> Result<HtlcDescriptor, NetworkError> {
        let InvoiceTarget::Licash {
            target: receiver, ..
        } = target
        else {
            return Err(NetworkError::invalid(
                "licash locks pay to a licash address",
            ));
        };
        let payee = Address::from_bytes(receiver.as_bytes())
            .map_err(|e| NetworkError::invalid(format!("invalid licash address: {e}")))?;
        let lock = match self.earlier_lock(payment_hash, amount_msat, &payee)? {
            Some(lock) => {
                self.follow(&lock.id.parse().map_err(NetworkError::invalid)?)
                    .await?
            }
            None => {
                let height = u64::from(self.hub_height().await?)
                    + self.blocks_until(expiry)
                    + u64::from(CLAIM_MARGIN)
                    + LOCK_MARGIN_BLOCKS;
                let height = u32::try_from(height)
                    .map_err(|_| NetworkError::invalid("expiry beyond any height"))?;
                let lock = self
                    .wallet
                    .lock(
                        &self.hub_url,
                        &payee,
                        Msat::from_msat(amount_msat),
                        payment_hash.0,
                        Some(height),
                    )
                    .await
                    .map_err(network_error)?;
                info!(
                    parent: &self.span,
                    "locked {amount_msat} msat for {} until height {height}",
                    payment_hash.short()
                );
                lock
            }
        };
        match lock.state {
            LockState::Locked | LockState::Paid(_) => Ok(HtlcDescriptor::Licash {
                lock: lock.id.parse().map_err(NetworkError::invalid)?,
                target: *receiver,
            }),
            LockState::Requested => Err(NetworkError::network(
                "the hub has not certified the lock yet",
            )),
            LockState::Refunded => Err(NetworkError::invalid("the lock was refunded")),
            LockState::Abandoned(reason) => Err(NetworkError::invalid(format!(
                "the lock was given up: {reason}"
            ))),
            _ => Err(NetworkError::invalid("the lock is in an unknown state")),
        }
    }

    async fn check_outgoing_htlc(&self, htlc: &Htlc) -> Result<OutgoingState, NetworkError> {
        let (lock, _) = lock_of(&htlc.descriptor)?;
        Ok(match self.follow(&lock).await?.state {
            LockState::Paid(preimage) => OutgoingState::Claimed(Bytes32(preimage)),
            LockState::Refunded | LockState::Abandoned(_) => OutgoingState::Refunded,
            _ => OutgoingState::Pending,
        })
    }

    async fn refund_outgoing_htlc(&self, htlc: &Htlc) -> Result<(), NetworkError> {
        let (lock, _) = lock_of(&htlc.descriptor)?;
        match self.follow(&lock).await?.state {
            LockState::Refunded | LockState::Abandoned(_) => Ok(()),
            LockState::Paid(_) => Err(NetworkError::invalid("the lock was paid")),
            _ => Err(NetworkError::network(
                "the hub refunds the lock once it expired at depth",
            )),
        }
    }

    async fn can_send(&self, amount_msat: u64) -> Result<(), NetworkError> {
        self.wallet
            .lock_fee(&self.hub_url, Msat::from_msat(amount_msat))
            .map(|_| ())
            .map_err(network_error)
    }

    /// Claims are paid from the claimed notes.
    async fn can_receive(&self, _amount_msat: u64) -> Result<(), NetworkError> {
        Ok(())
    }

    fn maintenance_interval(&self) -> Option<Duration> {
        Some(MAINTENANCE_INTERVAL)
    }

    /// Take on the payments and locks under way, refunds included.
    async fn maintain(&self) -> Result<(), NetworkError> {
        self.wallet
            .resume()
            .await
            .map(|_| ())
            .map_err(network_error)
    }
}
