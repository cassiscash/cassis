//! Everything about payments goes to the host through one listener,
//! rather than a stream per call: every bindings generator supports a
//! plain callback trait.

use crate::types::{IncomingPayment, PaymentStatus, PaymentUpdate, hex};
use cassis_node::db::{Db, Direction, TransactionHash};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::warn;

/// How often the database is looked at for payments that settled in
/// the background.
const WATCH_INTERVAL: Duration = Duration::from_secs(2);

/// Called from the node's threads: hand the work to the host's own
/// thread or event loop and return quickly.
#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
pub trait CassisListener: Send + Sync {
    /// A payment changed state: `pay` started or ended, or one left
    /// pending settled in the background.
    fn on_payment_update(&self, update: PaymentUpdate);

    /// An invoice was paid, or what a gateway took was claimed: the money
    /// is in the host's wallet already.
    fn on_incoming(&self, payment: IncomingPayment);
}

/// The listener, once the host sets one.
#[derive(Clone, Default)]
pub(crate) struct Listener(Arc<RwLock<Option<Arc<dyn CassisListener>>>>);

impl Listener {
    pub fn set(&self, listener: Arc<dyn CassisListener>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Some(listener);
    }

    fn get(&self) -> Option<Arc<dyn CassisListener>> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn payment_update(&self, update: PaymentUpdate) {
        if let Some(listener) = self.get() {
            listener.on_payment_update(update);
        }
    }

    pub fn incoming(&self, payment: IncomingPayment) {
        if let Some(listener) = self.get() {
            listener.on_incoming(payment);
        }
    }
}

/// What the watcher last saw.
#[derive(Default)]
struct Seen {
    /// Hashes of the payments received.
    received: HashSet<[u8; 32]>,
    /// Outgoing HTLCs not claimed nor refunded yet, with their network
    /// and amount.
    pending: HashMap<[u8; 32], (String, u64)>,
}

fn look(db: &Db) -> Result<Seen, orangedb::Error> {
    Ok(Seen {
        received: db
            .transactions()
            .all()?
            .into_iter()
            .filter(|transaction| transaction.direction == Direction::Incoming)
            .map(|transaction| transaction.payment_hash.0)
            .collect(),
        pending: db
            .pending_payments()
            .all()?
            .into_iter()
            .map(|payment| {
                (
                    payment.payment_hash.0,
                    (payment.network, payment.htlc.amount_msat),
                )
            })
            .collect(),
    })
}

/// Report what the node's background work settles: the settlement loop
/// claims and refunds outgoing HTLCs, and COMMITs from payers settle
/// invoices. Both only leave their trace in the database, which this
/// looks at every [`WATCH_INTERVAL`] until the node stops.
pub(crate) async fn watch(db: Arc<Db>, listener: Listener) {
    let mut seen = match look(&db) {
        Ok(seen) => seen,
        Err(error) => {
            warn!("watching payments: {error}");
            Seen::default()
        }
    };
    loop {
        cassis_core::rt::sleep(WATCH_INTERVAL).await;
        let now = match look(&db) {
            Ok(now) => now,
            Err(error) => {
                warn!("watching payments: {error}");
                continue;
            }
        };
        // Every payment received since the last look, also one whose
        // invoice was issued since.
        for hash in now.received.difference(&seen.received) {
            if let Ok(Some(transaction)) = db.transactions().get(TransactionHash(*hash)) {
                listener.incoming(IncomingPayment {
                    payment_hash: hex(hash),
                    amount_msat: transaction.amount_msat,
                    network: transaction.network,
                });
            }
        }
        for (hash, (network, amount_msat)) in &seen.pending {
            if now.pending.contains_key(hash) {
                continue;
            }
            let status = match db.transactions().get(TransactionHash(*hash)) {
                Ok(Some(transaction)) if transaction.direction == Direction::Outgoing => {
                    PaymentStatus::Succeeded {
                        preimage: hex(&transaction.preimage),
                    }
                }
                Ok(_) => PaymentStatus::Refunded,
                Err(error) => {
                    warn!("watching payments: {error}");
                    continue;
                }
            };
            listener.payment_update(PaymentUpdate {
                payment_hash: hex(hash),
                amount_msat: *amount_msat,
                network: network.clone(),
                status,
            });
        }
        seen = now;
    }
}
