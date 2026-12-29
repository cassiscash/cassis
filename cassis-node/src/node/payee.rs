//! Payee role: issue invoices, vet PREPARE, claim on COMMIT.

use super::{INLINE_WAIT, Node, db_error, verify_incoming};
use crate::db::{
    Db, Direction, Invoice as StoredInvoice, InvoiceHash, InvoiceState, Transaction,
    TransactionHash,
};
use crate::stored::stored_metadata;
use cassis_core::keys::NodeKeys;
use cassis_core::network::{Htlc, HtlcReceiver, InvoiceTarget, NetworkId, OutgoingState};
use cassis_core::protocol::{
    Commit, Invoice, InvoiceBody, InvoiceNetwork, Metadata, PreparePayee, Response,
};
use cassis_core::{Bytes32, unix_now};
use iroh_base::PublicKey;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

/// A claim started by COMMIT.
pub(super) enum CommitState {
    Claiming,
    /// Kept until a repeated COMMIT reports it.
    Failed(String),
}

/// Build an invoice for `payment_hash`, payable on each of `networks`
/// that can hold an HTLC of `amount_msat` (see
/// [`HtlcReceiver::min_htlc_msat`]), and signed by `keys`, carrying `metadata` back to this node with
/// every PREPARE and COMMIT. Nothing is recorded: whoever calls it
/// answers PREPARE and COMMIT for the hash, with a stored invoice or a
/// [`PreimageReleaser`].
///
/// Needs no running node: the payee endpoint is derived from `keys`.
/// `iroh_relay` is the home relay of the node that will claim it, if
/// known.
#[allow(clippy::too_many_arguments)]
pub async fn build_invoice(
    keys: &NodeKeys,
    iroh_relay: Option<String>,
    networks: &[Arc<dyn HtlcReceiver>],
    payment_hash: Bytes32,
    amount_msat: u64,
    expires_at: u64,
    description: Option<String>,
    metadata: Option<Metadata>,
) -> Result<Invoice, String> {
    if amount_msat == 0 {
        return Err("invoice amount must be positive".into());
    }
    if expires_at <= unix_now() {
        return Err("invoice expiry must be in the future".into());
    }
    if networks.is_empty() {
        return Err("an invoice needs at least one network".into());
    }
    let mut targets = Vec::with_capacity(networks.len());
    // Networks left out because the amount is below their minimum.
    let mut too_small = Vec::new();
    for network in networks {
        let min = network.min_htlc_msat();
        if amount_msat < min {
            too_small.push(format!(
                "{} needs at least {min} msat",
                network.network_id()
            ));
            continue;
        }
        let target = network
            .incoming_target(payment_hash, amount_msat, expires_at)
            .await
            .map_err(|e| format!("cannot receive on {}: {e}", network.network_id()))?;
        targets.push(InvoiceNetwork {
            target,
            incoming_delta_secs: Some(network.incoming_delta_secs()),
        });
    }
    if targets.is_empty() {
        return Err(format!(
            "{amount_msat} msat is too small for every network: {}",
            too_small.join("; ")
        ));
    }
    if !too_small.is_empty() {
        warn!(
            "invoice for {amount_msat} msat leaves out {}",
            too_small.join("; ")
        );
    }
    Ok(Invoice::direct(
        InvoiceBody {
            payment_hash,
            amount_msat,
            expires_at,
            networks: targets,
            description,
            metadata,
            iroh_relay,
        },
        &keys.iroh,
    ))
}

/// Create and record an invoice payable on each of `networks`, carrying
/// `metadata` back to this node with every PREPARE and COMMIT.
///
/// Needs no running node: the payee endpoint is derived from `keys`, so
/// an invoice can be issued while the node that will claim it is
/// offline. `iroh_relay` is that node's home relay, if known.
#[allow(clippy::too_many_arguments)]
pub async fn create_invoice(
    db: &Db,
    keys: &NodeKeys,
    iroh_relay: Option<String>,
    networks: &[Arc<dyn HtlcReceiver>],
    amount_msat: u64,
    expires_at: u64,
    description: Option<String>,
    metadata: Option<Metadata>,
) -> Result<Invoice, String> {
    let preimage = Bytes32::random();
    let payment_hash = preimage.sha256();
    let invoice = build_invoice(
        keys,
        iroh_relay,
        networks,
        payment_hash,
        amount_msat,
        expires_at,
        description,
        metadata,
    )
    .await?;
    db.invoices()
        .insert(&StoredInvoice {
            payment_hash: InvoiceHash(payment_hash.0),
            amount_msat,
            expires_at,
            networks: invoice.body.networks.iter().map(Into::into).collect(),
            description: invoice.body.description.clone(),
            metadata: stored_metadata(&invoice.body.metadata),
            preimage: Some(preimage.0),
            delegation: None,
            state: InvoiceState::Waiting,
            created_at: unix_now(),
            settled_at: None,
        })
        .map_err(db_error)?;
    Ok(invoice)
}

impl Node {
    /// [`build_invoice`] for `payment_hash` on networks of this node,
    /// reachable through this node's endpoint. Nothing is recorded: set
    /// a [`PreimageReleaser`](super::PreimageReleaser) to be paid it.
    pub async fn build_invoice(
        &self,
        networks: &[NetworkId],
        payment_hash: Bytes32,
        amount_msat: u64,
        expires_at: u64,
        description: Option<String>,
        metadata: Option<Metadata>,
    ) -> Result<Invoice, String> {
        let networks = networks
            .iter()
            .map(|id| self.receiver(id))
            .collect::<Result<Vec<_>, _>>()?;
        let relay = self.0.transport.home_relay().await;
        build_invoice(
            &self.0.keys,
            relay,
            &networks,
            payment_hash,
            amount_msat,
            expires_at,
            description,
            metadata,
        )
        .await
    }

    /// [`create_invoice`] on networks of this node, reachable through
    /// this node's endpoint.
    pub async fn create_invoice(
        &self,
        networks: &[NetworkId],
        amount_msat: u64,
        expires_at: u64,
        description: Option<String>,
        metadata: Option<Metadata>,
    ) -> Result<Invoice, String> {
        let networks = networks
            .iter()
            .map(|id| self.receiver(id))
            .collect::<Result<Vec<_>, _>>()?;
        let relay = self.0.transport.home_relay().await;
        create_invoice(
            self.db(),
            &self.0.keys,
            relay,
            &networks,
            amount_msat,
            expires_at,
            description,
            metadata,
        )
        .await
    }

    /// Whether this node expects the HTLC `prepare` announces. Nothing
    /// is reserved: COMMIT checks everything again.
    pub(super) async fn prepare_payee(&self, prepare: PreparePayee) -> Result<(), String> {
        let hash = prepare.payment_hash;
        let result = self.check_prepare_payee(&prepare).await;
        match &result {
            Ok(()) => info!(
                "PREPARE {} accepted as payee on {}",
                hash.short(),
                prepare.network
            ),
            Err(reason) => warn!("PREPARE {} rejected as payee: {reason}", hash.short()),
        }
        result
    }

    async fn check_prepare_payee(&self, prepare: &PreparePayee) -> Result<(), String> {
        let Some(record) = self.recorded_invoice(&prepare.payment_hash)? else {
            return self.check_prepare_released(prepare).await;
        };
        if record.state == InvoiceState::Settled {
            return Err("invoice already paid".into());
        }
        self.payable_on(&record, &prepare.network, prepare.expiry)
            .map(|_| ())
    }

    /// PREPARE for a hash without a stored invoice: the releaser decides.
    async fn check_prepare_released(&self, prepare: &PreparePayee) -> Result<(), String> {
        let releaser = self.preimage_releaser().ok_or("unknown invoice")?;
        let network = self.receiver(&prepare.network)?;
        self.claim_by(network.as_ref(), prepare.expiry)?;
        if releaser.accept(prepare).await {
            Ok(())
        } else {
            Err("the payment is not expected".into())
        }
    }

    /// The time by which the claim of an HTLC on `network` expiring at
    /// `expiry` must start.
    fn claim_by(&self, network: &dyn HtlcReceiver, expiry: u64) -> Result<u64, String> {
        let claim_by = expiry.saturating_sub(network.incoming_delta_secs());
        if claim_by <= unix_now() {
            return Err("HTLC expires too soon to claim it".into());
        }
        Ok(claim_by)
    }

    /// What paying `record` with an HTLC on `network` expiring at
    /// `expiry` needs: the invoice's target there, the network, and the
    /// time by which the claim must start. Fails when the invoice or
    /// the HTLC would not allow claiming.
    fn payable_on(
        &self,
        record: &StoredInvoice,
        network: &NetworkId,
        expiry: u64,
    ) -> Result<(InvoiceTarget, Arc<dyn HtlcReceiver>, u64), String> {
        if record.state == InvoiceState::Expired || record.expires_at <= unix_now() {
            return Err("invoice expired".into());
        }
        let entry = record
            .networks
            .iter()
            .find(|entry| entry.target.network() == network.0)
            .ok_or_else(|| format!("invoice is not payable on {network}"))?;
        let target = InvoiceNetwork::try_from(entry)?.target;
        let network = self.receiver(network)?;
        // The invoice carries the minimum margin this payee needs; any
        // later expiry is fine. The claim itself must still start before
        // the HTLC expires.
        let incoming_delta = entry
            .incoming_delta_secs
            .unwrap_or_else(|| network.incoming_delta_secs())
            .max(network.incoming_delta_secs());
        let claim_by = expiry.saturating_sub(incoming_delta);
        if claim_by <= unix_now() {
            return Err("HTLC expires too soon to claim it".into());
        }
        Ok((target, network, claim_by))
    }

    /// Start claiming the HTLC of `commit`, or report on a claim
    /// already started: [`Response::Committed`] once claimed,
    /// [`Response::Pending`] while the HTLC is not final yet.
    pub(super) async fn commit(&self, commit: Commit, peer: PublicKey) -> Response {
        let hash = commit.payment_hash;
        let start = {
            let mut commits = self.0.commits.lock().unwrap_or_else(|e| e.into_inner());
            match commits.get(&hash) {
                Some(CommitState::Claiming) => false,
                Some(CommitState::Failed(_)) => false,
                None => {
                    commits.insert(hash, CommitState::Claiming);
                    true
                }
            }
        };
        if start {
            self.spawn(self.clone().claim(commit, peer));
        }
        // Answer right away when claiming is quick.
        let deadline = web_time::Instant::now() + INLINE_WAIT;
        loop {
            let preimage = self
                .invoice(&hash)
                .ok()
                .filter(|record| record.state == InvoiceState::Settled)
                .and_then(|record| record.preimage)
                .map(Bytes32)
                .or_else(|| self.received_preimage(&hash));
            if let Some(preimage) = preimage {
                return Response::Committed(preimage);
            }
            {
                let mut commits = self.0.commits.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(CommitState::Failed(reason)) = commits.get(&hash) {
                    // Reported once; a corrected COMMIT may start over.
                    let reason = reason.clone();
                    commits.remove(&hash);
                    return Response::Error(reason);
                }
            }
            if web_time::Instant::now() >= deadline {
                return Response::Pending;
            }
            cassis_core::rt::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Verify the HTLC of `commit`, waiting while it is not final yet,
    /// and claim it.
    async fn claim(self, commit: Commit, peer: PublicKey) {
        let hash = commit.payment_hash;
        let outcome = self.try_claim(commit, peer).await;
        let mut commits = self.0.commits.lock().unwrap_or_else(|e| e.into_inner());
        match outcome {
            Ok(()) => {
                commits.remove(&hash);
            }
            Err(reason) => {
                warn!("COMMIT {} failed: {reason}", hash.short());
                commits.insert(hash, CommitState::Failed(reason));
            }
        }
    }

    async fn try_claim(&self, commit: Commit, peer: PublicKey) -> Result<(), String> {
        let key = commit.payment_hash.to_string();
        let _busy = self
            .busy(format!("invoice:{key}"))
            .ok_or("this invoice is already being claimed")?;
        let Some(record) = self.recorded_invoice(&commit.payment_hash)? else {
            return self.try_claim_released(commit, peer).await;
        };
        if record.state == InvoiceState::Settled {
            return Ok(());
        }
        let preimage = Bytes32(
            record
                .preimage
                .ok_or("the invoice's preimage is not here")?,
        );
        let (target, network, claim_by) =
            self.payable_on(&record, &commit.network, commit.expiry)?;
        if !commit.descriptor.pays(&target) {
            return Err("the HTLC does not pay this invoice".into());
        }
        let htlc = Htlc {
            payment_hash: commit.payment_hash,
            amount_msat: record.amount_msat,
            expiry: commit.expiry,
            descriptor: commit.descriptor,
        };
        verify_incoming(network.as_ref(), &htlc, claim_by, "COMMIT")
            .await
            .map_err(|e| e.to_string())?;
        info!(
            "claiming {} msat for invoice {} on {}",
            htlc.amount_msat, key, commit.network
        );
        network
            .claim_incoming(&htlc, preimage)
            .await
            .map_err(|e| format!("claim failed: {e}"))?;
        self.settle_invoice(&record, &commit.network, htlc.amount_msat, preimage)?;
        self.cancel_targets(&record, Some(&commit.network)).await;
        Ok(())
    }

    /// Claim the HTLC of `commit` for a hash without a stored invoice,
    /// with what the releaser hands over, and record the payment.
    async fn try_claim_released(&self, commit: Commit, peer: PublicKey) -> Result<(), String> {
        let releaser = self.preimage_releaser().ok_or("unknown invoice")?;
        if self.received_preimage(&commit.payment_hash).is_some() {
            return Ok(());
        }
        let released = releaser
            .release(&commit)
            .await
            .ok_or("the payment is not expected")?;
        if !commit.payment_hash.matches_preimage(&released.preimage) {
            return Err("the preimage released is not the payment hash's".into());
        }
        let network = self.receiver(&commit.network)?;
        let claim_by = self.claim_by(network.as_ref(), commit.expiry)?;
        // The target is worked out again: networks whose target depends
        // on the invoice cannot receive without a stored one.
        let target = network
            .incoming_target(commit.payment_hash, released.amount_msat, commit.expiry)
            .await
            .map_err(|e| format!("cannot receive on {}: {e}", commit.network))?;
        if !commit.descriptor.pays(&target) {
            return Err("the HTLC does not pay this invoice".into());
        }
        let htlc = Htlc {
            payment_hash: commit.payment_hash,
            amount_msat: released.amount_msat,
            expiry: commit.expiry,
            descriptor: commit.descriptor.clone(),
        };
        verify_incoming(network.as_ref(), &htlc, claim_by, "COMMIT")
            .await
            .map_err(|e| e.to_string())?;
        info!(
            "claiming {} msat for released payment {} on {}",
            htlc.amount_msat,
            htlc.payment_hash.short(),
            commit.network
        );
        releaser.claiming(&commit, &peer, &released, &htlc).await?;
        network
            .claim_incoming(&htlc, released.preimage)
            .await
            .map_err(|e| format!("claim failed: {e}"))?;
        releaser.claimed(&htlc.payment_hash).await?;
        self.record_released(&commit.network, &htlc, released.preimage)
    }

    fn record_released(
        &self,
        network: &NetworkId,
        htlc: &Htlc,
        preimage: Bytes32,
    ) -> Result<(), String> {
        self.db()
            .transactions()
            .insert(&Transaction {
                payment_hash: TransactionHash(htlc.payment_hash.0),
                direction: Direction::Incoming,
                amount_msat: htlc.amount_msat,
                network: network.0.clone(),
                preimage: preimage.0,
                at: unix_now(),
            })
            .map(|_| ())
            .map_err(db_error)
    }

    /// Finish a claim [`PreimageReleaser::claiming`](super::PreimageReleaser::claiming)
    /// announced and something interrupted, even if it went through.
    /// `Ok(false)` if the HTLC was refunded instead.
    pub async fn resume_released_claim(
        &self,
        network: &NetworkId,
        htlc: &Htlc,
        preimage: Bytes32,
    ) -> Result<bool, String> {
        if self.received_preimage(&htlc.payment_hash).is_some() {
            return Ok(true);
        }
        let opened = self.network(network)?;
        if let Err(error) = opened.claim_incoming_htlc(htlc, preimage).await {
            // Only this node can claim it with the preimage.
            match opened.check_outgoing_htlc(htlc).await {
                Ok(OutgoingState::Claimed(found)) if found == preimage => {}
                Ok(OutgoingState::Refunded) => return Ok(false),
                _ => return Err(format!("claim failed: {error}")),
            }
        }
        let releaser = self.preimage_releaser().ok_or("nothing to release to")?;
        releaser.claimed(&htlc.payment_hash).await?;
        self.record_released(network, htlc, preimage)?;
        Ok(true)
    }

    /// The preimage of a payment this node was paid, from its record.
    fn received_preimage(&self, hash: &Bytes32) -> Option<Bytes32> {
        self.db()
            .transactions()
            .get(TransactionHash(hash.0))
            .ok()
            .flatten()
            .filter(|tx| tx.direction == Direction::Incoming)
            .map(|tx| Bytes32(tx.preimage))
    }

    /// The invoice `hash` names, if this node stored it.
    fn recorded_invoice(&self, hash: &Bytes32) -> Result<Option<StoredInvoice>, String> {
        self.db()
            .invoices()
            .get(InvoiceHash(hash.0))
            .map_err(db_error)
    }

    /// The invoice `hash` names.
    pub(super) fn invoice(&self, hash: &Bytes32) -> Result<StoredInvoice, String> {
        self.recorded_invoice(hash)?
            .ok_or_else(|| "unknown invoice".to_string())
    }

    /// Record that `record` was paid `amount_msat` on `network`.
    pub(super) fn settle_invoice(
        &self,
        record: &StoredInvoice,
        network: &NetworkId,
        amount_msat: u64,
        preimage: Bytes32,
    ) -> Result<(), String> {
        settle_invoice(self.db(), record, network, amount_msat, preimage)
    }

    /// Release what the invoice's networks, except `claimed_on`, set up
    /// to receive it.
    pub(super) async fn cancel_targets(
        &self,
        record: &StoredInvoice,
        claimed_on: Option<&NetworkId>,
    ) {
        let hash = Bytes32(record.payment_hash.0);
        for entry in &record.networks {
            let id = NetworkId(entry.target.network().to_string());
            if Some(&id) == claimed_on {
                continue;
            }
            let Ok(network) = self.receiver(&id) else {
                continue;
            };
            if let Err(error) = network.cancel_incoming(hash).await {
                warn!("releasing invoice target on {id}: {error}");
            }
        }
    }
}

/// Record, at once, that `record` was paid `amount_msat` on `network`
/// and the incoming transaction that paid it.
pub(super) fn settle_invoice(
    db: &Db,
    record: &StoredInvoice,
    network: &NetworkId,
    amount_msat: u64,
    preimage: Bytes32,
) -> Result<(), String> {
    let now = unix_now();
    db.write(|tx| {
        tx.invoices().update(&StoredInvoice {
            state: InvoiceState::Settled,
            settled_at: Some(now),
            ..record.clone()
        })?;
        tx.transactions().insert(&Transaction {
            payment_hash: TransactionHash(record.payment_hash.0),
            direction: Direction::Incoming,
            amount_msat,
            network: network.0.clone(),
            preimage: preimage.0,
            at: now,
        })
    })
    .map_err(db_error)
}
