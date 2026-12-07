//! A host wallet's hooks as Dart closures. A Dart closure cannot throw
//! across to Rust, so each one replies with what it would have thrown.

use cassis_plugin::{CassisError, FundRequest, HtlcInfo, HtlcWallet, OutgoingStatus};
use flutter_rust_bridge::DartFnFuture;
use std::sync::Arc;

/// Why a hook failed, as `cassis-plugin`'s `HtlcWallet` errors say what
/// to do next.
#[derive(Clone, Debug)]
pub enum HookError {
    /// Wrong for good: the plugin never retries it.
    Invalid(String),
    /// Not usable yet: the plugin asks again later.
    NotYet(String),
    /// Anything else: the plugin may retry.
    Failed(String),
}

impl From<HookError> for CassisError {
    fn from(error: HookError) -> Self {
        match error {
            HookError::Invalid(message) => CassisError::Invalid { message },
            HookError::NotYet(message) => CassisError::NotYet { message },
            HookError::Failed(message) => CassisError::Host { message },
        }
    }
}

/// What a hook that returns a text (a target, a descriptor) replied.
#[derive(Clone, Debug)]
pub enum TextReply {
    Ok(String),
    Err(HookError),
}

/// What a hook that returns nothing replied.
#[derive(Clone, Debug)]
pub enum DoneReply {
    Ok,
    Err(HookError),
}

/// What `check_outgoing` replied.
#[derive(Clone, Debug)]
pub enum OutgoingReply {
    Pending,
    /// The receiver claimed it, revealing this preimage (hex).
    Claimed(String),
    Refunded,
    Err(HookError),
}

pub(crate) type Hook<A, R> = Box<dyn Fn(A) -> DartFnFuture<R> + Send + Sync>;

/// The closures of a host wallet, as cassis-plugin calls its hooks.
pub(crate) struct DartWallet {
    pub receive_target: Box<dyn Fn(String, u64, u64) -> DartFnFuture<TextReply> + Send + Sync>,
    pub cancel_receive: Hook<String, DoneReply>,
    pub verify_incoming: Hook<HtlcInfo, DoneReply>,
    pub claim_incoming: Box<dyn Fn(HtlcInfo, String) -> DartFnFuture<DoneReply> + Send + Sync>,
    pub fund: Hook<FundRequest, TextReply>,
    pub check_outgoing: Hook<HtlcInfo, OutgoingReply>,
    pub refund_outgoing: Hook<HtlcInfo, DoneReply>,
}

fn text(reply: TextReply) -> Result<String, CassisError> {
    match reply {
        TextReply::Ok(text) => Ok(text),
        TextReply::Err(error) => Err(error.into()),
    }
}

fn done(reply: DoneReply) -> Result<(), CassisError> {
    match reply {
        DoneReply::Ok => Ok(()),
        DoneReply::Err(error) => Err(error.into()),
    }
}

#[cassis_plugin::async_trait]
impl HtlcWallet for DartWallet {
    async fn receive_target(
        &self,
        payment_hash: String,
        amount_msat: u64,
        expiry: u64,
    ) -> Result<String, CassisError> {
        text((self.receive_target)(payment_hash, amount_msat, expiry).await)
    }

    async fn cancel_receive(&self, payment_hash: String) -> Result<(), CassisError> {
        done((self.cancel_receive)(payment_hash).await)
    }

    async fn verify_incoming(&self, htlc: HtlcInfo) -> Result<(), CassisError> {
        done((self.verify_incoming)(htlc).await)
    }

    async fn claim_incoming(&self, htlc: HtlcInfo, preimage: String) -> Result<(), CassisError> {
        done((self.claim_incoming)(htlc, preimage).await)
    }

    async fn fund(&self, request: FundRequest) -> Result<String, CassisError> {
        text((self.fund)(request).await)
    }

    async fn check_outgoing(&self, htlc: HtlcInfo) -> Result<OutgoingStatus, CassisError> {
        match (self.check_outgoing)(htlc).await {
            OutgoingReply::Pending => Ok(OutgoingStatus::Pending),
            OutgoingReply::Claimed(preimage) => Ok(OutgoingStatus::Claimed { preimage }),
            OutgoingReply::Refunded => Ok(OutgoingStatus::Refunded),
            OutgoingReply::Err(error) => Err(error.into()),
        }
    }

    async fn refund_outgoing(&self, htlc: HtlcInfo) -> Result<(), CassisError> {
        done((self.refund_outgoing)(htlc).await)
    }
}

impl DartWallet {
    pub fn into_wallet(self) -> Arc<dyn HtlcWallet> {
        Arc::new(self)
    }
}
