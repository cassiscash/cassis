//! The one error every call returns: a kind to branch on and a message
//! to show, instead of nested error chains.

use cassis_cop::provider::ResolveError;
use cassis_core::NetworkError;

#[derive(Debug, thiserror::Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum CassisError {
    /// The input is wrong (an invoice, a network id, an amount, an
    /// HTLC): retrying the same call will not help.
    #[error("{message}")]
    Invalid { message: String },
    /// A network, a peer or a backend failed: retrying may help.
    #[error("{message}")]
    Network { message: String },
    /// Valid, but not usable yet (an HTLC whose lockup is not
    /// confirmed, say): the plugin asks again later.
    #[error("{message}")]
    NotYet { message: String },
    /// A payment could not be made; see the message for what stays
    /// locked, if anything.
    #[error("{message}")]
    Payment { message: String },
    /// The plugin's files or database failed.
    #[error("{message}")]
    Storage { message: String },
    /// The call does not fit the lifecycle (paying before `start`,
    /// after `shutdown`, ...).
    #[error("{message}")]
    State { message: String },
    /// A host hook failed or threw.
    #[error("{message}")]
    Host { message: String },
}

impl CassisError {
    pub(crate) fn invalid(message: impl std::fmt::Display) -> Self {
        Self::Invalid {
            message: message.to_string(),
        }
    }

    pub(crate) fn network(message: impl std::fmt::Display) -> Self {
        Self::Network {
            message: message.to_string(),
        }
    }

    pub(crate) fn payment(message: impl std::fmt::Display) -> Self {
        Self::Payment {
            message: message.to_string(),
        }
    }

    pub(crate) fn storage(message: impl std::fmt::Display) -> Self {
        Self::Storage {
            message: message.to_string(),
        }
    }

    pub(crate) fn state(message: impl std::fmt::Display) -> Self {
        Self::State {
            message: message.to_string(),
        }
    }
}

impl From<ResolveError> for CassisError {
    fn from(error: ResolveError) -> Self {
        match error {
            ResolveError::Invalid(message) => Self::Invalid { message },
            ResolveError::Fetch(message) => Self::Network { message },
        }
    }
}

/// Foreign hooks that fail outside of their declared error.
#[cfg(feature = "uniffi")]
impl From<uniffi::UnexpectedUniFFICallbackError> for CassisError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Host {
            message: error.reason,
        }
    }
}

/// A host wallet's error, as the node reports a network's: `Invalid`
/// says retrying will not help, `NotYet` to ask again later.
impl From<CassisError> for NetworkError {
    fn from(error: CassisError) -> Self {
        match error {
            CassisError::Invalid { message } => NetworkError::Invalid(message),
            CassisError::NotYet { message } => NetworkError::NotYet(message),
            other => NetworkError::Network(other.to_string()),
        }
    }
}
