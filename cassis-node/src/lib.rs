//! A Cassis node: pays and receives Cassis invoices, and routes for
//! whoever hands it a router. It holds no money of its own: on each
//! network, what locks, verifies, claims and refunds its HTLCs is an
//! [`HtlcFunder`](cassis_core::HtlcFunder) and an
//! [`HtlcReceiver`](cassis_core::HtlcReceiver), a full
//! [`Network`](cassis_core::Network) adapter or the wallet of a host.
//!
//! * [`node`] — the payer and payee roles, and receiving offline through
//!   a gateway and a preimage server.
//! * [`db`] — what the node keeps of its payments, in
//!   `<dir>/wallet.redb` (see [`open_db`]); [`stored`] mirrors the wire
//!   types it stores.
//!
//! `cassis-wallet`, `cassis-routerd` and `cassis-gateway` run one each.

pub mod db;
pub mod node;
pub mod stored;

pub use node::{DEFAULT_SETTLE_INTERVAL, Node, NodeConfig};
/// What [`open_db_on`] keeps the database on, and one in memory.
pub use orangedb::redb::{StorageBackend, backends::InMemoryBackend};

use db::Db;
use std::path::Path;
use std::sync::Arc;

/// The database of the node living in `dir`, readable by its owner
/// only.
pub fn open_db(dir: &Path) -> Result<Arc<Db>, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let path = dir.join("wallet.redb");
    let db = Db::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("restrict {}: {e}", path.display()))?;
    }
    Ok(Arc::new(db))
}

/// The database of the node kept on `backend`, for hosts with no file
/// system of their own, as browsers.
pub fn open_db_on(backend: impl StorageBackend) -> Result<Arc<Db>, String> {
    let redb = orangedb::redb::Database::builder()
        .create_with_backend(backend)
        .map_err(|e| format!("open the database: {e}"))?;
    Ok(Arc::new(
        Db::from_redb(redb).map_err(|e| format!("open the database: {e}"))?,
    ))
}
