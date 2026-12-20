//! The runtime calls nodes make: tokio's natively, the browser's event
//! loop in `wasm32-unknown-unknown` builds, whose futures are made `Send`
//! there, the browser running them on its one thread.

use std::future::Future;
use std::time::Duration;

#[cfg(target_arch = "wasm32")]
use send_wrapper::SendWrapper;
#[cfg(not(target_arch = "wasm32"))]
pub use tokio::time::error::Elapsed;
#[cfg(target_arch = "wasm32")]
pub use tokio_with_wasm::alias::time::Elapsed;

pub async fn sleep(duration: Duration) {
    #[cfg(not(target_arch = "wasm32"))]
    tokio::time::sleep(duration).await;
    #[cfg(target_arch = "wasm32")]
    SendWrapper::new(tokio_with_wasm::alias::time::sleep(duration)).await;
}

/// `future`, unless `duration` passes first.
pub async fn timeout<F: Future>(duration: Duration, future: F) -> Result<F::Output, Elapsed> {
    #[cfg(not(target_arch = "wasm32"))]
    return tokio::time::timeout(duration, future).await;
    #[cfg(target_arch = "wasm32")]
    return SendWrapper::new(tokio_with_wasm::alias::time::timeout(duration, future)).await;
}

/// A task run by [`spawn`].
pub struct Task {
    #[cfg(not(target_arch = "wasm32"))]
    handle: tokio::task::JoinHandle<()>,
    #[cfg(target_arch = "wasm32")]
    handle: SendWrapper<tokio_with_wasm::alias::task::JoinHandle<()>>,
}

impl Task {
    pub fn abort(&self) {
        self.handle.abort();
    }

    pub fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }
}

/// Run `future` in the background.
pub fn spawn(future: impl Future<Output = ()> + Send + 'static) -> Task {
    #[cfg(not(target_arch = "wasm32"))]
    let handle = tokio::spawn(future);
    #[cfg(target_arch = "wasm32")]
    let handle = SendWrapper::new(tokio_with_wasm::alias::spawn(future));
    Task { handle }
}

/// `future`, which must be `Send` natively; in wasm builds made `Send` by
/// the browser's one thread.
#[cfg(not(target_arch = "wasm32"))]
pub fn sendable<F: Future + Send>(future: F) -> F {
    future
}

/// `future`, which must be `Send` natively; in wasm builds made `Send` by
/// the browser's one thread.
#[cfg(target_arch = "wasm32")]
pub fn sendable<F: Future>(future: F) -> SendWrapper<F> {
    SendWrapper::new(future)
}
