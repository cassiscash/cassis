//! The plugin's own logs (`tracing` events, from this crate and the ones
//! under it) for the host to route to its logger: Android's logcat and
//! iOS's console show nothing of Rust's otherwise.

use crate::error::CassisError;
use std::fmt::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    fn of(level: &Level) -> Self {
        match *level {
            Level::ERROR => Self::Error,
            Level::WARN => Self::Warn,
            Level::INFO => Self::Info,
            Level::DEBUG => Self::Debug,
            Level::TRACE => Self::Trace,
        }
    }
}

/// Called from the node's threads, once per event at or above the level
/// set: hand the work to the host's own thread and return quickly.
#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
pub trait LogListener: Send + Sync {
    /// `target` is the module that logged, `message` the event's message
    /// followed by its fields as `name=value`.
    fn on_log(&self, level: LogLevel, target: String, message: String);
}

struct Sink {
    listener: RwLock<Option<Arc<dyn LogListener>>>,
    level: AtomicU8,
}

fn sink() -> &'static Sink {
    static SINK: OnceLock<Sink> = OnceLock::new();
    SINK.get_or_init(|| Sink {
        listener: RwLock::new(None),
        level: AtomicU8::new(LogLevel::Info as u8),
    })
}

struct Forward;

impl<S: Subscriber> Layer<S> for Forward {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let sink = sink();
        let level = LogLevel::of(event.metadata().level());
        if level as u8 > sink.level.load(Ordering::Relaxed) {
            return;
        }
        let Some(listener) = sink
            .listener
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return;
        };
        let mut message = Message::default();
        event.record(&mut message);
        listener.on_log(level, event.metadata().target().to_string(), message.0);
    }
}

#[derive(Default)]
struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
            return;
        }
        if !self.0.is_empty() {
            self.0.push(' ');
        }
        let _ = write!(self.0, "{}={value:?}", field.name());
    }
}

/// Send the plugin's logs, at `level` and more severe, to `listener`,
/// replacing the one set before. Fails if the host installed a `tracing`
/// subscriber of its own.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn set_logger(listener: Arc<dyn LogListener>, level: LogLevel) -> Result<(), CassisError> {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    let sink = sink();
    sink.level.store(level as u8, Ordering::Relaxed);
    *sink.listener.write().unwrap_or_else(|e| e.into_inner()) = Some(listener);
    if INSTALLED.get().is_none() {
        tracing_subscriber::registry()
            .with(Forward)
            .try_init()
            .map_err(CassisError::state)?;
        let _ = INSTALLED.set(());
    }
    Ok(())
}
