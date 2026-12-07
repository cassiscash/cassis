//! The lines of a flow, as they arrive, within bounds.

use iroh::endpoint::RecvStream;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

/// A single line (one message) may not grow past this.
const MAX_LINE_BYTES: usize = 1024 * 1024;
/// More than this arriving in one flow is a peer gone wrong, not a page.
const MAX_FLOW_BYTES: usize = 32 * 1024 * 1024;

pub(crate) struct Lines {
    reader: BufReader<RecvStream>,
    total: usize,
}

impl Lines {
    pub fn new(stream: RecvStream) -> Self {
        Self {
            reader: BufReader::new(stream),
            total: 0,
        }
    }

    /// The next non-empty line, without its line feed; `None` once the
    /// peer finished. Not cancel safe: read it from one task.
    pub async fn next(&mut self) -> Result<Option<String>, String> {
        loop {
            let mut line = Vec::new();
            let read = (&mut self.reader)
                .take(MAX_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut line)
                .await
                .map_err(|e| format!("receive: {e}"))?;
            if read == 0 {
                return Ok(None);
            }
            if read > MAX_LINE_BYTES {
                return Err("a message is too long".into());
            }
            self.total += read;
            if self.total > MAX_FLOW_BYTES {
                return Err("the peer sent too much".into());
            }
            while matches!(line.last(), Some(b'\n' | b'\r')) {
                line.pop();
            }
            if line.is_empty() {
                continue;
            }
            return String::from_utf8(line)
                .map(Some)
                .map_err(|_| "a message is not UTF-8".into());
        }
    }
}

/// What the writer of a flow is asked to do.
pub(crate) enum Out {
    Line(String),
    /// Send what is queued, then end the flow.
    Close,
}

/// How long a closing flow waits for the peer to take what was sent.
const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Write what is queued on the returned sender to `stream`, each line
/// with its line feed. On [`Out::Close`], or once every sender is
/// dropped, finish the stream and close `connection`.
pub(crate) fn spawn_writer(
    mut stream: iroh::endpoint::SendStream,
    connection: iroh::endpoint::Connection,
) -> (
    tokio::sync::mpsc::UnboundedSender<Out>,
    tokio::task::AbortHandle,
) {
    let (sender, mut queue) = tokio::sync::mpsc::unbounded_channel::<Out>();
    let task = tokio::spawn(async move {
        while let Some(Out::Line(line)) = queue.recv().await {
            let line = format!("{}\n", line.trim_end());
            if stream.write_all(line.as_bytes()).await.is_err() {
                break;
            }
        }
        if stream.finish().is_ok() {
            let _ = tokio::time::timeout(CLOSE_GRACE, stream.stopped()).await;
        }
        connection.close(0u32.into(), b"done");
    });
    (sender, task.abort_handle())
}
