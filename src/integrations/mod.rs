//! Tool Integration Module
//!
//! Integrates with external security tools including:
//! - Dynamic/fuzzing/symbolic/formal/monitoring tool orchestration
//! - Foundry for PoC generation and test correlation
//! - Slither for finding correlation and merging

pub mod dynamic;
pub mod foundry;
pub mod slither;

use std::io::Read;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::Duration;

/// How long to wait for a drained pipe after the child has been dealt with. A killed
/// tool can leave a grandchild holding the write end of the pipe (`sh -c "... & "`,
/// `forge` spawning `solc`), and reading then blocks until *that* process exits — which
/// is exactly the hang the timeout exists to prevent.
const DRAIN_GRACE: Duration = Duration::from_millis(500);

/// Start draining a child pipe on its own thread.
///
/// Both external-tool runners poll `try_wait()` to enforce a wall-clock deadline; without
/// a concurrent reader the child blocks as soon as it fills the OS pipe buffer (64 KiB on
/// Linux) and the deadline fires on a process that was only waiting for us.
pub(crate) fn spawn_reader<R: Read + Send + 'static>(pipe: Option<R>) -> Receiver<Vec<u8>> {
    let (tx, rx) = channel();
    if let Some(mut pipe) = pipe {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
    }
    rx
}

/// Collect what a reader produced, waiting at most `DRAIN_GRACE`.
///
/// Returns lossily-decoded text; an unfinished reader yields what is effectively no
/// output rather than blocking the scan.
pub(crate) fn collect_reader(rx: &Receiver<Vec<u8>>) -> String {
    match rx.recv_timeout(DRAIN_GRACE) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => String::new(),
    }
}

/// Same, but for a child that exited normally: its pipes are closed, so the reader is
/// about to finish and a longer wait is safe (and keeps the whole output).
pub(crate) fn collect_reader_completed(rx: &Receiver<Vec<u8>>) -> String {
    match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::new(),
    }
}
