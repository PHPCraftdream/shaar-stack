//! The runtime's side of the window: its thread, and the loop that hands one event at a time
//! to the window.

use std::io;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use crate::runtime::RuntimeHandle;

/// Longest wait for the runtime to shut down. The runtime cuts its sessions after 4 s; the
/// rest is for the hosts to stop. A closed window must not stay as a process that holds keys.
pub const SHUTDOWN_BOUND: Duration = Duration::from_secs(10);

/// Why [`pump`] returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ended {
    /// The window asked for it, or takes no more events.
    Window,
    /// The runtime ended by itself.
    Runtime,
}

/// Hands the events of `runtime` to `deliver`, one at a time: the next one is taken after
/// `delivered` reports the last one. Ends when `stop` is sent or dropped, when `deliver`
/// answers `false` or when `delivered` closes, and shuts the runtime down before it returns,
/// waiting no longer than [`SHUTDOWN_BOUND`].
pub async fn pump(
    mut runtime: RuntimeHandle,
    mut deliver: impl FnMut(String) -> bool,
    mut delivered: mpsc::Receiver<()>,
    mut stop: oneshot::Receiver<()>,
) -> Ended {
    let mut waiting = false;
    let ended = loop {
        tokio::select! {
            biased;
            _ = &mut stop => break Ended::Window,
            done = delivered.recv(), if waiting => match done {
                Some(()) => waiting = false,
                None => break Ended::Window,
            },
            event = runtime.recv(), if !waiting => {
                let Some(text) = event else { break Ended::Runtime };
                if !deliver(text) {
                    break Ended::Window;
                }
                waiting = true;
            }
        }
    };
    shut_down(runtime).await;
    ended
}

/// Shuts `runtime` down, giving up after [`SHUTDOWN_BOUND`]; what is left then ends with the
/// tokio runtime or the process.
pub async fn shut_down(runtime: RuntimeHandle) {
    if tokio::time::timeout(SHUTDOWN_BOUND, runtime.shutdown())
        .await
        .is_err()
    {
        eprintln!("shaar-messenger: the shutdown took too long and was given up");
    }
}

/// The thread of the runtime. Dropping it asks the thread to stop and waits until it ended,
/// so nothing it holds outlives the window.
pub struct RuntimeThread {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl RuntimeThread {
    /// Runs `body` on a thread of its own; it must end once the receiver resolves.
    pub fn spawn(body: impl FnOnce(oneshot::Receiver<()>) + Send + 'static) -> io::Result<Self> {
        let (stop, stopped) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("shaar-runtime".to_owned())
            .spawn(move || body(stopped))?;
        Ok(Self {
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

impl Drop for RuntimeThread {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            // A panic has been printed by its hook; nothing is left to do with it here.
            let _ = thread.join();
        }
    }
}
