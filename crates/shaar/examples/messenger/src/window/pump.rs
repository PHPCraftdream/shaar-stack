//! The runtime's side of the window: its thread, and the loop that hands one event at a time
//! to the window.

use std::io;
use std::thread::{self, JoinHandle};

use tokio::sync::{mpsc, oneshot};

use crate::runtime::RuntimeHandle;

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
/// answers `false` or when `delivered` closes, and shuts the runtime down before it returns.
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
    runtime.shutdown().await;
    ended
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
