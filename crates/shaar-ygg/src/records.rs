//! One writer, one pending replacement. Only shutdown interrupts a core operation.

use std::collections::BTreeSet;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::AbortHandle;

use shaar_ygg_core::{bounded_peer_uri, valid_numeric_peer};

use crate::{YggError, YggTransport};

type Peers = BTreeSet<String>;

struct Update {
    desired: Peers,
    reply: oneshot::Sender<Result<(), YggError>>,
}

pub(super) struct Owner {
    updates: mpsc::Sender<Update>,
    abort: AbortHandle,
    finished: watch::Receiver<bool>,
    #[cfg(test)]
    pub(super) pause: Arc<Pause>,
}

impl Owner {
    pub(super) fn start(core: Arc<YggTransport>) -> Self {
        let (updates, mut inbox) = mpsc::channel::<Update>(1);
        #[cfg(test)]
        let pause = Arc::new(Pause::default());
        let mut writer = Writer {
            core,
            current: Peers::new(),
            #[cfg(test)]
            pause: Arc::clone(&pause),
        };
        let task = tokio::spawn(async move {
            while let Some(update) = inbox.recv().await {
                // A dropped reply must not strand a partially applied diff.
                let result = writer.apply(update.desired).await;
                let _ = update.reply.send(result);
            }
        });
        let abort = task.abort_handle();
        let (done, finished) = watch::channel(false);
        // The monitor owns the join independently of every shutdown waiter.
        tokio::spawn(async move {
            let _ = task.await;
            done.send_replace(true);
        });
        Self {
            updates,
            abort,
            finished,
            #[cfg(test)]
            pause,
        }
    }

    pub(super) async fn replace(
        &self,
        transport: &YggTransport,
        uris: &[String],
        pinned_key: [u8; 32],
    ) -> Result<(), YggError> {
        if uris.len() > 2 || !uris.iter().all(|uri| valid_numeric_peer(uri)) {
            return Err(YggError::InvalidConfig {
                field: "record_peers",
            });
        }
        let key: String = pinned_key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let desired = uris
            .iter()
            .filter(|uri| !transport.configured_peer(uri))
            .map(|uri| format!("{}&key={key}", bounded_peer_uri(uri)))
            .collect();
        let (reply, response) = oneshot::channel();
        self.updates
            .send(Update { desired, reply })
            .await
            .map_err(|_| YggError::Closed)?;
        response.await.unwrap_or(Err(YggError::Closed))
    }

    pub(super) async fn stop(&self) {
        self.abort.abort();
        let mut finished = self.finished.clone();
        while !*finished.borrow_and_update() {
            if finished.changed().await.is_err() {
                // Losing the monitor is not proof of writer termination.
                while !self.abort.is_finished() {
                    tokio::task::yield_now().await;
                }
                return;
            }
        }
    }
}

struct Writer {
    core: Arc<YggTransport>,
    current: Peers,
    #[cfg(test)]
    pause: Arc<Pause>,
}

impl Writer {
    async fn apply(&mut self, desired: Peers) -> Result<(), YggError> {
        let omitted: Vec<_> = self.current.difference(&desired).cloned().collect();
        for uri in omitted {
            if self.core.remove_peer(&uri).await.is_err() {
                return Err(YggError::Io("record peer removal failed".into()));
            }
            self.current.remove(&uri);
        }
        let mut result = Ok(());
        for uri in desired {
            if self.current.contains(&uri) {
                continue;
            }
            if self.core.add_peer(&uri).await.is_ok() {
                #[cfg(test)]
                if self
                    .pause
                    .armed
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    self.pause.entered.notify_one();
                    self.pause.resume.notified().await;
                }
                self.current.insert(uri);
            } else {
                result = Err(YggError::Io("record peer addition failed".into()));
            }
        }
        result
    }
}

/// Stop between a real core mutation and its bookkeeping, once per arming.
#[cfg(test)]
#[derive(Default)]
pub(super) struct Pause {
    pub(super) armed: std::sync::atomic::AtomicBool,
    pub(super) entered: tokio::sync::Notify,
    pub(super) resume: tokio::sync::Notify,
}
