//! The task of one live session: it drives the conversation of a contact over one stream and
//! reports to the owner on a bounded channel, where it may await the send, since the owner
//! never awaits one. Its last note carries the conversation back, so every event of a
//! session precedes its end.

use tokio::sync::{mpsc, oneshot};

use super::net::Wire;
use crate::core::contacts::ContactId;
use crate::core::proto::{Conversation, ConversationEvent, DriverCommand, drive};

/// Events of one stream that wait to be passed on.
const EVENTS_QUEUE: usize = 16;

/// Which session a note is about.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SessionId {
    pub(super) contact: ContactId,
    /// Which session of the run this is.
    pub(super) epoch: u64,
}

/// What a session tells the owner.
pub(super) enum Note {
    Event(SessionId, ConversationEvent),
    /// The stream is gone; the conversation is offline and ready for the next one.
    Ended(SessionId, Box<Conversation>),
}

/// Runs one session until the stream ends, or until `cut` is sent or dropped.
pub(super) async fn run<S: Wire>(
    id: SessionId,
    mut conversation: Box<Conversation>,
    stream: S,
    mut commands: mpsc::Receiver<DriverCommand>,
    mut cut: oneshot::Receiver<()>,
    notes: mpsc::Sender<Note>,
) {
    let (events, mut reported) = mpsc::channel(EVENTS_QUEUE);
    {
        let mut driver = std::pin::pin!(drive(&mut conversation, stream, &mut commands, &events));
        loop {
            tokio::select! {
                biased;
                // Dropping the driver drops the stream with whatever it was writing.
                _ = &mut cut => break,
                Some(event) = reported.recv() => tell(&notes, Note::Event(id, event)).await,
                // Why it ended makes no difference to what follows.
                _ = &mut driver => break,
            }
        }
    }
    // A dropped driver has not detached, and a violation leaves the conversation closed.
    conversation.disconnect();
    conversation.reopen();
    // Read marks the driver never took are sent by the next stream. Texts stay pending in
    // the history.
    commands.close();
    while let Ok(command) = commands.try_recv() {
        if let DriverCommand::MarkRead(message) = command {
            // Refused only for a message this conversation never received.
            let _ = conversation.mark_read(message);
        }
    }
    while let Ok(event) = reported.try_recv() {
        tell(&notes, Note::Event(id, event)).await;
    }
    tell(&notes, Note::Ended(id, conversation)).await;
}

async fn tell(notes: &mpsc::Sender<Note>, note: Note) {
    // It fails only when the owner is gone, and then nobody is left to tell.
    let _ = notes.send(note).await;
}
