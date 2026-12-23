//! The task of one live session: it drives the conversation of a contact over one stream and
//! reports to the owner on a bounded channel, where it may await the send, since the owner
//! never awaits one. Its last note carries the conversation back, so every event of a
//! session precedes its end.

use shaar::StreamPath;
use tokio::sync::{mpsc, oneshot, watch};

use super::net::Wire;
use crate::bridge::ContactPath;
use crate::core::contacts::ContactId;
use crate::core::proto::{
    Conversation, ConversationEvent, ConversationState, DriverCommand, DriverError, drive,
};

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
    /// The watched path of a dialed session; `None` when nothing watches it any more.
    Path(SessionId, Option<ContactPath>),
    /// The stream is gone; the conversation is offline and ready for the next one. `true`
    /// when the peer broke the protocol.
    Ended(SessionId, Box<Conversation>, bool),
}

/// Runs one session until the stream ends, or until `cut` is sent or dropped.
///
/// While `hold` is true no event is passed on, so the driver soon stops reading the peer. A
/// text that is left when such a session ends is not taken over: it was not acknowledged,
/// and its sender sends it again.
pub(super) async fn run<S: Wire>(
    id: SessionId,
    mut conversation: Box<Conversation>,
    stream: S,
    mut commands: mpsc::Receiver<DriverCommand>,
    mut cut: oneshot::Receiver<()>,
    mut hold: watch::Receiver<bool>,
    notes: mpsc::Sender<Note>,
) {
    let (events, mut reported) = mpsc::channel(EVENTS_QUEUE);
    let mut end = None;
    {
        let mut driver = std::pin::pin!(drive(&mut conversation, stream, &mut commands, &events));
        let mut watched = true;
        loop {
            let held = *hold.borrow_and_update();
            tokio::select! {
                biased;
                // Dropping the driver drops the stream with whatever it was writing.
                _ = &mut cut => break,
                changed = hold.changed(), if watched => watched = changed.is_ok(),
                Some(event) = reported.recv(), if !held => {
                    tell(&notes, Note::Event(id, event)).await;
                }
                done = &mut driver => {
                    end = Some(done);
                    break;
                }
            }
        }
    }
    // Why it ended matters only when the peer broke the protocol.
    let broke = conversation.state() == ConversationState::Closed
        || matches!(end, Some(Err(DriverError::Conversation(_))));
    // A dropped driver has not detached, and a violation leaves the conversation closed.
    conversation.disconnect();
    conversation.reopen();
    // Read marks and confirmations the driver never took go to the conversation, for the
    // next stream. Texts stay pending in the history.
    commands.close();
    // Until it ends: a place the owner reserved before the close is still filled.
    while let Some(command) = commands.recv().await {
        // Refused only for a message this conversation never received.
        match command {
            DriverCommand::MarkRead(message) => {
                let _ = conversation.mark_read(message);
            }
            DriverCommand::Stored(message) => {
                let _ = conversation.confirm_stored(message);
            }
            _ => {}
        }
    }
    let held = *hold.borrow();
    while let Ok(event) = reported.try_recv() {
        if !(held && matches!(event, ConversationEvent::Text(_))) {
            tell(&notes, Note::Event(id, event)).await;
        }
    }
    tell(&notes, Note::Ended(id, conversation, broke)).await;
}

/// Tells the owner the watched path of a dialed session, now and at every change, until the
/// watch closes. It never returns: it runs beside the session, which ends it.
///
/// cancel-safe: YES: a note is sent whole or not at all.
pub(super) async fn follow_path(
    id: SessionId,
    paths: Option<watch::Receiver<Option<StreamPath>>>,
    notes: mpsc::Sender<Note>,
) {
    if let Some(mut paths) = paths {
        loop {
            let path = *paths.borrow_and_update();
            tell(&notes, Note::Path(id, shown(path))).await;
            if paths.changed().await.is_err() {
                break;
            }
        }
        tell(&notes, Note::Path(id, None)).await;
    }
    std::future::pending().await
}

/// What the page shows for a watched path; nothing for a path this version does not know.
fn shown(path: Option<StreamPath>) -> Option<ContactPath> {
    match path {
        None => Some(ContactPath::NoRoute),
        Some(StreamPath::Native) => Some(ContactPath::Direct),
        Some(StreamPath::YggdrasilStandby | StreamPath::GenericBackup) => {
            Some(ContactPath::Standby)
        }
        Some(_) => None,
    }
}

async fn tell(notes: &mpsc::Sender<Note>, note: Note) {
    // It fails only when the owner is gone, and then nobody is left to tell.
    let _ = notes.send(note).await;
}
