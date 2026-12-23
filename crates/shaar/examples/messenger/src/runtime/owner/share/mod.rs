//! Handing an address over: its share code, reading the code of another one from a text, a
//! picture or a camera frame, and saving that picture; none of it changes the model. `backup`
//! moves every key and contact to another device and back.

mod backup;
mod scan;

use std::future::poll_fn;
use std::io::Read;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

use shaar::PeerKey;
use tokio::sync::oneshot;
use tokio::task::spawn_blocking;

use super::output::{Reply, Ticket, fingerprint};
use super::{Env, Owner};
use crate::bridge::{self, ErrorCode, EventBody, ShareCodeText, ShareCodeView, ShareImportedView};
use crate::core::share::{MAX_PICTURE_BYTES, from_picture, to_picture};
use crate::core::state::AddressId;
use crate::runtime::data::PicturePicker;

/// What the owner keeps about the sharing of addresses.
pub(super) struct ShareState<P: PicturePicker> {
    picker: Arc<P>,
    /// Ends the wait of the open dialog; present while one is in flight.
    dialog: Option<oneshot::Sender<()>>,
    /// A camera frame is being decoded.
    scanning: bool,
}

impl<P: PicturePicker> ShareState<P> {
    pub(super) fn new(picker: P) -> Self {
        Self {
            picker: Arc::new(picker),
            dialog: None,
            scanning: false,
        }
    }

    /// Ends the wait for the user, at shutdown.
    pub(super) fn stop(&mut self) {
        self.dialog = None;
    }
}

impl<E: Env> Owner<E> {
    pub(super) fn export_share(&mut self, ticket: Ticket, address: &bridge::AddressId) {
        match self.exported(address) {
            Ok(view) => {
                let body = EventBody::ShareCode(view);
                self.output.reply(ticket, Reply::Body(body));
            }
            Err(code) => self.output.fail(ticket, code),
        }
    }

    pub(super) fn import_share(&mut self, ticket: Ticket, code: ShareCodeText) {
        let read = PeerKey::from_share_code(code.as_str()).map_err(|error| ErrorCode::from(&error));
        self.imported(ticket, read);
    }

    pub(super) fn pick_share_picture(&mut self, ticket: Ticket) {
        let picker = Arc::clone(&self.share.picker);
        self.with_dialog(ticket, pick_and_read(picker), Self::imported);
    }

    /// Saves the picture the page shows for this address.
    pub(super) fn save_share_picture(&mut self, ticket: Ticket, address: &bridge::AddressId) {
        let picture = match self.drawn(address) {
            Ok(picture) => picture,
            Err(code) => return self.output.fail(ticket, code),
        };
        let picker = Arc::clone(&self.share.picker);
        let address = address.clone();
        self.with_dialog(
            ticket,
            save_picture(picker, picture),
            move |owner: &mut Self, ticket, saved: Result<(), ErrorCode>| match saved {
                Ok(()) => {
                    let body = EventBody::SharePictureSaved(address);
                    owner.output.reply(ticket, Reply::Body(body));
                }
                Err(code) => owner.output.fail(ticket, code),
            },
        );
    }

    /// Runs a call that shows a dialog, one at a time, and hands its result to `then`.
    fn with_dialog<T: Send + 'static>(
        &mut self,
        ticket: Ticket,
        call: impl Future<Output = Result<T, ErrorCode>> + Send + 'static,
        then: impl FnOnce(&mut Self, Ticket, Result<T, ErrorCode>) + Send + 'static,
    ) {
        if self.share.dialog.is_some() {
            return self.output.fail(ticket, ErrorCode::LimitExceeded);
        }
        let (stop, stopped) = oneshot::channel::<()>();
        self.share.dialog = Some(stop);
        self.spawn(
            async move {
                // The stop also ends a read that hangs. Its blocking thread cannot be cancelled
                // and may outlive the owner; a tokio runtime that is dropped waits for it.
                tokio::select! {
                    biased;
                    _ = stopped => Err(ErrorCode::DialogCancelled),
                    done = call => done,
                }
            },
            move |owner: &mut Self, done| {
                owner.share.dialog = None;
                then(owner, ticket, done);
            },
        );
    }

    fn drawn(&self, address: &bridge::AddressId) -> Result<Vec<u8>, ErrorCode> {
        let address = AddressId::try_from(address)?;
        let found = self.model.address(address);
        let key = found.ok_or(ErrorCode::UnknownAddress)?.key();
        to_picture(key).map_err(|error| ErrorCode::from(&error))
    }

    fn exported(&self, address: &bridge::AddressId) -> Result<ShareCodeView, ErrorCode> {
        let address = AddressId::try_from(address)?;
        let Some(found) = self.model.address(address) else {
            return Err(ErrorCode::UnknownAddress);
        };
        Ok(ShareCodeView {
            address_id: address.into(),
            code: share_code(found.key())?,
        })
    }

    fn imported(&mut self, ticket: Ticket, read: Result<PeerKey, ErrorCode>) {
        match read.and_then(imported_view) {
            Ok(view) => {
                let body = EventBody::ShareImported(view);
                self.output.reply(ticket, Reply::Body(body));
            }
            Err(code) => self.output.fail(ticket, code),
        }
    }
}

fn share_code(key: PeerKey) -> Result<ShareCodeText, ErrorCode> {
    ShareCodeText::from_string(key.to_share_code())
}

fn imported_view(key: PeerKey) -> Result<ShareImportedView, ErrorCode> {
    Ok(ShareImportedView {
        code: share_code(key)?,
        fingerprint: fingerprint(key).ok_or(ErrorCode::Internal)?,
    })
}

/// A panic of a picker call is a failure like any other, so that the command is answered and
/// the next dialog may open.
async fn unpanicked<T>(call: impl Future<Output = T>) -> Result<T, ErrorCode> {
    let mut call = pin!(call);
    poll_fn(|context| {
        catch_unwind(AssertUnwindSafe(|| call.as_mut().poll(context))).map_or_else(
            |_| Poll::Ready(Err(ErrorCode::Internal)),
            |polled| polled.map(Ok),
        )
    })
    .await
}

async fn save_picture<P: PicturePicker>(picker: Arc<P>, picture: Vec<u8>) -> Result<(), ErrorCode> {
    let saved = unpanicked(async { PicturePicker::save(picker.as_ref(), picture).await }).await?;
    saved.map_err(ErrorCode::from)
}

/// The address the file the user picks shows.
async fn pick_and_read<P: PicturePicker>(picker: Arc<P>) -> Result<PeerKey, ErrorCode> {
    match unpanicked(async { PicturePicker::pick(picker.as_ref()).await }).await? {
        Some(file) => read_picture(file).await,
        None => Err(ErrorCode::DialogCancelled),
    }
}

/// The address a chosen file shows. Reading and decoding block, so they run aside.
async fn read_picture(file: Box<dyn Read + Send>) -> Result<PeerKey, ErrorCode> {
    let read = spawn_blocking(move || {
        let mut bytes = Vec::new();
        // One byte over the bound, so a longer file is refused and not cut short.
        file.take(MAX_PICTURE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ErrorCode::Internal)?;
        from_picture(&bytes).map_err(|error| ErrorCode::from(&error))
    });
    read.await.unwrap_or(Err(ErrorCode::Internal))
}
