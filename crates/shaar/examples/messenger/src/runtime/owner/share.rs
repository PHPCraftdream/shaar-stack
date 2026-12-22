//! Handing an address over: its share code, and reading the code of another one, from a text
//! or a picture. Nothing here changes the model.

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
use crate::core::share::{MAX_PICTURE_BYTES, from_picture};
use crate::core::state::AddressId;
use crate::runtime::data::PicturePicker;

/// What the owner keeps about the sharing of addresses.
pub(super) struct ShareState<P: PicturePicker> {
    picker: Arc<P>,
    /// Ends the wait of the open dialog; present while a pick is in flight.
    picking: Option<oneshot::Sender<()>>,
}

impl<P: PicturePicker> ShareState<P> {
    pub(super) fn new(picker: P) -> Self {
        Self {
            picker: Arc::new(picker),
            picking: None,
        }
    }

    /// Ends the wait for the user, at shutdown.
    pub(super) fn stop(&mut self) {
        self.picking = None;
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

    /// One dialog at a time.
    pub(super) fn pick_share_picture(&mut self, ticket: Ticket) {
        if self.share.picking.is_some() {
            return self.output.fail(ticket, ErrorCode::LimitExceeded);
        }
        let (stop, stopped) = oneshot::channel::<()>();
        self.share.picking = Some(stop);
        let picker = Arc::clone(&self.share.picker);
        self.spawn(
            async move {
                // The stop also ends a read that hangs. Its blocking thread cannot be cancelled
                // and may outlive the owner; a tokio runtime that is dropped waits for it.
                tokio::select! {
                    biased;
                    _ = stopped => Err(ErrorCode::DialogCancelled),
                    read = pick_and_read(picker) => read,
                }
            },
            move |owner: &mut Self, read| {
                owner.share.picking = None;
                owner.imported(ticket, read);
            },
        );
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

/// The address the file the user picks shows. A panic of the picker is a failure like any
/// other, so that the command is answered and the next one may pick.
async fn pick_and_read<P: PicturePicker>(picker: Arc<P>) -> Result<PeerKey, ErrorCode> {
    let mut pick = pin!(async { PicturePicker::pick(picker.as_ref()).await });
    let chosen = poll_fn(|context| {
        catch_unwind(AssertUnwindSafe(|| pick.as_mut().poll(context))).map_or_else(
            |_| Poll::Ready(Err(ErrorCode::Internal)),
            |polled| polled.map(Ok),
        )
    })
    .await?;
    match chosen {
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
