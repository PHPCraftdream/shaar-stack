//! The QR code of a camera frame, one frame at a time. The frame is neither kept nor logged.

use tokio::task::spawn_blocking;

use super::super::output::Ticket;
use super::super::{Env, Owner};
use crate::bridge::{ErrorCode, FRAME_SIDE, ScanFrame};
use crate::core::share::from_gray;

impl<E: Env> Owner<E> {
    pub(in super::super) fn scan_share_frame(&mut self, ticket: Ticket, frame: ScanFrame) {
        if self.share.scanning {
            return self.output.fail(ticket, ErrorCode::LimitExceeded);
        }
        self.share.scanning = true;
        #[cfg(test)]
        let hold = crate::runtime::data::PicturePicker::scan_hold(self.share.picker.as_ref());
        // Decoding blocks, so it runs aside.
        let read = spawn_blocking(move || {
            #[cfg(test)]
            if let Some(held) = hold {
                // A dropped sender releases too.
                let _ = held.recv();
            }
            from_gray(FRAME_SIDE, FRAME_SIDE, &frame.gray())
                .map_err(|error| ErrorCode::from(&error))
        });
        self.spawn(read, move |owner: &mut Self, read| {
            owner.share.scanning = false;
            owner.imported(ticket, read.unwrap_or(Err(ErrorCode::Internal)));
        });
    }
}
