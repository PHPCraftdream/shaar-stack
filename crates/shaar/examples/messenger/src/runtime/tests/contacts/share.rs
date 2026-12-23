//! Share codes and pictures: what is exported, what a text, a picked file or a camera frame
//! gives, and the one dialog at a time.

use std::collections::VecDeque;
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, mpsc};

use png::{BitDepth, ColorType, Encoder};
use qrcodegen::{QrCode, QrCodeEcc};
use shaar::PeerKey;
use tokio::sync::watch;

use super::super::scripted::ScriptNet;
use super::super::{App, TestJournal, TestKeys, lock, settle, within};
use super::{app_on, code, contacts_body, fingerprint_of, page_address, peer, refused, saved};
use crate::bridge::{
    Action, ErrorCode, Event, EventBody, FRAME_PIXELS, FRAME_SIDE, ScanFrame, ShareCodeView,
    ShareImportedView,
};
use crate::core::share::to_picture;
use crate::runtime::data::{PicturePicker, SaveError};

/// What the next dialog ends with; with none left the user closes it.
enum Choice {
    File(Vec<u8>),
    /// A file that never ends.
    Endless,
    /// A file that cannot be read.
    Broken,
    /// A file whose read hangs.
    Stuck(Stuck),
    /// The picker panics instead of answering.
    Panic,
}

struct Stuck {
    reading: Arc<AtomicBool>,
    /// The read ends when its sender is dropped.
    release: mpsc::Receiver<()>,
}

impl Read for Stuck {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        self.reading.store(true, SeqCst);
        let _ = self.release.recv();
        Ok(0)
    }
}

struct Broken;

impl Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("broken"))
    }
}

struct TestPicker {
    choices: Mutex<VecDeque<Choice>>,
    /// Dialogs stay open while this is false.
    open: watch::Sender<bool>,
    picks: AtomicUsize,
    /// What the next save dialogs end with; with none left the user closes it.
    save_ends: Mutex<VecDeque<Result<(), SaveError>>>,
    /// The pictures handed to a save dialog.
    saves: Mutex<Vec<Vec<u8>>>,
    /// Holds the decoding of the next camera frame.
    scan_hold: Mutex<Option<mpsc::Receiver<()>>>,
}

impl Default for TestPicker {
    fn default() -> Self {
        Self {
            choices: Mutex::default(),
            open: watch::Sender::new(true),
            picks: AtomicUsize::new(0),
            save_ends: Mutex::default(),
            saves: Mutex::default(),
            scan_hold: Mutex::default(),
        }
    }
}

impl TestPicker {
    fn choose(&self, choice: Choice) {
        lock(&self.choices).push_back(choice);
    }
}

impl PicturePicker for Arc<TestPicker> {
    fn scan_hold(&self) -> Option<mpsc::Receiver<()>> {
        lock(&self.scan_hold).take()
    }

    async fn save(&self, picture: Vec<u8>) -> Result<(), SaveError> {
        lock(&self.saves).push(picture);
        let mut open = self.open.subscribe();
        let opened = open.wait_for(|open| *open).await.map(drop);
        opened.map_err(|_| SaveError::Failed)?;
        let end = lock(&self.save_ends).pop_front();
        end.unwrap_or(Err(SaveError::Cancelled))
    }

    async fn pick(&self) -> Option<Box<dyn Read + Send>> {
        self.picks.fetch_add(1, SeqCst);
        let mut open = self.open.subscribe();
        open.wait_for(|open| *open).await.map(drop).ok()?;
        let choice = lock(&self.choices).pop_front()?;
        let file: Box<dyn Read + Send> = match choice {
            Choice::File(file) => Box::new(Cursor::new(file)),
            Choice::Endless => Box::new(std::io::repeat(0)),
            Choice::Broken => Box::new(Broken),
            Choice::Stuck(file) => Box::new(file),
            Choice::Panic => panic!("the dialog broke"),
        };
        Some(file)
    }
}

async fn app_with_picker() -> (App, Arc<TestPicker>, Vec<PeerKey>) {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let own = saved(&keys, &journal, 2, |_| {}).await;
    let picker = Arc::<TestPicker>::default();
    let mut app = app_on(ScriptNet::default(), Arc::clone(&picker), keys, journal);
    app.ask(Action::PageReady).await;
    (app, picker, own.iter().map(PeerKey::of).collect())
}

fn imported(key: PeerKey) -> EventBody {
    EventBody::ShareImported(ShareImportedView {
        code: code(key),
        fingerprint: fingerprint_of(key),
    })
}

fn gray_png(width: usize, height: usize, gray: &[u8]) -> Vec<u8> {
    let side = |length| u32::try_from(length).expect("a small side");
    let mut file = Vec::new();
    let mut encoder = Encoder::new(&mut file, side(width), side(height));
    encoder.set_color(ColorType::Grayscale);
    encoder.set_depth(BitDepth::Eight);
    let mut writer = encoder.write_header().expect("the header is written");
    writer
        .write_image_data(gray)
        .expect("the pixels are written");
    writer.finish().expect("the picture ends");
    file
}

/// A QR picture of any text.
fn drawn(text: &str) -> Vec<u8> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium).expect("the text fits");
    let side = (code.size() + 8) * 8;
    let gray: Vec<u8> = (0..side * side)
        .map(|at| {
            let dark = code.get_module(at % side / 8 - 4, at / side / 8 - 4);
            if dark { 0 } else { 255 }
        })
        .collect();
    let side = usize::try_from(side).expect("a small side");
    gray_png(side, side, &gray)
}

/// The pictures of two addresses side by side.
fn both(left: PeerKey, right: PeerKey) -> Vec<u8> {
    let pixels = |key| {
        let file = to_picture(key).expect("the picture is drawn");
        let mut reader = png::Decoder::new(Cursor::new(file))
            .read_info()
            .expect("our picture opens");
        let mut gray = vec![0; reader.output_buffer_size().expect("a small picture")];
        reader.next_frame(&mut gray).expect("our picture decodes");
        (reader.info().width as usize, gray)
    };
    let (side, left) = pixels(left);
    let (_, right) = pixels(right);
    let mut gray = Vec::with_capacity(2 * side * side);
    for (left, right) in left.chunks(side).zip(right.chunks(side)) {
        gray.extend_from_slice(left);
        gray.extend_from_slice(right);
    }
    gray_png(2 * side, side, &gray)
}

#[tokio::test(start_paused = true)]
async fn a_code_is_exported_and_one_is_read_without_any_change() {
    let (mut app, _, own) = app_with_picker().await;
    let revision = app.journal.revision();
    let export = |id| Action::ShareExport {
        address_id: page_address(id),
    };
    let (request, events) = app.ask(export(2)).await;
    let body = EventBody::ShareCode(ShareCodeView {
        address_id: page_address(2),
        code: code(own[1]),
    });
    assert_eq!(events, [Event::answer(request, body)]);
    let (request, events) = app.ask(export(9)).await;
    assert_eq!(events, [refused(request, ErrorCode::UnknownAddress)]);

    for key in [peer(1), own[0]] {
        let (request, events) = app.ask(Action::ShareImport { code: code(key) }).await;
        assert_eq!(events, [Event::answer(request, imported(key))]);
    }
    let mut damaged = peer(1).to_share_code();
    let last = damaged.pop().expect("a share code is not empty");
    damaged.push(if last == '2' { '3' } else { '2' });
    let damaged = crate::bridge::ShareCodeText::new(&damaged).expect("the text is valid");
    let (request, events) = app.ask(Action::ShareImport { code: damaged }).await;
    assert_eq!(events, [refused(request, ErrorCode::InvalidShareCode)]);

    assert_eq!(app.journal.revision(), revision);
    let (_, events) = app.ask(Action::PageReady).await;
    assert_eq!(events[1], Event::push(contacts_body(1, Vec::new())));
}

#[tokio::test(start_paused = true)]
async fn every_picture_has_its_answer() {
    let (mut app, picker, _) = app_with_picker().await;
    let good = to_picture(peer(1)).expect("the picture is drawn");
    let white = gray_png(64, 64, &[255; 4096]);
    let cases = [
        (Some(Choice::File(good)), imported(peer(1))),
        (None, EventBody::Error(ErrorCode::DialogCancelled)),
        (
            Some(Choice::File(white)),
            EventBody::Error(ErrorCode::NoQrCode),
        ),
        (
            Some(Choice::File(b"not a picture".to_vec())),
            EventBody::Error(ErrorCode::NoQrCode),
        ),
        (
            Some(Choice::File(both(peer(1), peer(2)))),
            EventBody::Error(ErrorCode::SeveralAddresses),
        ),
        (
            Some(Choice::File(drawn("https://example.invalid/"))),
            EventBody::Error(ErrorCode::InvalidShareCode),
        ),
        // Read up to the bound only.
        (
            Some(Choice::Endless),
            EventBody::Error(ErrorCode::PictureTooLarge),
        ),
        (Some(Choice::Broken), EventBody::Error(ErrorCode::Internal)),
    ];
    for (choice, body) in cases {
        if let Some(choice) = choice {
            picker.choose(choice);
        }
        let (request, events) = app.ask(Action::SharePickPicture).await;
        assert_eq!(events, [Event::answer(request, body)]);
    }
}

#[tokio::test(start_paused = true)]
async fn one_picture_is_picked_at_a_time() {
    let (mut app, picker, _) = app_with_picker().await;
    picker.open.send_replace(false);
    let file = to_picture(peer(1)).expect("the picture is drawn");
    picker.choose(Choice::File(file));
    let first = app.send(Action::SharePickPicture);
    settle().await;
    let (second, events) = app.ask(Action::SharePickPicture).await;
    assert_eq!(events, [refused(second, ErrorCode::LimitExceeded)]);
    assert_eq!(picker.picks.load(SeqCst), 1);

    picker.open.send_replace(true);
    assert_eq!(app.quiet().await, [Event::answer(first, imported(peer(1)))]);
    let (third, events) = app.ask(Action::SharePickPicture).await;
    assert_eq!(events, [refused(third, ErrorCode::DialogCancelled)]);
}

#[tokio::test(start_paused = true)]
async fn shutdown_ends_the_wait_of_an_open_dialog() {
    let (mut app, picker, _) = app_with_picker().await;
    picker.open.send_replace(false);
    app.send(Action::SharePickPicture);
    settle().await;
    assert_eq!(picker.picks.load(SeqCst), 1, "the dialog is open");
    within(app.handle.shutdown()).await;
    assert_eq!(Arc::strong_count(&picker), 1);
}

#[tokio::test(start_paused = true)]
async fn a_picker_that_panics_fails_its_command_and_stays_usable() {
    let (mut app, picker, _) = app_with_picker().await;
    picker.choose(Choice::Panic);
    let (request, events) = app.ask(Action::SharePickPicture).await;
    assert_eq!(events, [refused(request, ErrorCode::Internal)]);
    let file = to_picture(peer(1)).expect("the picture is drawn");
    picker.choose(Choice::File(file));
    let (request, events) = app.ask(Action::SharePickPicture).await;
    assert_eq!(events, [Event::answer(request, imported(peer(1)))]);
}

#[tokio::test(start_paused = true)]
async fn the_saved_picture_is_the_displayed_one_and_gives_its_key_back() {
    let (mut app, picker, own) = app_with_picker().await;
    let revision = app.journal.revision();
    lock(&picker.save_ends).push_back(Ok(()));
    let save = |id| Action::ShareSavePicture {
        address_id: page_address(id),
    };
    let (request, events) = app.ask(save(2)).await;
    let body = EventBody::SharePictureSaved(page_address(2));
    assert_eq!(events, [Event::answer(request, body)]);
    let file = lock(&picker.saves).pop().expect("a saved picture");
    assert_eq!(app.handle.qr_png("qr/2.png"), Some(file.clone()));

    picker.choose(Choice::File(file));
    let (request, events) = app.ask(Action::SharePickPicture).await;
    assert_eq!(events, [Event::answer(request, imported(own[1]))]);
    assert_eq!(app.journal.revision(), revision);
}

#[tokio::test(start_paused = true)]
async fn every_refused_save_has_its_code() {
    let (mut app, picker, _) = app_with_picker().await;
    let save = |id| Action::ShareSavePicture {
        address_id: page_address(id),
    };
    let cases = [
        (SaveError::Cancelled, ErrorCode::DialogCancelled),
        (SaveError::Unavailable, ErrorCode::Unsupported),
        (SaveError::Failed, ErrorCode::PictureNotSaved),
    ];
    for (end, code) in cases {
        lock(&picker.save_ends).push_back(Err(end));
        let (request, events) = app.ask(save(1)).await;
        assert_eq!(events, [refused(request, code)]);
    }
    // No dialog opens for an address that is not there.
    let (request, events) = app.ask(save(9)).await;
    assert_eq!(events, [refused(request, ErrorCode::UnknownAddress)]);
    assert_eq!(lock(&picker.saves).len(), cases.len());
}

#[tokio::test(start_paused = true)]
async fn a_save_dialog_is_the_one_dialog_and_shutdown_ends_its_wait() {
    let (mut app, picker, _) = app_with_picker().await;
    picker.open.send_replace(false);
    app.send(Action::ShareSavePicture {
        address_id: page_address(1),
    });
    settle().await;
    let (second, events) = app.ask(Action::SharePickPicture).await;
    assert_eq!(events, [refused(second, ErrorCode::LimitExceeded)]);
    assert_eq!(picker.picks.load(SeqCst), 0);
    within(app.handle.shutdown()).await;
    assert_eq!(Arc::strong_count(&picker), 1);
}

/// The clock runs: a paused one does not move while a blocking read is in flight.
#[tokio::test]
async fn shutdown_does_not_wait_for_a_read_that_hangs() {
    let (mut app, picker, _) = app_with_picker().await;
    let reading = Arc::<AtomicBool>::default();
    let (release, released) = mpsc::channel();
    picker.choose(Choice::Stuck(Stuck {
        reading: Arc::clone(&reading),
        release: released,
    }));
    app.send(Action::SharePickPicture);
    within(async {
        while !reading.load(SeqCst) {
            settle().await;
        }
    })
    .await;
    within(app.handle.shutdown()).await;
    // Lets the blocking thread end, so that the runtime of the case can end too.
    drop(release);
}

/// A camera frame with `picture`, a PNG no larger than a frame, at its top left on white.
fn frame(picture: &[u8]) -> ScanFrame {
    let mut reader = png::Decoder::new(Cursor::new(picture))
        .read_info()
        .expect("our picture opens");
    let mut gray = vec![0; reader.output_buffer_size().expect("a small picture")];
    reader.next_frame(&mut gray).expect("our picture decodes");
    let side = reader.info().width as usize;
    // Every second pixel of a drawn picture keeps four pixels of each module.
    let half = side / 2;
    let mut pixels = vec![255; FRAME_PIXELS];
    for y in 0..half {
        for x in 0..half {
            pixels[y * FRAME_SIDE + x] = gray[2 * y * side + 2 * x];
        }
    }
    ScanFrame::from_gray(&pixels).expect("a whole frame")
}

/// The clock runs: the decoding is a blocking call.
#[tokio::test]
async fn every_camera_frame_has_its_answer_and_changes_nothing() {
    let (mut app, _, own) = app_with_picker().await;
    let revision = app.journal.revision();
    let blank = ScanFrame::from_gray(&vec![255; FRAME_PIXELS]).expect("a whole frame");
    let cases = [
        (
            frame(&to_picture(peer(1)).expect("drawn")),
            imported(peer(1)),
        ),
        (frame(&to_picture(own[0]).expect("drawn")), imported(own[0])),
        (blank, EventBody::Error(ErrorCode::NoQrCode)),
        (
            frame(&drawn("https://example.invalid/")),
            EventBody::Error(ErrorCode::InvalidShareCode),
        ),
    ];
    for (frame, body) in cases {
        let (request, events) = app.ask(Action::ShareScanFrame { frame }).await;
        assert_eq!(events, [Event::answer(request, body)]);
    }
    assert_eq!(app.journal.revision(), revision);
}

#[tokio::test]
async fn one_camera_frame_is_read_at_a_time() {
    let (mut app, picker, _) = app_with_picker().await;
    let picture = to_picture(peer(1)).expect("the picture is drawn");
    let scan = || Action::ShareScanFrame {
        frame: frame(&picture),
    };
    let (release, held) = mpsc::channel();
    *lock(&picker.scan_hold) = Some(held);
    let first = app.send(scan());
    let (second, events) = app.ask(scan()).await;
    assert_eq!(events, [refused(second, ErrorCode::LimitExceeded)]);
    drop(release);
    assert_eq!(app.quiet().await, [Event::answer(first, imported(peer(1)))]);
    let (third, events) = app.ask(scan()).await;
    assert_eq!(events, [Event::answer(third, imported(peer(1)))]);
}
