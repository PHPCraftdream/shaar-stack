//! The window itself: `tao` for the window and its event loop, `wry` for the system web view.

use std::borrow::Cow;

use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::run_return::EventLoopExtRunReturn;
use tao::window::WindowBuilder;
use tokio::sync::{mpsc, oneshot};
use wry::http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use wry::http::{Request, Response, StatusCode};
use wry::{NewWindowResponse, WebView, WebViewBuilder, WebViewBuilderExtWindows};

use super::assets::{self, Reply};
use super::guard::{self, SCHEME, START_URL};
use super::pump::{RuntimeThread, pump};
use super::{NoPicker, SystemClock};
use crate::runtime::data::{MemoryJournal, MemoryKeys};
use crate::runtime::net::SdkNet;
use crate::runtime::{CommandSender, Pictures, Runtime};

/// What the runtime thread tells the event loop.
enum Signal {
    /// One event text, escaped for a script context.
    Deliver(String),
    /// The runtime thread has ended.
    Ended,
}

/// Tells the event loop that the runtime thread ended, also by a panic.
struct EndNotice(EventLoopProxy<Signal>);

impl Drop for EndNotice {
    fn drop(&mut self) {
        // Refused only when the loop is gone already.
        let _ = self.0.send_event(Signal::Ended);
    }
}

/// Opens the window and returns once it is closed and the runtime is shut down.
pub fn run() -> Result<(), &'static str> {
    let mut events = EventLoopBuilder::<Signal>::with_user_event().build();
    let window = WindowBuilder::new()
        .with_title("Shaar Messenger")
        .with_inner_size(LogicalSize::new(960.0, 720.0))
        .with_min_inner_size(LogicalSize::new(360.0, 480.0))
        .build(&events)
        .map_err(|_| "the window could not be opened")?;

    // One event is in flight at a time, so one place is enough.
    let (done, delivered) = mpsc::channel(1);
    let (ready, started) = std::sync::mpsc::sync_channel(1);
    let proxy = events.create_proxy();
    // Declared before the web view: the view goes first, then the runtime is waited for.
    let runtime = RuntimeThread::spawn(move |stop| serve(proxy, ready, delivered, stop))
        .map_err(|_| "the runtime thread could not be started")?;
    let (commands, pictures) = started.recv().map_err(|_| "the runtime did not start")?;

    let view = WebViewBuilder::new()
        .with_custom_protocol(SCHEME.to_owned(), move |_, request| {
            answer(&request, &pictures)
        })
        .with_ipc_handler(move |request: Request<String>| receive(request, &commands))
        .with_navigation_handler(|url| guard::is_page(&url))
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_devtools(cfg!(debug_assertions))
        .with_browser_accelerator_keys(false)
        // No cache or page storage of the web view is kept.
        .with_incognito(true)
        .with_url(START_URL)
        .build(&window)
        .map_err(|_| "the web view could not be created: is the WebView2 runtime installed?")?;

    let mut failed = false;
    events.run_return(|event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                // Hidden at once: the shutdown that follows may take seconds.
                window.set_visible(false);
                *flow = ControlFlow::Exit;
            }
            Event::UserEvent(Signal::Deliver(text)) => deliver(&view, &text, &done),
            Event::UserEvent(Signal::Ended) => {
                failed = true;
                *flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
    drop(view);
    drop(runtime);
    if failed {
        Err("the runtime ended unexpectedly")
    } else {
        Ok(())
    }
}

/// The body of the runtime thread.
fn serve(
    proxy: EventLoopProxy<Signal>,
    ready: std::sync::mpsc::SyncSender<(CommandSender, Pictures)>,
    delivered: mpsc::Receiver<()>,
    stop: oneshot::Receiver<()>,
) {
    let _ended = EndNotice(proxy.clone());
    let Ok(tokio) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    tokio.block_on(async move {
        let runtime = Runtime::start(
            SdkNet::public(),
            MemoryKeys::default(),
            MemoryJournal::default(),
            NoPicker,
            SystemClock,
        );
        if ready
            .send((runtime.commands(), runtime.pictures()))
            .is_err()
        {
            runtime.shutdown().await;
            return;
        }
        let send = move |text| proxy.send_event(Signal::Deliver(text)).is_ok();
        pump(runtime, send, delivered, stop).await;
    });
}

/// Runs one event in the page; `done` hears of it when the web view has run it.
fn deliver(view: &WebView, text: &str, done: &mpsc::Sender<()>) {
    let script = format!("window.shaarBridge&&window.shaarBridge.receive({text})");
    let ran = done.clone();
    let asked = view.evaluate_script_with_callback(&script, move |_| {
        let _ = ran.try_send(());
    });
    if asked.is_err() {
        eprintln!("shaar-messenger: an event did not reach the page");
        let _ = done.try_send(());
    }
}

fn receive(request: Request<String>, commands: &CommandSender) {
    let source = request.uri().to_string();
    let text = request.into_body();
    // Neither message names the text: it is the user's.
    if !guard::accepts_message(&source, &text) {
        eprintln!("shaar-messenger: a message of the web view was refused");
    } else if commands.submit(text).is_err() {
        eprintln!("shaar-messenger: a command was dropped, the runtime takes no more");
    }
}

fn answer(request: &Request<Vec<u8>>, pictures: &Pictures) -> Response<Cow<'static, [u8]>> {
    let Reply {
        status,
        content_type,
        body,
    } = assets::respond(request.method().as_str(), request.uri().path(), |path| {
        pictures.png(path)
    });
    let mut response = Response::new(body);
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    for (name, value) in assets::HEADERS {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    response
}
