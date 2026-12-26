//! The window itself: `tao` for the window and its event loop, `wry` for the system web view.

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use shaar::identity::DEFAULT_KEY_COST;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::run_return::EventLoopExtRunReturn;
use tao::platform::windows::WindowExtWindows;
use tao::window::WindowBuilder;
use tokio::sync::{mpsc, oneshot};
use wry::http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use wry::http::{Request, Response, StatusCode};
use wry::{
    NewWindowResponse, PermissionKind, PermissionResponse, WebContext, WebView, WebViewBuilder,
    WebViewBuilderExtWindows,
};
use zeroize::Zeroizing;

use super::assets::{self, Reply};
use super::guard::{self, Route, SCHEME, START_URL};
use super::pump::{RuntimeThread, SHUTDOWN_BOUND, pump, shut_down};
use super::unlock::keys;
use super::unlock::{
    self, Gate, Parts, Problem as VaultProblem, Reply as VaultReply, Screen as VaultScreen,
};
use super::{DialogPicker, SystemClock, state_folder, web_profile};
use crate::runtime::{CommandSender, KeysError, Pictures, Runtime};

/// Set once, when the store is open and the runtime runs.
type Opened = Arc<OnceLock<(CommandSender, Pictures)>>;

/// What the runtime thread tells the event loop.
enum Signal {
    /// One event text, escaped for a script context.
    Deliver(String),
    /// One script of a password screen; it takes no part in the pacing of events.
    Vault(String),
    /// The runtime thread has ended.
    Ended,
}

/// What the page asks of the runtime thread beside the commands.
struct Asked {
    vault: mpsc::Receiver<Zeroizing<String>>,
    keys: mpsc::Receiver<Zeroizing<String>>,
}

/// Tells the event loop that the runtime thread ended, also by a panic.
struct EndNotice(EventLoopProxy<Signal>);

impl Drop for EndNotice {
    fn drop(&mut self) {
        // Refused only when the loop is gone already.
        let _ = self.0.send_event(Signal::Ended);
    }
}

/// The variable by which the smoke test of a debug build adds browser arguments.
#[cfg(debug_assertions)]
const TEST_ARGUMENTS: &str = "SHAAR_WINDOW_TEST_ARGUMENTS";
/// What the library passes when the application names no argument of its own.
#[cfg(debug_assertions)]
const BROWSER_DEFAULTS: &str = concat!(
    "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection",
    " --autoplay-policy=no-user-gesture-required",
);

/// Opens the window and returns once it is closed and the runtime is shut down.
pub fn run() -> Result<(), &'static str> {
    // Every variable of the loader is refused, in every profile: a release run cannot prove
    // what it would have done, so the shell starts with none of them.
    for name in std::env::vars_os().map(|(name, _)| name) {
        if name
            .as_encoded_bytes()
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"WEBVIEW2_"))
        {
            return Err("unset WEBVIEW2_ environment variables before starting");
        }
    }
    // Without it WebView2 would make its profile beside the executable.
    let profile = web_profile(std::env::var_os("LOCALAPPDATA"))
        .ok_or("no local application data folder: set LOCALAPPDATA")?;
    let state = state_folder(std::env::var_os("LOCALAPPDATA"))
        .ok_or("no local application data folder: set LOCALAPPDATA")?;
    let mut events = EventLoopBuilder::<Signal>::with_user_event().build();
    let window = WindowBuilder::new()
        .with_title("Shaar Messenger")
        .with_inner_size(LogicalSize::new(960.0, 720.0))
        .with_min_inner_size(LogicalSize::new(360.0, 480.0))
        .build(&events)
        .map_err(|_| "the window could not be opened")?;

    // One event is in flight at a time, so one place is enough.
    let (done, delivered) = mpsc::channel(1);
    // The page waits for each answer of a password screen, so one place is enough.
    let (ask, asked) = mpsc::channel(1);
    let (ask_keys, asked_keys) = mpsc::channel(1);
    let asked = Asked {
        vault: asked,
        keys: asked_keys,
    };
    let opened = Opened::default();
    let gate = Gate::new(state, DEFAULT_KEY_COST);
    let proxy = events.create_proxy();
    let echo = events.create_proxy();
    let shared = Arc::clone(&opened);
    // Declared before the web view: the view goes first, then the runtime is waited for.
    let picker = DialogPicker {
        owner: window.hwnd(),
    };
    let runtime = RuntimeThread::spawn(move |stop| {
        serve(picker, proxy, gate, &shared, asked, delivered, stop)
    })
    .map_err(|_| "the runtime thread could not be started")?;
    let pictured = Arc::clone(&opened);

    // Outlives the web view.
    let mut context = WebContext::new(Some(profile));
    let builder = WebViewBuilder::new_with_web_context(&mut context)
        .with_custom_protocol(SCHEME.to_owned(), move |_, request| {
            answer(&request, &pictured)
        })
        .with_ipc_handler(move |request: Request<String>| {
            receive(request, &opened, &ask, &ask_keys, &echo);
        })
        .with_navigation_handler(|url| guard::is_page(&url))
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_permission_handler(permission)
        .with_devtools(cfg!(debug_assertions))
        .with_browser_accelerator_keys(false)
        .with_default_context_menus(false)
        // No cache or page storage of the web view is kept.
        .with_incognito(true)
        .with_url(START_URL);
    // Only debug builds accept the application's own smoke-test arguments.
    #[cfg(debug_assertions)]
    let builder = match std::env::var(TEST_ARGUMENTS) {
        Ok(extra) => builder.with_additional_browser_args(format!("{BROWSER_DEFAULTS} {extra}")),
        Err(_) => builder,
    };
    let view = builder
        .build(&window)
        .map_err(|_| "the web view could not be created: is the WebView2 runtime installed?")?;

    let mut failure = None;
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
            Event::UserEvent(Signal::Deliver(text)) => {
                if !deliver(&view, &text, &done) {
                    // A window without its web view is dead.
                    failure = Some("the web view stopped working");
                    window.set_visible(false);
                    *flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(Signal::Vault(script)) => {
                if view.evaluate_script(&script).is_err() {
                    failure = Some("the web view stopped working");
                    window.set_visible(false);
                    *flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(Signal::Ended) => {
                failure = Some("the runtime ended unexpectedly");
                *flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
    drop(view);
    drop(runtime);
    failure.map_or(Ok(()), Err)
}

/// What the page may use. The camera is granted without a question: the page asks for it
/// only when the user presses the scan button, and no other page can be shown.
fn permission(kind: PermissionKind) -> PermissionResponse {
    match kind {
        PermissionKind::Camera => PermissionResponse::Allow,
        // The muted preview of the camera plays by the browser's own rule.
        PermissionKind::Autoplay => PermissionResponse::Default,
        _ => PermissionResponse::Deny,
    }
}

/// The body of the runtime thread.
fn serve(
    picker: DialogPicker,
    proxy: EventLoopProxy<Signal>,
    gate: Gate,
    opened: &Opened,
    asked: Asked,
    delivered: mpsc::Receiver<()>,
    mut stop: oneshot::Receiver<()>,
) {
    let _ended = EndNotice(proxy.clone());
    let Ok(tokio) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    tokio.block_on(async move {
        let Asked {
            vault: mut asked,
            keys: asked_keys,
        } = asked;
        let tell = |reply: VaultReply| proxy.send_event(Signal::Vault(reply.script())).is_ok();
        let Some(parts) = unlock::open(gate, &mut asked, &mut stop, tell).await else {
            return;
        };
        let Parts {
            keys,
            journal,
            net,
            vault,
        } = parts;
        let runtime = Runtime::start(net, keys, journal, picker, SystemClock);
        // Set here alone, so never refused.
        let _ = opened.set((runtime.commands(), runtime.pictures()));
        if !tell(VaultReply::OPENED) {
            shut_down(runtime).await;
            return;
        }
        let answers = proxy.clone();
        let answer =
            move |reply: VaultReply| answers.send_event(Signal::Vault(reply.script())).is_ok();
        // Beside the pump: a change neither holds back events nor is held back by them.
        let (closing, closed) = oneshot::channel();
        let changes = tokio::spawn(unlock::changes(vault, asked, closed, answer));
        let answers = proxy.clone();
        let answer =
            move |reply: keys::Answer| answers.send_event(Signal::Vault(reply.script())).is_ok();
        let backups = tokio::spawn(keys::serve(runtime.keys(), asked_keys, answer));
        let send = move |text| proxy.send_event(Signal::Deliver(text)).is_ok();
        pump(runtime, send, delivered, stop).await;
        drop(closing);
        // The runtime is gone: an export or import has its answer already.
        backups.abort();
        // A change left running is safe to cut: the old password or the new one stays.
        if tokio::time::timeout(SHUTDOWN_BOUND, changes).await.is_err() {
            eprintln!("shaar-messenger: the password change did not end in time");
        }
    });
    // A blocking call of a given-up shutdown is not waited for.
    tokio.shutdown_background();
}

/// Runs one event in the page; `done` hears of it when the web view has run it. `false` when
/// the web view takes no script.
fn deliver(view: &WebView, text: &str, done: &mpsc::Sender<()>) -> bool {
    let script = format!("window.shaarBridge&&window.shaarBridge.receive({text})");
    let ran = done.clone();
    view.evaluate_script_with_callback(&script, move |_| {
        let _ = ran.try_send(());
    })
    .is_ok()
}

fn receive(
    request: Request<String>,
    opened: &Opened,
    ask: &mpsc::Sender<Zeroizing<String>>,
    ask_keys: &mpsc::Sender<Zeroizing<String>>,
    proxy: &EventLoopProxy<Signal>,
) {
    let source = request.uri().to_string();
    // May hold the password: wiped on drop. No message here names it.
    let text = Zeroizing::new(request.into_body());
    let open = opened.get();
    match (guard::route(&source, &text, open.is_some()), open) {
        (Route::Gate, _) => {
            if ask.try_send(text).is_err() {
                eprintln!("shaar-messenger: a request to open the store was dropped");
            }
        }
        (Route::Reopened, _) => {
            // Refused only when the loop is gone.
            let _ = proxy.send_event(Signal::Vault(VaultReply::OPENED.script()));
        }
        (Route::Change, _) => {
            if let Err(error) = ask.try_send(text) {
                eprintln!("shaar-messenger: a change of the password was dropped");
                if let Some(request) = unlock::change_id(&error.into_inner()) {
                    let refused = VaultReply {
                        screen: VaultScreen::Changed(request),
                        problem: Some(VaultProblem::Failed),
                    };
                    // Refused only when the loop is gone.
                    let _ = proxy.send_event(Signal::Vault(refused.script()));
                }
            }
        }
        (Route::Keys, _) => {
            if let Err(error) = ask_keys.try_send(text) {
                eprintln!("shaar-messenger: a keys request was dropped");
                if let Some(request) = keys::request_id(&error.into_inner()) {
                    let refused = keys::Answer {
                        request,
                        outcome: Err(KeysError::Busy),
                    };
                    // Refused only when the loop is gone.
                    let _ = proxy.send_event(Signal::Vault(refused.script()));
                }
            }
        }
        (Route::Ignored, _) => {}
        (Route::Command, Some((commands, _))) => {
            // A command holds no password: the runtime takes its own copy.
            if commands.submit(text.as_str().to_owned()).is_err() {
                eprintln!("shaar-messenger: a command was dropped, the runtime takes no more");
            }
        }
        _ => eprintln!("shaar-messenger: a message of the web view was refused"),
    }
}

fn answer(request: &Request<Vec<u8>>, opened: &Opened) -> Response<Cow<'static, [u8]>> {
    let Reply {
        status,
        content_type,
        body,
    } = assets::respond(request.method().as_str(), request.uri().path(), |path| {
        opened.get().and_then(|(_, pictures)| pictures.png(path))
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

#[cfg(test)]
mod tests {
    use wry::{PermissionKind, PermissionResponse};

    use super::permission;

    #[test]
    fn only_the_camera_is_granted() {
        assert_eq!(
            permission(PermissionKind::Camera),
            PermissionResponse::Allow
        );
        let by_default = permission(PermissionKind::Autoplay);
        assert_eq!(by_default, PermissionResponse::Default);
        let refused = [
            PermissionKind::Microphone,
            PermissionKind::Geolocation,
            PermissionKind::Notifications,
            PermissionKind::ClipboardRead,
            PermissionKind::DisplayCapture,
            PermissionKind::FileSystemAccess,
            PermissionKind::Other,
        ];
        for kind in refused {
            assert_eq!(permission(kind), PermissionResponse::Deny, "{kind}");
        }
    }
}
