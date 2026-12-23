//! What the window lets the web view do: where it may navigate and which messages of the page
//! reach the runtime.

use super::unlock::keys::is_request;
use super::unlock::{CHANGE, PREFIX, STATUS};
use crate::bridge::MAX_MESSAGE_BYTES;

/// Longest message of a password screen: two passwords of 256 UTF-16 units each.
pub const MAX_VAULT_BYTES: usize = 1600;

/// The scheme of the custom protocol.
pub const SCHEME: &str = "shaar";
/// The only page.
pub const START_URL: &str = "shaar://localhost/index.html";

/// The page as the web view may name it: WebView2 serves a custom scheme as
/// `http://<scheme>.localhost`.
const PAGES: [&str; 2] = ["http://shaar.localhost/index.html", START_URL];

/// Whether `url` is the embedded page, with or without a fragment.
pub fn is_page(url: &str) -> bool {
    PAGES.iter().any(|page| {
        url.strip_prefix(page)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('#'))
    })
}

/// Whether a message is handed to the runtime: sent by the embedded page, an object by its
/// first byte and no longer than a command may be. The runtime parses the rest of the shape.
pub fn accepts_message(source: &str, text: &str) -> bool {
    is_page(source) && text.len() <= MAX_MESSAGE_BYTES && text.starts_with('{')
}

/// Whether a message is handed to the password gate: sent by the embedded page, with the
/// prefix of the gate and short.
pub fn accepts_vault_message(source: &str, text: &str) -> bool {
    is_page(source) && text.len() <= MAX_VAULT_BYTES && text.starts_with(PREFIX)
}

/// Where a message of the web view goes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    /// To the password gate.
    Gate,
    /// A reloaded page asks for the screen of a store that is open: answered at once.
    Reopened,
    /// A change of the password of the open store.
    Change,
    /// An export or import of the keys of the open store.
    Keys,
    /// A late message of the gate, or a change or keys request before the store is open:
    /// nothing to do.
    Ignored,
    /// To the runtime.
    Command,
    Refused,
}

/// The route of a message; `open` once the store is open and the runtime runs. A message with
/// the prefix of the gate never reaches the runtime.
pub fn route(source: &str, text: &str, open: bool) -> Route {
    if text.starts_with(PREFIX) {
        match (accepts_vault_message(source, text), open) {
            (false, _) => Route::Refused,
            (true, false) if text.starts_with(CHANGE) || is_request(text) => Route::Ignored,
            (true, false) => Route::Gate,
            (true, true) if text == STATUS => Route::Reopened,
            (true, true) if text.starts_with(CHANGE) => Route::Change,
            (true, true) if is_request(text) => Route::Keys,
            (true, true) => Route::Ignored,
        }
    } else if open && accepts_message(source, text) {
        Route::Command
    } else {
        Route::Refused
    }
}
