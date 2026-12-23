//! What the window lets the web view do: where it may navigate and which messages of the page
//! reach the runtime.

use crate::bridge::MAX_MESSAGE_BYTES;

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
