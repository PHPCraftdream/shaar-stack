//! What the custom protocol answers: the embedded files of the page and the pictures.

use std::borrow::Cow;

const HTML: &str = "text/html; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const SCRIPT: &str = "text/javascript; charset=utf-8";
const PNG: &str = "image/png";
const PLAIN: &str = "text/plain; charset=utf-8";

/// The content policy of every answer: the policy of the page, and no framing of it.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; \
    style-src 'self'; img-src 'self'; connect-src 'none'; font-src 'none'; object-src 'none'; \
    base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// The headers of every answer besides its content type; the names are lower case.
pub const HEADERS: [(&str, &str); 5] = [
    ("content-security-policy", CONTENT_SECURITY_POLICY),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
    ("cross-origin-resource-policy", "same-origin"),
];

macro_rules! asset {
    ($path:literal, $kind:expr) => {
        (
            $path,
            $kind,
            include_bytes!(concat!("../../assets/", $path)).as_slice(),
        )
    };
}

/// Every file the page is made of; nothing is read from disk at run time.
const ASSETS: &[(&str, &str, &[u8])] = &[
    asset!("index.html", HTML),
    asset!("scripts/app.js", SCRIPT),
    asset!("scripts/bridge.js", SCRIPT),
    asset!("scripts/dom.js", SCRIPT),
    asset!("scripts/screens/add_contact/scanner.js", SCRIPT),
    asset!("scripts/screens/add_contact/screen.js", SCRIPT),
    asset!("scripts/screens/addresses.js", SCRIPT),
    asset!("scripts/screens/contacts.js", SCRIPT),
    asset!("scripts/screens/conversation.js", SCRIPT),
    asset!("scripts/screens/rotation.js", SCRIPT),
    asset!("scripts/screens/rotation_progress.js", SCRIPT),
    asset!("scripts/screens/share.js", SCRIPT),
    asset!("scripts/state.js", SCRIPT),
    asset!("scripts/strings/en.js", SCRIPT),
    asset!("scripts/strings/he.js", SCRIPT),
    asset!("scripts/strings/index.js", SCRIPT),
    asset!("scripts/strings/ru.js", SCRIPT),
    asset!("scripts/vault/fields.js", SCRIPT),
    asset!("scripts/vault/keys.js", SCRIPT),
    asset!("scripts/vault/unlock.js", SCRIPT),
    asset!("styles/base.css", CSS),
    asset!("styles/components.css", CSS),
    asset!("styles/layout.css", CSS),
    asset!("styles/screens.css", CSS),
];

/// One answer of the protocol.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Cow<'static, [u8]>,
}

impl Reply {
    fn refused(status: u16) -> Self {
        Self {
            status,
            content_type: PLAIN,
            body: Cow::Borrowed(&[]),
        }
    }
}

/// Answers one request for `path`, the path of its URL. `picture` is asked for the paths
/// under `qr/` only; any other path must be the exact name of an embedded file.
pub fn respond(method: &str, path: &str, picture: impl FnOnce(&str) -> Option<Vec<u8>>) -> Reply {
    if method != "GET" {
        return Reply::refused(405);
    }
    let Some(name) = path.strip_prefix('/') else {
        return Reply::refused(404);
    };
    if name.starts_with("qr/") {
        return picture(name).map_or_else(
            || Reply::refused(404),
            |png| Reply {
                status: 200,
                content_type: PNG,
                body: Cow::Owned(png),
            },
        );
    }
    ASSETS
        .iter()
        .find(|(known, ..)| *known == name)
        .map_or_else(
            || Reply::refused(404),
            |&(_, content_type, body)| Reply {
                status: 200,
                content_type,
                body: Cow::Borrowed(body),
            },
        )
}
