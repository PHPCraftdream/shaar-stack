//! The page of the window, read as text: it keeps the security rules, speaks only the
//! bridge's vocabulary and has every string in every language.

use std::collections::{BTreeMap, BTreeSet};

use crate::bridge::{ErrorCode, decode_command, decode_event};

macro_rules! assets {
    ($($path:literal),+ $(,)?) => {
        &[$(($path, include_str!(concat!("../../../assets/", $path)))),+]
    };
}

const SCRIPTS: &[(&str, &str)] = assets![
    "scripts/app.js",
    "scripts/bridge.js",
    "scripts/dom.js",
    "scripts/state.js",
    "scripts/screens/add_contact.js",
    "scripts/screens/addresses.js",
    "scripts/screens/contacts.js",
    "scripts/screens/conversation.js",
    "scripts/screens/rotation.js",
    "scripts/screens/share.js",
    "scripts/strings/en.js",
    "scripts/strings/he.js",
    "scripts/strings/index.js",
    "scripts/strings/ru.js",
];
const STYLES: &[(&str, &str)] = assets![
    "styles/base.css",
    "styles/components.css",
    "styles/layout.css",
    "styles/screens.css",
];
const PAGE: &[(&str, &str)] = assets!["index.html"];

/// What no file of the page may contain: ways to turn text into markup or code, to reach
/// the network and to keep data in the browser.
const FORBIDDEN: &[&str] = &[
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "createContextualFragment",
    "DOMParser",
    "document.write",
    "eval(",
    "Function(",
    "srcdoc",
    "javascript:",
    "http://",
    "https://",
    "ws://",
    "wss://",
    "fetch(",
    "XMLHttpRequest",
    "WebSocket",
    "EventSource",
    "sendBeacon",
    "import(",
    "@import",
    "url(",
    "localStorage",
    "sessionStorage",
    "indexedDB",
    "cookie",
    "console.",
];

fn violations(text: &str) -> Vec<&'static str> {
    let found = |token: &&&str| text.contains(**token);
    FORBIDDEN.iter().filter(found).copied().collect()
}

fn source(path: &str) -> &'static str {
    let named = |entry: &&(&str, &'static str)| entry.0 == path;
    SCRIPTS.iter().find(named).expect("a listed script").1
}

/// The text between each `open` and the next `close`.
fn between<'a>(text: &'a str, open: &str, close: &str) -> Vec<&'a str> {
    text.split(open)
        .skip(1)
        .filter_map(|rest| rest.split_once(close).map(|(inner, _)| inner))
        .collect()
}

/// The entries of a string table: `'key': 'text',` or with double quotes, one a line.
fn table(path: &str) -> BTreeMap<&'static str, &'static str> {
    let entry = |line: &'static str| {
        let (key, text) = line.trim().strip_prefix('\'')?.split_once("': ")?;
        Some((key, text.trim_end_matches(',')))
    };
    source(path).lines().filter_map(entry).collect()
}

fn placeholders(text: &str) -> BTreeSet<&str> {
    between(text, "{", "}").into_iter().collect()
}

#[test]
fn no_file_breaks_the_security_rules() {
    for (path, text) in SCRIPTS.iter().chain(STYLES).chain(PAGE) {
        assert_eq!(violations(text), Vec::<&str>::new(), "{path}");
    }
}

#[test]
fn the_scanner_sees_a_planted_violation() {
    let planted = "node.innerHTML = text; fetch('https://example.invalid/');";
    assert_eq!(violations(planted), ["innerHTML", "https://", "fetch("]);
}

#[test]
fn the_document_has_a_closed_policy_and_nothing_inline() {
    let (_, page) = PAGE[0];
    assert!(page.contains("content=\"default-src 'none'; script-src 'self'; style-src 'self';"));
    assert!(
        !page.contains("unsafe-"),
        "the policy allows nothing inline"
    );
    assert_eq!(page.matches("<script").count(), 1);
    assert!(page.contains("<script type=\"module\" src=\"scripts/app.js\"></script>"));
    assert!(!page.contains("<style") && !page.contains(" style="));
    for tag in page.split('<').skip(1) {
        let handler = |word: &str| word.starts_with("on") && word.contains('=');
        assert!(!tag.split_whitespace().any(handler), "{tag}");
    }
}

#[test]
fn every_linked_file_exists() {
    let (_, page) = PAGE[0];
    let linked: BTreeSet<&str> = between(page, "href=\"", "\"").into_iter().collect();
    let known: BTreeSet<&str> = STYLES.iter().map(|(path, _)| *path).collect();
    assert_eq!(linked, known);

    let scripts: BTreeSet<&str> = SCRIPTS.iter().map(|(path, _)| *path).collect();
    for (path, text) in SCRIPTS {
        let mut folder: Vec<&str> = path.split('/').collect();
        folder.pop();
        for import in between(text, "from '", "'") {
            let mut target = folder.clone();
            for part in import.split('/') {
                match part {
                    "." => {}
                    ".." => assert!(target.pop().is_some(), "{path}: {import}"),
                    name => target.push(name),
                }
            }
            let target = target.join("/");
            assert!(scripts.contains(target.as_str()), "{path}: {import}");
        }
    }
}

#[test]
fn the_page_sends_only_known_commands() {
    let sent: BTreeSet<&str> = SCRIPTS
        .iter()
        .flat_map(|(_, text)| between(text, "cmd: '", "'"))
        .collect();
    assert_eq!(sent.len(), 19, "{sent:?}");
    for name in sent {
        let bare = decode_command(&format!(r#"{{"id":"r1","cmd":"{name}"}}"#));
        assert!(
            matches!(bare, Ok(_) | Err(ErrorCode::MissingField)),
            "{name}: {bare:?}"
        );
    }
}

#[test]
fn the_page_handles_exactly_the_events_of_the_bridge() {
    let handled: BTreeSet<&str> = between(source("scripts/state.js"), "case '", "'")
        .into_iter()
        .collect();
    let events = [
        "addresses",
        "contacts",
        "conversation",
        "error",
        "rotation_preview",
        "share_code",
        "share_imported",
    ];
    assert_eq!(handled, BTreeSet::from(events));
    for name in handled {
        let refusal = decode_event(&format!(r#"{{"type":"{name}"}}"#));
        assert_eq!(refusal, Err(ErrorCode::MissingField), "{name}");
    }
}

#[test]
fn every_error_code_has_a_text() {
    let index = source("scripts/strings/index.js");
    let block = between(index, "ERROR_KEYS = {", "};");
    let [block] = block[..] else {
        panic!("one table of error texts");
    };
    let named: BTreeSet<&str> = between(block, "  '", "':").into_iter().collect();
    // Made by the page itself.
    let own = ["bridge_unavailable", "timeout"];
    let codes = named.iter().filter(|code| !own.contains(code));
    assert!(
        codes
            .clone()
            .all(|code| ErrorCode::from_code(code).is_some())
    );
    assert_eq!(codes.count(), 19, "one text for each code of the bridge");
}

#[test]
fn every_language_has_every_string_with_the_same_placeholders() {
    let english = table("scripts/strings/en.js");
    assert!(english.len() > 150, "the table is read: {}", english.len());
    for path in ["scripts/strings/ru.js", "scripts/strings/he.js"] {
        let other = table(path);
        assert!(english.keys().eq(other.keys()), "{path}");
        for (key, text) in &english {
            assert_eq!(
                placeholders(text),
                placeholders(other[key]),
                "{path}: {key}"
            );
            assert!(other[key].len() > 2, "{path}: {key} is empty");
        }
    }
    let used = SCRIPTS
        .iter()
        .filter(|(path, _)| !path.starts_with("scripts/strings/"))
        .flat_map(|(path, text)| {
            between(text, "t('", "'")
                .into_iter()
                .map(move |key| (path, key))
        })
        // `split('`, `export('` and the like end in the same two characters.
        .filter(|(_, key)| key.contains('.'));
    for (path, key) in used {
        assert!(english.contains_key(key), "{path}: {key}");
    }
    for key in between(source("scripts/strings/index.js"), "': '", "'") {
        assert!(english.contains_key(key), "index.js: {key}");
    }
}
