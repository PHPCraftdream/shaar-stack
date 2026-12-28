//! The page of the window, read as text: it keeps the security rules, speaks only the
//! bridge's vocabulary and has every string in every language.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::bridge::{
    ErrorCode, FRAME_PIXELS, MessageState, ScanFrame, decode_command, decode_event,
};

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
    "scripts/screens/add_contact/scanner.js",
    "scripts/screens/add_contact/screen.js",
    "scripts/screens/addresses.js",
    "scripts/screens/contacts.js",
    "scripts/screens/conversation.js",
    "scripts/screens/rotation.js",
    "scripts/screens/rotation_progress.js",
    "scripts/screens/share.js",
    "scripts/strings/en.js",
    "scripts/strings/he.js",
    "scripts/strings/index.js",
    "scripts/strings/ru.js",
    "scripts/vault/fields.js",
    "scripts/vault/keys.js",
    "scripts/vault/unlock.js",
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

/// The object literals of a script whose first key is `first`: the quoted value of that key
/// and every key. The scripts write `key: value` or `key` only; anything else fails here.
fn literals<'a>(text: &'a str, first: &str) -> Vec<(&'a str, Vec<&'a str>)> {
    let opening = format!("{first}: '");
    let mut found = Vec::new();
    for (at, _) in text.match_indices(opening.as_str()) {
        assert!(text[..at].trim_end().ends_with('{'), "{first} comes first");
        let body = &text[at..];
        let value = body[opening.len()..].split('\'').next().expect("a value");
        let mut keys = Vec::new();
        let (mut depth, mut start, mut closed) = (0usize, 0, false);
        for (end, character) in body.char_indices() {
            match character {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' if depth > 0 => depth -= 1,
                ',' | '}' if depth == 0 => {
                    let part = body[start..end].trim();
                    if !part.is_empty() {
                        let key = part.split_once(':').map_or(part, |(key, _)| key.trim_end());
                        assert!(is_name(key), "{first} '{value}': {part}");
                        keys.push(key);
                    }
                    start = end + 1;
                    closed = character == '}';
                    if closed {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(closed, "{first} '{value}': the literal does not end");
        found.push((value, keys));
    }
    found
}

fn is_name(text: &str) -> bool {
    let part = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    !text.is_empty() && text.bytes().all(part)
}

/// A value of each field a command of the page may carry.
fn sample(field: &str) -> Cow<'static, str> {
    Cow::Borrowed(match field {
        "address_id" | "contact_id" => r#""1""#,
        "rotation_id" => r#""0a""#,
        "contact_ids" => r#"["1"]"#,
        "name" => r#""Ada""#,
        "code" => r#""shaar-x""#,
        "message_id" | "before" => r#""00112233445566778899aabbccddeeff""#,
        "text" => r#""x""#,
        "chosen" => r#"["1"]"#,
        "grouping" => r#"{"kind":"per_contact"}"#,
        "groups" => r#"[["1"]]"#,
        "enabled" | "on" => "true",
        // A request row names its key by 64 lowercase hexadecimal digits.
        "key" => {
            const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
            return Cow::Owned(format!(r#""{KEY}""#));
        }
        "language" => r#""en""#,
        "pixels" => {
            let frame = ScanFrame::from_gray(&[0; FRAME_PIXELS]).expect("a whole frame");
            return Cow::Owned(format!(r#""{}""#, frame.as_str()));
        }
        other => panic!("no command has a field {other}"),
    })
}

/// The JSON members of `fields`, each after a comma.
fn members(fields: &[&str]) -> String {
    let member = |field: &&str| format!(r#","{field}":{}"#, sample(field));
    fields.iter().map(member).collect()
}

fn accepted(command: &str) {
    let decoded = decode_command(command);
    assert!(decoded.is_ok(), "{command}: {decoded:?}");
}

/// The decoder refuses an unknown field and a missing one, so each command of the page
/// carries exactly the fields of its command type.
#[test]
fn the_page_sends_exactly_the_fields_of_the_bridge_commands() {
    let mut sent = BTreeSet::new();
    let mut groupings = BTreeSet::new();
    let mut added = Vec::new();
    for (_, text) in SCRIPTS {
        for (name, keys) in literals(text, "cmd") {
            let fields = members(&keys[1..]);
            accepted(&format!(r#"{{"id":"r1","cmd":"{name}"{fields}}}"#));
            sent.insert(name);
        }
        for (kind, keys) in literals(text, "kind") {
            let fields = members(&keys[1..]);
            accepted(&format!(
                r#"{{"id":"r1","cmd":"rotation_preview","address_id":"1","chosen":["1"],"grouping":{{"kind":"{kind}"{fields}}}}}"#
            ));
            groupings.insert(kind);
        }
        for rest in text.split("intent.").skip(1) {
            let assigned = rest.split_once(" = ").map(|(field, _)| field);
            added.extend(assigned.filter(|field| is_name(field)));
        }
    }
    assert_eq!(sent.len(), 32, "{sent:?}");
    assert_eq!(groupings.len(), 3, "{groupings:?}");
    // The one field a script adds after the literal.
    assert_eq!(added, ["before"]);
    let fields = members(&["address_id", "contact_id", "before"]);
    accepted(&format!(
        r#"{{"id":"r1","cmd":"conversation_page"{fields}}}"#
    ));
}

#[test]
fn the_literal_scanner_reads_every_key() {
    let script = "send({ cmd: 'a', b: f(1, [2, 3]), c: { d: 4, e }, g, })";
    assert_eq!(literals(script, "cmd"), [("a", vec!["cmd", "b", "c", "g"])]);
}

#[test]
fn the_page_handles_exactly_the_events_of_the_bridge() {
    let handled: BTreeSet<&str> = between(source("scripts/state.js"), "case '", "'")
        .into_iter()
        .collect();
    let events = [
        "addresses",
        "contact_followed",
        "contact_moved",
        "contacts",
        "conversation",
        "error",
        "language",
        "message_state",
        "requests",
        "rotation_preview",
        "rotations",
        "share_code",
        "share_imported",
        "share_picture_saved",
    ];
    assert_eq!(handled, BTreeSet::from(events));
    for name in events {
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
    assert_eq!(codes.count(), 31, "one text for each code of the bridge");
}

#[test]
fn the_page_names_exactly_the_message_states_of_the_bridge() {
    let index = source("scripts/strings/index.js");
    let block = between(index, "MESSAGE_STATE_KEYS = {", "};");
    let [block] = block[..] else {
        panic!("one table of message states");
    };
    let named: BTreeSet<&str> = between(block, "  '", "':").into_iter().collect();
    assert_eq!(
        named,
        BTreeSet::from(["delivered", "failed", "queued", "read"])
    );
    assert!(
        named
            .iter()
            .all(|code| MessageState::from_code(code).is_some())
    );
    assert_eq!(MessageState::from_code("sent"), None);
}

#[test]
fn every_language_has_every_string_with_the_same_placeholders() {
    let index = source("scripts/strings/index.js");
    let languages = between(index, "{ code: '", "'");
    assert_eq!(languages, ["en", "ru", "he"]);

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
