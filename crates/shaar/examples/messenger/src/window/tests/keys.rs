use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::{PAGE_READY, runtime};
use crate::runtime::{ImportReport, KeysError};
use crate::window::guard::{MAX_VAULT_BYTES, Route, START_URL, route};
use crate::window::unlock::keys::{self, Answer};

const EXPORT: &str = "vault:keys_export\n7\nhush-word";
const IMPORT: &str = "vault:keys_import\n8\nhush-word";

#[test]
fn a_keys_request_is_taken_only_from_the_page_over_an_open_store() {
    for text in [EXPORT, IMPORT] {
        assert_eq!(route(START_URL, text, false), Route::Ignored);
        assert_eq!(route(START_URL, text, true), Route::Keys);
        for open in [false, true] {
            let elsewhere = "https://example.org/";
            assert_eq!(route(elsewhere, text, open), Route::Refused);
        }
    }
    let long = format!("{:x<1$}", keys::EXPORT, MAX_VAULT_BYTES + 1);
    assert_eq!(route(START_URL, &long, true), Route::Refused);
    assert_eq!(route(START_URL, PAGE_READY, true), Route::Command);
}

#[test]
fn a_request_has_a_number_or_no_answer() {
    assert_eq!(keys::request_id(EXPORT), Some(7));
    assert_eq!(keys::request_id(IMPORT), Some(8));
    for text in [
        "vault:keys_export\nhush-word",
        "vault:keys_export\n-1\nhush-word",
        "vault:keys_import\n7",
        "vault:change\n7\nold\nnew",
    ] {
        assert_eq!(keys::request_id(text), None, "{text:?}");
    }
}

#[test]
fn an_answer_is_a_script_of_fixed_words_and_counts() {
    let added = Answer {
        request: 7,
        outcome: Ok(ImportReport {
            addresses: 1,
            contacts: 2,
            skipped: 3,
        }),
    };
    assert_eq!(
        added.script(),
        r#"window.shaarVault&&window.shaarVault.receive({"screen":"keys","error":"","request":7,"addresses":1,"contacts":2,"skipped":3})"#
    );
    for (error, code) in [
        (KeysError::Cancelled, "cancelled"),
        (KeysError::Busy, "busy"),
        (KeysError::EmptyPassword, "empty"),
        (KeysError::WrongOrDamaged, "wrong"),
        (KeysError::Newer, "newer"),
        (KeysError::TooLarge, "too_large"),
        (KeysError::Limit, "limit"),
        (KeysError::Unavailable, "unavailable"),
        (KeysError::AcceptancePending, "acceptance_pending"),
        (KeysError::SaveUnconfirmed, "save_unconfirmed"),
        (KeysError::SaveUnknown, "save_unknown"),
        (KeysError::Failed, "failed"),
    ] {
        let answer = Answer {
            request: 7,
            outcome: Err(error),
        };
        let told = format!(r#""error":"{code}","request":7,"addresses":0"#);
        assert!(answer.script().contains(&told), "{code}");
    }
}

#[tokio::test]
async fn each_request_is_answered_once_without_its_password() {
    // No file dialog: an export is unavailable and an import is a closed dialog.
    let (handle, _finished) = runtime();
    let (ask, asked) = mpsc::channel(1);
    let (answers, mut told) = mpsc::unbounded_channel();
    let send = move |answer| answers.send(answer).is_ok();
    let task = tokio::spawn(keys::serve(handle.keys(), asked, send));
    for (message, request, error) in [
        (EXPORT, 7, KeysError::Unavailable),
        (IMPORT, 8, KeysError::Cancelled),
        ("vault:keys_export\n9\n", 9, KeysError::EmptyPassword),
        (
            "vault:keys_import\n10\nhush-word\nmore",
            10,
            KeysError::Failed,
        ),
    ] {
        // Without a number: no answer, so the next one is that of `message`.
        for text in ["vault:keys_export\nhush-word", message] {
            let text = Zeroizing::new(text.to_owned());
            ask.send(text).await.expect("taken");
        }
        let answer = told.recv().await.expect("an answer");
        let expected = Answer {
            request,
            outcome: Err(error),
        };
        assert_eq!(answer, expected);
        assert!(!answer.script().contains("hush-word"));
    }
    drop(ask);
    task.await.expect("ended");
    assert_eq!(told.recv().await, None);
    handle.shutdown().await;
}
