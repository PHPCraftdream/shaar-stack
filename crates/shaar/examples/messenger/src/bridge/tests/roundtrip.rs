//! Byte-exact round trips of every command and event, and script escaping.

use crate::bridge::{
    Action, AddressId, AddressState, AddressView, AddressesView, Command, ContactFollowedView,
    ContactId, ContactMovedView, ContactState, ContactView, ContactsView, ConversationPage,
    DisplayName, ErrorCode, Event, EventBody, Fingerprint, FollowResult, Grouping,
    MessageDirection, MessageId, MessageState, MessageStateView, MessageText, MessageView,
    RequestId, RotationGroupStateView, RotationGroupView, RotationId, RotationMemberView,
    RotationPreviewView, RotationProgress, RotationStateView, RotationTargetCode, RotationWarning,
    RotationsView, ShareCodeText, ShareCodeView, ShareImportedView, decode_command, decode_event,
    encode_command, encode_event, escape_for_script,
};

fn request_id() -> RequestId {
    RequestId::new("r1").unwrap()
}

fn address_id() -> AddressId {
    AddressId::new("a1").unwrap()
}

fn contact_id() -> ContactId {
    ContactId::new("c1").unwrap()
}

fn second_contact_id() -> ContactId {
    ContactId::new("c2").unwrap()
}

fn message_id() -> MessageId {
    MessageId::new("00112233445566778899aabbccddeeff").unwrap()
}

fn share_code() -> ShareCodeText {
    ShareCodeText::new("shaar-3vQB7B6MrGQZaxCuFg4oh").unwrap()
}

#[test]
fn round_trips_every_command_byte_exact() {
    let cases = [
        (
            Command {
                request_id: request_id(),
                action: Action::PageReady,
            },
            r#"{"id":"r1","cmd":"page_ready"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::SharePickPicture,
            },
            r#"{"id":"r1","cmd":"share_pick_picture"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::AddressCreate {
                    name: DisplayName::new("Home").unwrap(),
                },
            },
            r#"{"id":"r1","cmd":"address_create","name":"Home"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ConversationPage {
                    address_id: address_id(),
                    contact_id: contact_id(),
                    before: None,
                },
            },
            r#"{"id":"r1","cmd":"conversation_page","address_id":"a1","contact_id":"c1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ConversationPage {
                    address_id: address_id(),
                    contact_id: contact_id(),
                    before: Some(message_id()),
                },
            },
            r#"{"id":"r1","cmd":"conversation_page","address_id":"a1","contact_id":"c1","before":"00112233445566778899aabbccddeeff"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::AddressStart {
                    address_id: address_id(),
                },
            },
            r#"{"id":"r1","cmd":"address_start","address_id":"a1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::AddressPause {
                    address_id: address_id(),
                },
            },
            r#"{"id":"r1","cmd":"address_pause","address_id":"a1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::AddressResume {
                    address_id: address_id(),
                },
            },
            r#"{"id":"r1","cmd":"address_resume","address_id":"a1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::AddressStop {
                    address_id: address_id(),
                },
            },
            r#"{"id":"r1","cmd":"address_stop","address_id":"a1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::AddressRemove {
                    address_id: address_id(),
                },
            },
            r#"{"id":"r1","cmd":"address_remove","address_id":"a1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::AddressRename {
                    address_id: address_id(),
                    name: DisplayName::new("Ada").unwrap(),
                },
            },
            r#"{"id":"r1","cmd":"address_rename","address_id":"a1","name":"Ada"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::RouterMappingSet { enabled: true },
            },
            r#"{"id":"r1","cmd":"router_mapping_set","enabled":true}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ShareExport {
                    address_id: address_id(),
                },
            },
            r#"{"id":"r1","cmd":"share_export","address_id":"a1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ShareImport { code: share_code() },
            },
            r#"{"id":"r1","cmd":"share_import","code":"shaar-3vQB7B6MrGQZaxCuFg4oh"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ShareSavePicture {
                    address_id: address_id(),
                },
            },
            r#"{"id":"r1","cmd":"share_save_picture","address_id":"a1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ContactAdd {
                    address_id: address_id(),
                    code: share_code(),
                    name: DisplayName::new("Bob").unwrap(),
                },
            },
            r#"{"id":"r1","cmd":"contact_add","address_id":"a1","code":"shaar-3vQB7B6MrGQZaxCuFg4oh","name":"Bob"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ContactRename {
                    address_id: address_id(),
                    contact_id: contact_id(),
                    name: DisplayName::new("Bobby").unwrap(),
                },
            },
            r#"{"id":"r1","cmd":"contact_rename","address_id":"a1","contact_id":"c1","name":"Bobby"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ContactAccept {
                    address_id: address_id(),
                    contact_id: contact_id(),
                },
            },
            r#"{"id":"r1","cmd":"contact_accept","address_id":"a1","contact_id":"c1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ContactBlock {
                    address_id: address_id(),
                    contact_id: contact_id(),
                },
            },
            r#"{"id":"r1","cmd":"contact_block","address_id":"a1","contact_id":"c1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ContactRemove {
                    address_id: address_id(),
                    contact_id: contact_id(),
                },
            },
            r#"{"id":"r1","cmd":"contact_remove","address_id":"a1","contact_id":"c1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::ConversationRead {
                    address_id: address_id(),
                    contact_id: contact_id(),
                    message_id: message_id(),
                },
            },
            r#"{"id":"r1","cmd":"conversation_read","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeeff"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::SendText {
                    address_id: address_id(),
                    contact_id: contact_id(),
                    message_id: message_id(),
                    text: MessageText::new("hello").unwrap(),
                },
            },
            r#"{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeeff","text":"hello"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::RotationPreview {
                    address_id: address_id(),
                    chosen: vec![contact_id(), second_contact_id()],
                    grouping: Grouping::PerContact,
                },
            },
            r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1","c2"],"grouping":{"kind":"per_contact"}}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::RotationPreview {
                    address_id: address_id(),
                    chosen: vec![contact_id(), second_contact_id()],
                    grouping: Grouping::OneNewKey,
                },
            },
            r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1","c2"],"grouping":{"kind":"one_new_key"}}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::RotationPreview {
                    address_id: address_id(),
                    chosen: vec![contact_id(), second_contact_id()],
                    grouping: Grouping::Partition(vec![
                        vec![contact_id()],
                        vec![second_contact_id()],
                    ]),
                },
            },
            r#"{"id":"r1","cmd":"rotation_preview","address_id":"a1","chosen":["c1","c2"],"grouping":{"kind":"partition","groups":[["c1"],["c2"]]}}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::RotationStart {
                    address_id: address_id(),
                    chosen: vec![contact_id()],
                    grouping: Grouping::PerContact,
                },
            },
            r#"{"id":"r1","cmd":"rotation_start","address_id":"a1","chosen":["c1"],"grouping":{"kind":"per_contact"}}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::RotationCancel {
                    rotation_id: RotationId::new("0a").unwrap(),
                    contact_ids: vec![contact_id(), second_contact_id()],
                },
            },
            r#"{"id":"r1","cmd":"rotation_cancel","rotation_id":"0a","contact_ids":["c1","c2"]}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::RotationRetire {
                    rotation_id: RotationId::new("0a").unwrap(),
                    contact_id: contact_id(),
                },
            },
            r#"{"id":"r1","cmd":"rotation_retire","rotation_id":"0a","contact_id":"c1"}"#,
        ),
        (
            Command {
                request_id: request_id(),
                action: Action::RotationLetBack {
                    address_id: address_id(),
                    contact_id: contact_id(),
                },
            },
            r#"{"id":"r1","cmd":"rotation_let_back","address_id":"a1","contact_id":"c1"}"#,
        ),
    ];
    for (command, expected) in cases {
        let encoded = encode_command(&command).unwrap();
        assert_eq!(encoded, expected);
        assert_eq!(decode_command(expected).unwrap(), command);
        assert_eq!(decode_command(&encoded).unwrap(), command);
    }
}

#[test]
fn round_trips_every_event_byte_exact() {
    let cases = [
        (
            Event::answer(
                request_id(),
                EventBody::Addresses(AddressesView {
                    addresses: vec![AddressView {
                        id: address_id(),
                        name: DisplayName::new("Ada").unwrap(),
                        state: AddressState::Serving,
                    }],
                    router_mapping: false,
                }),
            ),
            r#"{"id":"r1","type":"addresses","addresses":[{"id":"a1","name":"Ada","state":"serving"}]}"#,
        ),
        (
            Event::push(EventBody::Addresses(AddressesView {
                addresses: Vec::new(),
                router_mapping: false,
            })),
            r#"{"type":"addresses","addresses":[]}"#,
        ),
        (
            Event::push(EventBody::Addresses(AddressesView {
                addresses: Vec::new(),
                router_mapping: true,
            })),
            r#"{"type":"addresses","addresses":[],"router_mapping":true}"#,
        ),
        (
            Event::answer(
                request_id(),
                EventBody::Contacts(ContactsView {
                    address_id: address_id(),
                    contacts: vec![ContactView {
                        id: contact_id(),
                        name: DisplayName::new("Bob").unwrap(),
                        fingerprint: Fingerprint::new("AB CD EF").unwrap(),
                        state: ContactState::Active,
                        unread: 0,
                        path: None,
                    }],
                }),
            ),
            r#"{"id":"r1","type":"contacts","address_id":"a1","contacts":[{"id":"c1","name":"Bob","fingerprint":"AB CD EF","state":"active"}]}"#,
        ),
        (
            Event::answer(
                request_id(),
                EventBody::Conversation(ConversationPage {
                    address_id: address_id(),
                    contact_id: contact_id(),
                    messages: vec![MessageView {
                        id: MessageId::new("m1").unwrap(),
                        direction: MessageDirection::Outgoing,
                        text: MessageText::new("hello").unwrap(),
                        state: MessageState::Delivered,
                    }],
                    has_more: false,
                }),
            ),
            r#"{"id":"r1","type":"conversation","address_id":"a1","contact_id":"c1","messages":[{"id":"m1","direction":"outgoing","text":"hello","state":"delivered"}],"has_more":false}"#,
        ),
        (
            Event::push(EventBody::MessageState(MessageStateView {
                address_id: address_id(),
                contact_id: contact_id(),
                message_id: message_id(),
                state: MessageState::Read,
            })),
            r#"{"type":"message_state","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeeff","state":"read"}"#,
        ),
        (
            Event::answer(
                request_id(),
                EventBody::RotationPreview(RotationPreviewView {
                    address_id: address_id(),
                    groups: vec![RotationGroupView {
                        target: RotationTargetCode::Fresh,
                        contacts: vec![contact_id(), second_contact_id()],
                    }],
                    warnings: vec![
                        RotationWarning::SharedKey,
                        RotationWarning::OldKeyStaysValid,
                        RotationWarning::OfflineWindowSevenDays,
                    ],
                }),
            ),
            r#"{"id":"r1","type":"rotation_preview","address_id":"a1","groups":[{"target":"fresh","contacts":["c1","c2"]}],"warnings":["shared_key","old_key_stays_valid","offline_window_seven_days"]}"#,
        ),
        (
            Event::answer(
                request_id(),
                EventBody::ShareCode(ShareCodeView {
                    address_id: address_id(),
                    code: share_code(),
                }),
            ),
            r#"{"id":"r1","type":"share_code","address_id":"a1","code":"shaar-3vQB7B6MrGQZaxCuFg4oh"}"#,
        ),
        (
            Event::answer(
                request_id(),
                EventBody::ShareImported(ShareImportedView {
                    code: share_code(),
                    fingerprint: Fingerprint::new("AB CD EF").unwrap(),
                }),
            ),
            r#"{"id":"r1","type":"share_imported","code":"shaar-3vQB7B6MrGQZaxCuFg4oh","fingerprint":"AB CD EF"}"#,
        ),
        (
            Event::answer(request_id(), EventBody::SharePictureSaved(address_id())),
            r#"{"id":"r1","type":"share_picture_saved","address_id":"a1"}"#,
        ),
        (
            Event::answer_error(request_id(), ErrorCode::UnknownAddress),
            r#"{"id":"r1","type":"error","code":"unknown_address"}"#,
        ),
        (
            Event::push_error(ErrorCode::InvalidShareCode),
            r#"{"type":"error","code":"invalid_share_code"}"#,
        ),
    ];
    for (event, expected) in cases {
        let encoded = encode_event(&event).unwrap();
        assert_eq!(encoded, expected);
        assert_eq!(decode_event(expected).unwrap(), event);
        assert_eq!(decode_event(&encoded).unwrap(), event);
    }
}

#[test]
fn a_cancel_names_one_contact_at_least_and_no_more_than_a_change_takes() {
    let cancel = |contacts: &str| {
        let text = format!(
            r#"{{"id":"r1","cmd":"rotation_cancel","rotation_id":"0a","contact_ids":[{contacts}]}}"#
        );
        decode_command(&text).map(drop)
    };
    assert_eq!(cancel(""), Err(ErrorCode::InvalidField));
    let many = vec![r#""c1""#; 65].join(",");
    assert_eq!(cancel(&many), Err(ErrorCode::LimitExceeded));
    assert_eq!(cancel(&vec![r#""c1""#; 64].join(",")), Ok(()));
    let empty = Command {
        request_id: request_id(),
        action: Action::RotationCancel {
            rotation_id: RotationId::new("0a").unwrap(),
            contact_ids: Vec::new(),
        },
    };
    assert_eq!(encode_command(&empty), Err(ErrorCode::InvalidField));
}

#[test]
fn round_trips_the_events_of_a_key_change() {
    let member = |progress| RotationMemberView {
        contact_id: contact_id(),
        name: DisplayName::new("Bob").unwrap(),
        progress,
    };
    let rotations = RotationsView {
        items: vec![RotationStateView {
            rotation_id: RotationId::new("0a").unwrap(),
            address_id: address_id(),
            window_end: 7,
            source_state: AddressState::Paused,
            groups: vec![RotationGroupStateView {
                address_id: AddressId::new("a2").unwrap(),
                state: AddressState::Starting,
                contacts: vec![
                    member(RotationProgress::Planned),
                    member(RotationProgress::MovedCut),
                ],
            }],
        }],
    };
    let cases = [
        (
            Event::push(EventBody::Rotations(rotations)),
            r#"{"type":"rotations","items":[{"rotation_id":"0a","address_id":"a1","window_end":"7","source_state":"paused","groups":[{"address_id":"a2","state":"starting","contacts":[{"contact_id":"c1","name":"Bob","progress":"planned"},{"contact_id":"c1","name":"Bob","progress":"moved_cut"}]}]}]}"#,
        ),
        (
            Event::answer(
                request_id(),
                EventBody::Rotations(RotationsView { items: Vec::new() }),
            ),
            r#"{"id":"r1","type":"rotations","items":[]}"#,
        ),
        (
            Event::push(EventBody::ContactMoved(ContactMovedView {
                from_address_id: address_id(),
                to_address_id: AddressId::new("a2").unwrap(),
                contact_id: contact_id(),
            })),
            r#"{"type":"contact_moved","from_address_id":"a1","to_address_id":"a2","contact_id":"c1"}"#,
        ),
        (
            Event::push(EventBody::ContactFollowed(ContactFollowedView {
                address_id: address_id(),
                contact_id: contact_id(),
                result: FollowResult::RefusedOtherContact,
            })),
            r#"{"type":"contact_followed","address_id":"a1","contact_id":"c1","result":"refused_other_contact"}"#,
        ),
    ];
    for (event, expected) in cases {
        let encoded = encode_event(&event).unwrap();
        assert_eq!(encoded, expected);
        assert_eq!(decode_event(expected).unwrap(), event);
    }
}

#[test]
fn an_error_about_a_contact_names_it() {
    let event = Event::answer(
        request_id(),
        EventBody::ContactError {
            code: ErrorCode::ContactKeptOut,
            contact_id: contact_id(),
        },
    );
    let expected = r#"{"id":"r1","type":"error","code":"contact_kept_out","contact_id":"c1"}"#;
    assert_eq!(encode_event(&event).unwrap(), expected);
    assert_eq!(decode_event(expected).unwrap(), event);
}

#[test]
fn round_trips_every_message_state_of_the_update_event() {
    let states = [
        (MessageState::Queued, "queued"),
        (MessageState::Delivered, "delivered"),
        (MessageState::Read, "read"),
        (MessageState::Failed, "failed"),
    ];
    for (state, code) in states {
        let event = Event::answer(
            request_id(),
            EventBody::MessageState(MessageStateView {
                address_id: address_id(),
                contact_id: contact_id(),
                message_id: message_id(),
                state,
            }),
        );
        let expected = format!(
            r#"{{"id":"r1","type":"message_state","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeeff","state":"{code}"}}"#
        );
        assert_eq!(encode_event(&event).unwrap(), expected);
        assert_eq!(decode_event(&expected).unwrap(), event);
    }
}

#[test]
fn round_trips_the_codes_of_the_runtime() {
    let codes = [
        (ErrorCode::DuplicateContact, "duplicate_contact"),
        (ErrorCode::ContactNotAccepted, "contact_not_accepted"),
        (ErrorCode::StartFailed, "start_failed"),
        (ErrorCode::NotSaved, "not_saved"),
        (ErrorCode::RotationUnavailable, "rotation_unavailable"),
        (ErrorCode::TooManyRunning, "too_many_running"),
        (ErrorCode::ContactMovedAway, "contact_moved_away"),
        (ErrorCode::ContactHasMoved, "contact_has_moved"),
        (ErrorCode::ContactKeptOut, "contact_kept_out"),
    ];
    for (code, text) in codes {
        let answered = format!(r#"{{"id":"r1","type":"error","code":"{text}"}}"#);
        let pushed = format!(r#"{{"type":"error","code":"{text}"}}"#);
        let cases = [
            (Event::answer_error(request_id(), code), answered),
            (Event::push_error(code), pushed),
        ];
        for (event, expected) in cases {
            assert_eq!(encode_event(&event).unwrap(), expected);
            assert_eq!(decode_event(&expected).unwrap(), event);
        }
    }
}

#[test]
fn escapes_script_context_characters() {
    assert_eq!(
        escape_for_script("<>&\u{2028}\u{2029}"),
        "\\u003c\\u003e\\u0026\\u2028\\u2029"
    );

    let command = Command {
        request_id: request_id(),
        action: Action::SendText {
            address_id: address_id(),
            contact_id: contact_id(),
            message_id: message_id(),
            text: MessageText::new("<a>&\u{2028}\u{2029}").unwrap(),
        },
    };
    let encoded = encode_command(&command).unwrap();
    assert_eq!(
        encoded,
        r#"{"id":"r1","cmd":"send_text","address_id":"a1","contact_id":"c1","message_id":"00112233445566778899aabbccddeeff","text":"\u003ca\u003e\u0026\u2028\u2029"}"#
    );
    assert!(!encoded.contains('<'));
    assert!(!encoded.contains('>'));
    assert!(!encoded.contains('&'));
    assert!(!encoded.contains('\u{2028}'));
    assert!(!encoded.contains('\u{2029}'));
    assert_eq!(decode_command(&encoded).unwrap(), command);

    let name = DisplayName::new("<Ada\u{2028}&\u{2029}>").unwrap();
    let event = Event::push(EventBody::Addresses(AddressesView {
        addresses: vec![AddressView {
            id: address_id(),
            name,
            state: AddressState::Serving,
        }],
        router_mapping: false,
    }));
    let encoded = encode_event(&event).unwrap();
    assert_eq!(
        encoded,
        r#"{"type":"addresses","addresses":[{"id":"a1","name":"\u003cAda\u2028\u0026\u2029\u003e","state":"serving"}]}"#
    );
    assert!(!encoded.contains('<'));
    assert!(!encoded.contains('>'));
    assert!(!encoded.contains('&'));
    assert!(!encoded.contains('\u{2028}'));
    assert!(!encoded.contains('\u{2029}'));
    assert_eq!(decode_event(&encoded).unwrap(), event);
}
