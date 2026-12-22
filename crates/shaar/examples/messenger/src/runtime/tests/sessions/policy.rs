//! When a contact is dialed: the places of an address, the retries, what a trigger hastens
//! and what a block or a removal ends. Times are those of the paused clock.

use std::time::Duration;

use shaar::identity::Identity;
use shaar::network::ForwardError;
use shaar::startup::facade::PeerError;
use shaar::{FrameWriter, PeerKey, SdkError};
use tokio::time::{Instant, sleep, sleep_until};

use super::super::scripted::{Call, Dial, ScriptNet};
use super::super::{identity, key, start, within};
use super::{
    App, Side, accept, add, address, block, boot, friends, named, open, pushed, send, shown,
    started, view,
};
use crate::bridge::{
    Action, ContactId, EventBody, FollowResult, MessageDirection, MessageState, MessageText,
    ShareCodeText,
};
use crate::core::contacts::{self, Offered, TrustState};
use crate::core::proto::{self, Conversation, Frame, MAX_FRAME_BYTES, RETRY_FIRST, RETRY_MAX};
use crate::core::state::{self, Model};
use crate::runtime::data::{Journal, Record};
use crate::runtime::net::Wire;

use MessageDirection::Outgoing;
use MessageState::{Delivered, Queued};

const HOUR: Duration = Duration::from_secs(3600);

fn code_of(key: PeerKey) -> ShareCodeText {
    ShareCodeText::new(&key.to_share_code()).expect("the code is valid")
}

fn numbered(contact: usize) -> ContactId {
    ContactId::new(&contact.to_string()).expect("the id is valid")
}

fn accept_of(contact: usize) -> Action {
    Action::ContactAccept {
        address_id: address(),
        contact_id: numbered(contact),
    }
}

fn block_of(contact: usize) -> Action {
    Action::ContactBlock {
        address_id: address(),
        contact_id: numbered(contact),
    }
}

fn remove_of(contact: usize) -> Action {
    Action::ContactRemove {
        address_id: address(),
        contact_id: numbered(contact),
    }
}

fn send_to(contact: usize, number: u8) -> Action {
    Action::SendText {
        address_id: address(),
        contact_id: numbered(contact),
        message_id: proto::MessageId::from_bytes([number; 16]).into(),
        text: MessageText::new("waiting").expect("the text is valid"),
    }
}

/// The keys `host` has dialed, in order.
fn dialed(net: &ScriptNet, host: PeerKey) -> Vec<PeerKey> {
    net.calls()
        .iter()
        .filter_map(|call| match *call {
            Call::Open { host: from, key } if from == host => Some(key),
            _ => None,
        })
        .collect()
}

fn released(net: &ScriptNet, host: PeerKey, key: PeerKey) -> bool {
    net.calls().contains(&Call::Release { host, key })
}

/// `host` dials once more at `at`, not before and not after.
async fn dials_at(net: &ScriptNet, host: PeerKey, at: Instant) {
    let slack = Duration::from_secs(2);
    let before = dialed(net, host).len();
    sleep_until(at - slack).await;
    assert_eq!(dialed(net, host).len(), before, "too soon");
    sleep_until(at + slack).await;
    assert_eq!(dialed(net, host).len(), before + 1, "too late");
}

/// An owner with an accepted contact that no host answers for, dialed once, at the instant
/// that is returned.
async fn with_nobody(net: &ScriptNet, case: u8) -> (Side, Instant) {
    let mut a = started(net).await;
    a.app.ask(add(&code_of(key(case, 1)))).await;
    let first = Instant::now();
    a.app.ask(accept()).await;
    assert_eq!(dialed(net, a.key).len(), 1);
    (a, first)
}

#[tokio::test(start_paused = true)]
async fn four_walks_run_at_once_and_the_rest_wait_their_turn() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let keys: Vec<PeerKey> = (1..=6).map(|index| key(70, index)).collect();
    let hang = |count: usize| {
        for &key in &keys[..count] {
            net.script_dial(key, Dial::Hang);
        }
    };
    hang(6);
    for &key in &keys {
        a.app.ask(add(&code_of(key))).await;
    }
    for contact in 1..=6 {
        a.app.ask(accept_of(contact)).await;
    }
    assert_eq!(dialed(&net, a.key), keys[..4]);

    // An address that comes up starts no more walks than that.
    a.app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;
    hang(4);
    a.app
        .ask(Action::AddressStart {
            address_id: address(),
        })
        .await;
    let mut expected = [&keys[..4], &keys[..4]].concat();
    assert_eq!(dialed(&net, a.key), expected);

    // A block during a walk ends it and frees its place for the one that waited longest.
    a.app.ask(block_of(1)).await;
    assert!(released(&net, a.key, keys[0]));
    expected.push(keys[4]);
    assert_eq!(dialed(&net, a.key), expected);
    // A block of a waiting place takes it out of the line.
    a.app.ask(block_of(6)).await;
    a.app.ask(block_of(2)).await;
    assert_eq!(dialed(&net, a.key), expected);
}

#[tokio::test(start_paused = true)]
async fn a_seventeenth_contact_waits_for_a_lane() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    // Each admits the dial and says nothing, so its session stays.
    let mut peers = Vec::new();
    for index in 1..=17 {
        let peer = start(&net, 71, index, &[a.key]).await;
        a.app.ask(add(&code_of(peer.key))).await;
        peers.push(peer);
    }
    for contact in 1..=17 {
        a.app.ask(accept_of(contact)).await;
    }
    let keys: Vec<PeerKey> = peers.iter().map(|peer| peer.key).collect();
    assert_eq!(dialed(&net, a.key), keys[..16]);

    // A removal during a live stream ends it, and its lane goes to the one in line.
    a.app.ask(remove_of(3)).await;
    assert!(released(&net, a.key, keys[2]));
    assert_eq!(dialed(&net, a.key), keys);
}

#[tokio::test(start_paused = true)]
async fn retries_double_up_to_ten_minutes_while_a_text_waits() {
    let net = ScriptNet::default();
    let (mut a, mut at) = with_nobody(&net, 72).await;
    a.app.ask(send(1)).await;
    assert_eq!(dialed(&net, a.key).len(), 1, "a text does not hasten it");
    for delay in [30, 60, 120, 240, 480, 600, 600] {
        at += Duration::from_secs(delay);
        dials_at(&net, a.key, at).await;
    }
}

#[tokio::test(start_paused = true)]
async fn without_a_text_a_failed_dial_is_not_retried() {
    let net = ScriptNet::default();
    let (a, _) = with_nobody(&net, 73).await;
    sleep(HOUR).await;
    assert_eq!(dialed(&net, a.key).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn an_opened_conversation_hastens_the_retry_but_not_below_the_first_delay() {
    let net = ScriptNet::default();
    let (mut a, first) = with_nobody(&net, 74).await;
    a.app.ask(send(1)).await;
    let after = |seconds| first + Duration::from_secs(seconds);
    dials_at(&net, a.key, after(30)).await;
    dials_at(&net, a.key, after(90)).await;
    // The retry is due at 210; no trigger dials sooner than 30 after the last attempt.
    sleep_until(after(100)).await;
    a.app.ask(open()).await;
    dials_at(&net, a.key, after(120)).await;
    // Past that time it dials at once.
    sleep_until(after(200)).await;
    let before = dialed(&net, a.key).len();
    a.app.ask(open()).await;
    assert_eq!(dialed(&net, a.key).len(), before + 1);
}

#[tokio::test(start_paused = true)]
async fn a_refusal_is_asked_again_only_after_the_longest_delay() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let mut b = started(&net).await;
    a.app.ask(add(&b.code)).await;
    b.app.ask(add(&a.code)).await;
    let first = Instant::now();
    a.app.ask(accept()).await;
    for number in 1..=3 {
        a.app.ask(send(number)).await;
    }
    assert_eq!(dialed(&net, a.key).len(), 1, "new texts do not hasten it");
    // Once for what the user sent, then by itself: the peer may only be paused.
    dials_at(&net, a.key, first + RETRY_FIRST).await;
    dials_at(&net, a.key, first + RETRY_FIRST + RETRY_MAX).await;

    // The peer dials in once it accepts.
    b.app.ask(accept()).await;
    assert_eq!(
        shown(&mut a.app).await,
        [1, 2, 3].map(|number| view(number, Outgoing, Delivered))
    );
}

#[tokio::test(start_paused = true)]
async fn what_the_user_asks_during_a_failing_walk_dials_after_the_first_delay() {
    let net = ScriptNet::default();
    let nobody = key(76, 1);
    net.script_dial(nobody, Dial::Fail(|| SdkError::Peer(PeerError::NotFound)));
    net.script_dial(nobody, Dial::Hang);
    let mut a = started(&net).await;
    a.app.ask(add(&code_of(nobody))).await;
    let first = Instant::now();
    a.app.ask(accept()).await;
    a.app.ask(send(1)).await;
    let after = |seconds| first + Duration::from_secs(seconds);
    dials_at(&net, a.key, after(30)).await;
    sleep_until(after(40)).await;
    a.app.ask(open()).await;
    // The walk gives up at 150; the second failure alone would wait until 210.
    dials_at(&net, a.key, after(180)).await;
}

/// A raw peer says Hello on a stream it admitted; the writer holds the stream.
async fn say_hello<S: Wire>(own: Identity, to: PeerKey, stream: S) -> FrameWriter<S> {
    let mut writer = FrameWriter::with_max(stream, MAX_FRAME_BYTES);
    let ours = Conversation::new(&own, named("Raw"), to);
    let hello = Frame::Hello(ours.local_hello().clone());
    let hello = hello.encode().expect("the hello encodes");
    within(writer.send(&hello)).await.expect("it is written");
    writer
}

/// The current key took the stream and reset it before its answer was read, as an address
/// that the contact has moved away from may: the offered key is dialed now, not after a pause.
#[tokio::test(start_paused = true)]
async fn a_stream_reset_while_it_opens_leads_to_the_offered_key() {
    reset_leads_to_the_offered_key(None).await;
}

/// The same from an older key that is still dialed, after the current one did not answer.
#[tokio::test(start_paused = true)]
async fn a_stream_reset_at_an_older_key_leads_to_the_offered_key() {
    reset_leads_to_the_offered_key(Some(key(82, 3))).await;
}

/// The key the contact was added by resets the stream; `current`, which nobody serves, is
/// its current key when given.
async fn reset_leads_to_the_offered_key(current: Option<PeerKey>) {
    let net = ScriptNet::default();
    let mut side = started(&net).await;
    let mut new = start(&net, 82, 2, &[side.key]).await;
    let old = key(82, 1);
    side.app.ask(add(&code_of(old))).await;
    let App {
        handle,
        keys,
        journal,
        ..
    } = side.app;
    within(handle.shutdown()).await;

    // A saved offer, asked for by an address that is gone.
    let saved = journal.saved().await.model.expect("a model is saved");
    let mut model = Model::from_snapshot(saved).expect("the model is valid");
    let contact = contacts::ContactId::new(1);
    let trust = TrustState::Accepted;
    let offered = Some(Offered {
        target: new.key,
        asker: state::AddressId::new(9),
    });
    let moved = current.into_iter().flat_map(|key| {
        [
            state::Command::AddKey { contact, key },
            state::Command::SetCurrentKey { contact, key },
        ]
    });
    for command in moved.chain([
        state::Command::SetTrust { contact, trust },
        state::Command::SetOffered { contact, offered },
    ]) {
        model.apply(command).expect("the command applies");
    }
    journal.memory.append(vec![Record::Model(model.snapshot())]);

    net.script_dial(
        old,
        Dial::Fail(|| SdkError::Forward(ForwardError::StreamReset)),
    );
    let mut app = boot(&net, keys, journal);
    app.ask(Action::PageReady).await;
    let inbound = new.admitted().await;
    let _writer = say_hello(identity(82, 2), side.key, inbound.stream).await;
    let events = app.quiet().await;
    let followed = events.iter().any(|event| {
        let body = &event.body;
        matches!(body, EventBody::ContactFollowed(view) if view.result == FollowResult::Followed)
    });
    assert!(followed, "{events:?}");
    let order: Vec<PeerKey> = current.into_iter().chain([old, new.key]).collect();
    assert_eq!(dialed(&net, side.key)[..order.len()], order[..]);
    new.join().await;
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_breaks_the_protocol_is_dialed_ever_more_slowly() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let mut raw = start(&net, 80, 1, &[a.key]).await;
    a.app.ask(add(&code_of(raw.key))).await;
    a.app.ask(accept()).await;
    a.app.ask(send(1)).await;
    let mut writers = Vec::new();
    // Each session says Hello, which forgets failures, and then breaks the protocol.
    for delay in [30, 60, 120] {
        let inbound = raw.admitted().await;
        let mut writer = say_hello(identity(80, 1), a.key, inbound.stream).await;
        within(writer.send(&[0xff, 0x05]))
            .await
            .expect("it is written");
        writers.push(writer);
        let broken = Instant::now();
        dials_at(&net, a.key, broken + Duration::from_secs(delay)).await;
    }
    raw.join().await;
}

#[tokio::test(start_paused = true)]
async fn a_goodbye_is_not_taken_for_a_loss() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let mut raw = start(&net, 81, 1, &[a.key]).await;
    a.app.ask(add(&code_of(raw.key))).await;
    a.app.ask(accept()).await;
    let inbound = raw.admitted().await;
    let mut writer = say_hello(identity(81, 1), a.key, inbound.stream).await;
    let bye = Frame::Bye.encode().expect("the goodbye encodes");
    within(writer.send(&bye)).await.expect("it is written");
    sleep(HOUR).await;
    assert_eq!(dialed(&net, a.key).len(), 1);
    raw.join().await;
}

#[tokio::test(start_paused = true)]
async fn a_pause_calls_off_the_walks_with_nothing_to_send() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let keys = [key(77, 1), key(77, 2)];
    for (index, &nobody) in keys.iter().enumerate() {
        net.script_dial(nobody, Dial::Hang);
        a.app.ask(add(&code_of(nobody))).await;
        a.app.ask(accept_of(index + 1)).await;
    }
    a.app.ask(send_to(2, 1)).await;
    a.app
        .ask(Action::AddressPause {
            address_id: address(),
        })
        .await;
    assert!(released(&net, a.key, keys[0]));
    assert!(!released(&net, a.key, keys[1]), "its text waits");
}

#[tokio::test(start_paused = true)]
async fn a_contact_the_user_asks_for_goes_to_the_head_of_the_line() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let keys: Vec<PeerKey> = (1..=6).map(|index| key(78, index)).collect();
    let hang = || {
        for &nobody in &keys {
            net.script_dial(nobody, Dial::Hang);
        }
    };
    hang();
    for &nobody in &keys {
        a.app.ask(add(&code_of(nobody))).await;
    }
    for contact in 1..=6 {
        a.app.ask(accept_of(contact)).await;
    }
    // An address that comes up lines its contacts up in their order: the fifth is next.
    a.app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;
    hang();
    a.app
        .ask(Action::AddressStart {
            address_id: address(),
        })
        .await;
    a.app
        .ask(Action::ConversationPage {
            address_id: address(),
            contact_id: numbered(6),
            before: None,
        })
        .await;
    a.app.ask(block_of(1)).await;
    assert_eq!(dialed(&net, a.key).last(), Some(&keys[5]));
}

/// Sixteen held lanes, a text that waits and then a contact the user asks for.
#[tokio::test(start_paused = true)]
async fn a_retry_of_a_waiting_text_does_not_pass_one_the_user_asked_for() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let mut peers = Vec::new();
    for index in 1..=16 {
        let peer = start(&net, 84, index, &[a.key]).await;
        a.app.ask(add(&code_of(peer.key))).await;
        peers.push(peer);
    }
    for contact in 1..=16 {
        a.app.ask(accept_of(contact)).await;
    }
    let (waiting, asked) = (key(84, 101), key(84, 102));
    a.app.ask(add(&code_of(waiting))).await;
    a.app.ask(accept_of(17)).await;
    a.app.ask(send_to(17, 1)).await;
    a.app.ask(add(&code_of(asked))).await;
    a.app.ask(accept_of(18)).await;

    sleep(RETRY_FIRST).await;
    assert_eq!(dialed(&net, a.key)[16..18], [asked, waiting]);
}

#[tokio::test(start_paused = true)]
async fn an_address_that_comes_up_dials_the_waiting_texts_and_sixteen_others() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let keys: Vec<PeerKey> = (1..=18).map(|index| key(79, index)).collect();
    for &nobody in &keys {
        a.app.ask(add(&code_of(nobody))).await;
    }
    for contact in 1..=18 {
        a.app.ask(accept_of(contact)).await;
    }
    a.app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;
    a.app.ask(send_to(18, 1)).await;
    let before = dialed(&net, a.key).len();
    a.app
        .ask(Action::AddressStart {
            address_id: address(),
        })
        .await;
    let mut expected = vec![keys[17]];
    expected.extend_from_slice(&keys[..16]);
    let mut got = dialed(&net, a.key).split_off(before);
    assert_eq!(got.first(), Some(&keys[17]), "the waiting text goes first");
    got.sort_unstable();
    expected.sort_unstable();
    assert_eq!(got, expected);
}

#[tokio::test(start_paused = true)]
async fn a_walk_that_halts_frees_its_lane() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let nobody = key(75, 1);
    net.script_dial(
        nobody,
        Dial::Fail(|| SdkError::Forward(ForwardError::Capacity)),
    );
    a.app.ask(add(&code_of(nobody))).await;
    a.app.ask(accept()).await;
    assert!(released(&net, a.key, nobody));

    // All sixteen lanes are there for others.
    let mut peers = Vec::new();
    for index in 1..=16 {
        let peer = start(&net, 82, index, &[a.key]).await;
        a.app.ask(add(&code_of(peer.key))).await;
        peers.push(peer);
    }
    for contact in 2..=17 {
        a.app.ask(accept_of(contact)).await;
    }
    let keys: Vec<PeerKey> = peers.iter().map(|peer| peer.key).collect();
    assert_eq!(dialed(&net, a.key)[1..], keys);
}

/// Sixteen held lanes and a text for a seventeenth contact.
#[tokio::test(start_paused = true)]
async fn a_text_takes_the_lane_of_the_session_idle_longest() {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let mut peers = Vec::new();
    for index in 1..=17 {
        let peer = start(&net, 83, index, &[a.key]).await;
        a.app.ask(add(&code_of(peer.key))).await;
        peers.push(peer);
    }
    for contact in 1..=17 {
        a.app.ask(accept_of(contact)).await;
    }
    let keys: Vec<PeerKey> = peers.iter().map(|peer| peer.key).collect();
    a.app.ask(send_to(17, 1)).await;
    assert_eq!(dialed(&net, a.key), keys[..16], "none is idle long enough");

    sleep(RETRY_FIRST).await;
    assert!(released(&net, a.key, keys[0]));
    assert_eq!(dialed(&net, a.key), keys);
    // The one that gave its lane had nothing to send: nothing moves again.
    sleep(HOUR).await;
    assert_eq!(dialed(&net, a.key), keys);
}

#[tokio::test(start_paused = true)]
async fn a_lost_session_is_dialed_once_with_nothing_to_send() {
    let (net, a, mut b) = friends().await;
    net.sever();
    b.app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;
    let before = dialed(&net, a.key).len();
    sleep(2 * RETRY_FIRST).await;
    assert_eq!(dialed(&net, a.key).len(), before + 1);
    sleep(HOUR).await;
    assert_eq!(dialed(&net, a.key).len(), before + 1);
}

#[tokio::test(start_paused = true)]
async fn a_paused_address_does_not_dial_after_a_loss() {
    let (net, mut a, mut b) = friends().await;
    a.app
        .ask(Action::AddressPause {
            address_id: address(),
        })
        .await;
    net.sever();
    a.app.quiet().await;
    b.app.quiet().await;
    let before = dialed(&net, a.key).len();
    sleep(HOUR).await;
    assert_eq!(dialed(&net, a.key).len(), before);
}

#[tokio::test(start_paused = true)]
async fn a_hello_forgets_the_failures() {
    let (net, mut a, mut b) = friends().await;
    let stop = Action::AddressStop {
        address_id: address(),
    };
    let lost = Instant::now();
    b.app.ask(stop.clone()).await;
    a.app.ask(send(1)).await;
    for seconds in [30, 60, 120] {
        dials_at(&net, a.key, lost + Duration::from_secs(seconds)).await;
    }
    b.app
        .ask(Action::AddressStart {
            address_id: address(),
        })
        .await;
    pushed(&a.app.quiet().await, &[(1, Delivered)]);

    let again = Instant::now();
    b.app.ask(stop).await;
    a.app.ask(send(2)).await;
    // The delays begin anew: not the 240 seconds that were next.
    dials_at(&net, a.key, again + Duration::from_secs(30)).await;
    dials_at(&net, a.key, again + Duration::from_secs(60)).await;
    assert_eq!(shown(&mut a.app).await[1], view(2, Outgoing, Queued));
}

#[tokio::test(start_paused = true)]
async fn a_block_during_a_live_stream_ends_it_on_both_sides() {
    let (net, mut a, mut b) = friends().await;
    a.app.ask(block()).await;
    b.app.quiet().await;
    let (from_a, from_b) = (dialed(&net, a.key).len(), dialed(&net, b.key).len());
    sleep(HOUR).await;
    assert_eq!(
        dialed(&net, a.key).len(),
        from_a,
        "nobody dials a blocked one"
    );
    assert_eq!(dialed(&net, b.key).len(), from_b + 1, "once, and refused");
}

/// Two owners whose keys are in the wanted order.
async fn ordered(net: &ScriptNet, first_is_smaller: bool) -> (Side, Side) {
    for _ in 0..64 {
        let a = started(net).await;
        let b = started(net).await;
        if (a.key < b.key) == first_is_smaller {
            return (a, b);
        }
    }
    panic!("no pair in that order");
}

/// A walks while B dials in. The walk is called off only when B's stream is the one both
/// keep.
async fn dialed_into_while_walking(a_is_smaller: bool) {
    let net = ScriptNet::default();
    let (mut a, mut b) = ordered(&net, a_is_smaller).await;
    a.app.ask(add(&b.code)).await;
    b.app.ask(add(&a.code)).await;
    net.script_dial(b.key, Dial::Hang);
    a.app.ask(accept()).await;
    b.app.ask(accept()).await;
    assert_eq!(released(&net, a.key, b.key), !a_is_smaller);
    a.app.ask(open()).await;
    let (_, events) = a.app.ask(send(1)).await;
    pushed(&events, &[(1, Delivered)]);
}

#[tokio::test(start_paused = true)]
async fn a_walk_that_can_only_lose_is_called_off() {
    dialed_into_while_walking(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_walk_that_can_still_win_goes_on() {
    dialed_into_while_walking(true).await;
}
