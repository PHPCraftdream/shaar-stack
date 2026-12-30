//! `PeerKey`, `AllowList` and the destination limit of a `Peer`: encodings, bounds and the
//! allowlist file contract.

use libp2p_identity::PeerId;
use tokio::time::timeout;

use super::direct::{
    WAIT, fresh_identity, loopback, pong_handler, server_builder, server_builder_for,
};
use super::{FixtureDir, identity};
use crate::identity::Identity;
use crate::startup::facade::peers::{MAX_BYTES, MAX_ENTRIES};
use crate::startup::facade::{
    AllowList, AllowListError, KeyError, PeerKey, SdkError, ServerBuilder,
};
use shaar::{HARD_PEER_LIMIT, MAX_PEERS, Peer, PeerError, PeerTarget};

// RFC 8032 section 7.1 test-vector 1 public key.
const RFC_HEX: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

fn key(seed: u8) -> PeerKey {
    PeerKey::of(&identity(seed))
}

#[test]
fn a_key_prints_as_lowercase_hex_and_parses_in_either_case() {
    let lower: PeerKey = RFC_HEX.parse().unwrap();
    let upper: PeerKey = RFC_HEX.to_uppercase().parse().unwrap();
    assert_eq!(lower, upper);
    assert_eq!(lower.to_string(), RFC_HEX);
    assert_eq!(format!("{lower:?}"), format!("PeerKey({RFC_HEX})"));
    assert_eq!(lower.as_bytes()[0], 0xd7);
    assert_eq!(PeerKey::from_bytes(*lower.as_bytes()), Ok(lower));
}

#[test]
fn malformed_text_is_refused_without_echo() {
    for text in [
        "",
        "zz",
        &RFC_HEX[..63],
        &format!("{RFC_HEX}0"),
        "not a key at all",
    ] {
        let error = text.parse::<PeerKey>().unwrap_err();
        assert_eq!(error, KeyError::InvalidEncoding, "{text:?}");
        assert_eq!(error.to_string(), "invalid public key encoding");
    }
    assert_eq!(
        KeyError::NotAPublicKey.to_string(),
        "bytes are not an Ed25519 public key"
    );
}

#[test]
fn derived_forms_match_the_identity() {
    let identity = identity(7);
    let key = PeerKey::of(&identity);
    assert_eq!(PeerKey::from(&identity), key);
    assert_eq!(key.as_bytes(), &identity.public_key_bytes());
    let expected = PeerId::from_bytes(&identity.peer_id_bytes()).unwrap();
    assert_eq!(key.peer_id(), expected.to_string());
    assert_eq!(key.ygg_ip(), identity.ygg_address());
}

#[test]
fn keys_order_and_hash_by_their_bytes() {
    let mut keys = vec![key(3), key(1), key(2), key(1)];
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), 3);
    assert!(
        keys.windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes())
    );
    let set: std::collections::HashSet<_> = keys.iter().copied().collect();
    assert_eq!(set.len(), 3);
}

#[test]
fn the_allowlist_file_format_is_parsed_with_comments_blanks_and_case() {
    let (a, b) = (key(1), key(2));
    let text = format!(
        "# clients\n\n  {a}  \n{}\n   # indented comment\n{b}\n{a}\n",
        b.to_string().to_uppercase()
    );
    let list = AllowList::parse(&text).unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.contains(&a) && list.contains(&b) && !list.contains(&key(3)));
    assert!(list.keys().windows(2).all(|pair| pair[0] < pair[1]));
    assert!(!list.is_empty());
    assert!(AllowList::parse("# nobody\n").unwrap().is_empty());
    assert_eq!(AllowList::empty(), AllowList::default());
}

#[test]
fn an_invalid_line_is_named_by_its_number_without_the_key_text() {
    let a = key(1);
    let text = format!("# one\n\n{a}\n{}\n", &RFC_HEX[..63]);
    let error = AllowList::parse(&text).unwrap_err();
    assert_eq!(error, AllowListError::InvalidLine(4));
    assert_eq!(error.to_string(), "invalid allowlist key on line 4");
    for bad in [format!("{a} trailing"), format!("{}g", &RFC_HEX[..63])] {
        assert_eq!(AllowList::parse(&bad), Err(AllowListError::InvalidLine(1)));
    }
}

#[test]
fn entry_and_byte_bounds_are_inclusive() {
    let keys: Vec<PeerKey> = (0..=255u8).map(key).collect();
    assert_eq!(keys.len(), MAX_ENTRIES);
    assert_eq!(AllowList::MAX_ENTRIES, MAX_ENTRIES);
    let lines: Vec<String> = keys.iter().map(ToString::to_string).collect();
    let text = lines.join(
        "
",
    );
    assert!(text.len() < MAX_BYTES);
    assert_eq!(AllowList::parse(&text).unwrap().len(), MAX_ENTRIES);
    assert_eq!(
        AllowList::new(keys.iter().copied()).unwrap().len(),
        MAX_ENTRIES
    );
    // A 257th entry exceeds the bound even when it repeats a key.
    let over = format!(
        "{text}
{}",
        lines[0]
    );
    assert_eq!(AllowList::parse(&over), Err(AllowListError::TooMany));
    assert_eq!(
        AllowList::new(keys.iter().copied().chain([keys[0]])),
        Err(AllowListError::TooMany)
    );
    assert_eq!(
        AllowListError::TooMany.to_string(),
        format!("allowlist exceeds {MAX_ENTRIES} entries")
    );
    assert_eq!(
        AllowList::parse(&"#".repeat(MAX_BYTES + 1)),
        Err(AllowListError::TooLarge)
    );
    assert!(AllowList::parse(&"#".repeat(MAX_BYTES)).unwrap().is_empty());
    assert_eq!(
        AllowListError::TooLarge.to_string(),
        format!("allowlist file exceeds {MAX_BYTES} bytes")
    );
}

/// The forms a file may take, through the one parser of both Server shapes.
#[test]
fn the_text_table_of_the_one_allowlist_parser() {
    use AllowListError::{InvalidLine, TooMany};
    let (a, b) = (key(1), key(2));
    let mut both = vec![a, b];
    both.sort();
    let one = vec![a];
    let upper = a.to_string().to_uppercase();
    let share = a.to_share_code();
    let short = &RFC_HEX[..63];
    let no_point = format!("02{}", "00".repeat(31));
    let full = format!("{a}\n").repeat(MAX_ENTRIES);
    let cases: Vec<(String, Result<Vec<PeerKey>, AllowListError>)> = vec![
        // Empty, blank and comment lines.
        (String::new(), Ok(vec![])),
        ("\n  \n# c\n  # c\n".into(), Ok(vec![])),
        // Line ends and the white space around a key, Unicode space included.
        (format!("{a}\r\n{b}\r\n"), Ok(both.clone())),
        (format!("{a}\n{b}"), Ok(both.clone())),
        (format!("\t{a} \n"), Ok(one.clone())),
        (format!("\u{a0}{a}\u{3000}\n"), Ok(one.clone())),
        // A lone carriage return ends no line.
        (format!("{a}\r{b}\n"), Err(InvalidLine(1))),
        (format!("# c\r{a}\n"), Ok(vec![])),
        // A byte order mark is not white space.
        (format!("\u{feff}{a}\n"), Err(InvalidLine(1))),
        (format!("\u{feff}# c\n{a}\n"), Err(InvalidLine(1))),
        // Key forms: hex of either case only.
        (format!("{upper}\n"), Ok(one.clone())),
        (format!("0x{a}\n"), Err(InvalidLine(1))),
        (format!("{a} # note\n"), Err(InvalidLine(1))),
        (format!("{a},{b}\n"), Err(InvalidLine(1))),
        (format!("{share}\n"), Err(InvalidLine(1))),
        (format!("{no_point}\n"), Err(InvalidLine(1))),
        (format!("# c\n\n{short}\n"), Err(InvalidLine(3))),
        // Duplicates merge but count; the bound is checked before the line is read.
        (format!("{b}\n{a}\n{upper}\n{b}\n"), Ok(both)),
        (full.clone(), Ok(one)),
        (format!("{full}{a}\n"), Err(TooMany)),
        (format!("{full}not a key\n"), Err(TooMany)),
    ];
    for (text, expected) in cases {
        let parsed = AllowList::parse(&text).map(|list| list.keys().to_vec());
        assert_eq!(parsed, expected, "{text:?}");
    }
}

#[tokio::test]
async fn reading_a_file_applies_the_same_rules_and_reports_a_missing_file() {
    let dir = FixtureDir::new();
    let a = key(1);
    let file = dir.0.join("allowed.txt");
    std::fs::write(&file, format!("# one client\n{a}\n")).unwrap();
    assert_eq!(AllowList::read(&file).await.unwrap().keys(), [a]);
    let big = dir.0.join("big.txt");
    std::fs::write(&big, "#".repeat(MAX_BYTES + 5)).unwrap();
    assert_eq!(AllowList::read(&big).await, Err(AllowListError::TooLarge));
    let error = AllowList::read(dir.0.join("missing.txt"))
        .await
        .unwrap_err();
    assert_eq!(error, AllowListError::Read);
    assert_eq!(error.to_string(), "could not read allowlist");
    // Not UTF-8 (here UTF-16 with its byte order mark): an unreadable file, not a bad line.
    let utf16 = dir.0.join("utf16.txt");
    std::fs::write(&utf16, [0xff, 0xfe, b'#', 0]).unwrap();
    assert_eq!(AllowList::read(&utf16).await, Err(AllowListError::Read));
}

#[test]
fn the_network_list_carries_every_distinct_key() {
    let list = AllowList::new([key(2), key(1), key(2)]).unwrap();
    assert_eq!(list.len(), 2);
    let network = list
        .to_network(MAX_ENTRIES, key(9), None)
        .expect("the network list builds");
    let again = AllowList::new(network.keys()).unwrap();
    assert_eq!(again, list);
}

#[test]
fn a_key_summary_has_the_three_derived_forms() {
    let key = key(9);
    let [public, peer, ygg] = key.summary_lines();
    assert_eq!(public, format!("public_key={key}"));
    assert_eq!(peer, format!("peer_id={}", key.peer_id()));
    assert_eq!(ygg, format!("ygg_ip={}", key.ygg_ip()));
}

#[test]
fn adding_a_key_appends_one_line_and_keeps_everything_else() {
    let (a, b) = (key(1), key(2));
    let text = format!("# clients\n{a}");
    let added = AllowList::text_with(&text, &b).unwrap().unwrap();
    assert_eq!(added, format!("# clients\n{a}\n{b}\n"));
    // Already listed, in either case: nothing to change.
    assert_eq!(AllowList::text_with(&added, &b), Ok(None));
    assert_eq!(
        AllowList::text_with(&format!("{}\n", a.to_string().to_uppercase()), &a),
        Ok(None)
    );
    // An empty file gets the key as its first line.
    assert_eq!(
        AllowList::text_with("", &a).unwrap().unwrap(),
        format!("{a}\n")
    );
    // A file that is already invalid is refused instead of being extended.
    assert_eq!(
        AllowList::text_with("not a key\n", &a),
        Err(AllowListError::InvalidLine(1))
    );
}

#[test]
fn adding_beyond_the_entry_bound_is_refused() {
    let keys: Vec<PeerKey> = (0..=255u8).map(key).collect();
    let text: String = keys.iter().map(|k| format!("{k}\n")).collect();
    assert_eq!(AllowList::parse(&text).unwrap().len(), MAX_ENTRIES);
    let one_more = PeerKey::of(&identity(255));
    assert_eq!(
        AllowList::text_with(&text, &one_more),
        Ok(None),
        "already listed"
    );
    let mut full = text.clone();
    full.push_str(&format!("{}\n", keys[0]));
    assert_eq!(
        AllowList::text_with(&full, &key(7)),
        Err(AllowListError::TooMany),
        "duplicates count as entries"
    );
}

#[test]
fn removing_a_key_drops_its_lines_only() {
    let (a, b) = (key(1), key(2));
    let text = format!(
        "# one\n{a}\n\n# two\n{}\n{b}\n{a}\n",
        b.to_string().to_uppercase()
    );
    let removed = AllowList::text_without(&text, &b).unwrap().unwrap();
    assert_eq!(removed, format!("# one\n{a}\n\n# two\n{a}\n"));
    assert_eq!(AllowList::text_without(&removed, &b), Ok(None));
    let last = AllowList::text_without(&format!("{a}"), &a)
        .unwrap()
        .unwrap();
    assert_eq!(last, "");
    // A comment that mentions the key is not a listing.
    let commented = format!("# {a}\n{b}\n");
    assert_eq!(AllowList::text_without(&commented, &a), Ok(None));
    assert_eq!(
        AllowList::text_without("garbage\n", &a),
        Err(AllowListError::InvalidLine(1))
    );
}

#[tokio::test]
async fn the_allow_command_lists_adds_and_removes_through_the_file() {
    use crate::startup::facade::{AllowAction, allowlist_command};
    let dir = FixtureDir::new();
    let path = dir.0.join("allowed.txt");
    std::fs::write(&path, "# clients\n").unwrap();
    let (a, b) = (key(1), key(2));

    let listed = allowlist_command(&path, AllowAction::List).await.unwrap();
    assert_eq!(listed, ["clients=0"]);
    let added = allowlist_command(&path, AllowAction::Add(vec![a, b, a]))
        .await
        .unwrap();
    assert_eq!(added[0], format!("added: {a}"));
    assert_eq!(added[1], format!("added: {b}"));
    assert_eq!(added[2], format!("already listed: {a}"));
    assert!(
        added[3].starts_with("note: restart the server"),
        "{added:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("# clients\n{a}\n{b}\n")
    );
    assert_eq!(
        std::fs::read_to_string(dir.0.join("allowed.txt.bak")).unwrap(),
        "# clients\n"
    );
    // The list is the distinct keys in ascending order, whatever order the file has.
    let listed = allowlist_command(&path, AllowAction::List).await.unwrap();
    let mut expected = vec![a.to_string(), b.to_string()];
    expected.sort();
    expected.push("clients=2".to_owned());
    assert_eq!(listed, expected);

    let removed = allowlist_command(&path, AllowAction::Remove(vec![a, key(3)]))
        .await
        .unwrap();
    assert_eq!(removed[0], format!("removed: {a}"));
    assert_eq!(removed[1], format!("not listed: {}", key(3)));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("# clients\n{b}\n")
    );
    // Nothing to change: the file and its backup stay as they are.
    let before = std::fs::read(dir.0.join("allowed.txt.bak")).unwrap();
    let noop = allowlist_command(&path, AllowAction::Remove(vec![a]))
        .await
        .unwrap();
    assert_eq!(noop, [format!("not listed: {a}")]);
    assert_eq!(
        std::fs::read(dir.0.join("allowed.txt.bak")).unwrap(),
        before
    );

    let missing = allowlist_command(&dir.0.join("none.txt"), AllowAction::List)
        .await
        .unwrap_err();
    assert_eq!(missing, "could not read allowlist");
}

/// A Server needs a service to build; no case here reaches it.
fn serving(builder: ServerBuilder) -> ServerBuilder {
    builder.handler(pong_handler(Default::default()))
}

/// Registers `limit` destinations and checks that one more is refused with that limit.
fn assert_holds(peer: &Peer, limit: usize) {
    let count = u8::try_from(limit).expect("a small limit");
    for seed in 0..count {
        peer.reserve_destination(key(seed))
            .expect("a place below the limit");
    }
    let refused = peer.reserve_destination(key(count));
    assert!(
        matches!(
            refused,
            Err(SdkError::Peer(PeerError::LimitReached { limit: reported })) if reported == limit
        ),
        "{refused:?}"
    );
    assert_eq!(peer.destination_count(), limit);
}

async fn joined(mut peer: Peer) {
    peer.request_stop();
    timeout(WAIT, peer.wait())
        .await
        .expect("the Peer stops in time")
        .expect("the Peer stops cleanly");
}

#[tokio::test]
async fn a_peer_started_without_a_limit_holds_sixteen_destinations() {
    assert_eq!(MAX_PEERS, 16);
    let server = serving(server_builder())
        .build()
        .expect("the Server builds");
    let peer = timeout(WAIT, Peer::start(server))
        .await
        .expect("the Peer starts in time")
        .expect("the Peer starts");
    assert_holds(&peer, MAX_PEERS);
    joined(peer).await;
}

#[tokio::test]
async fn a_peer_holds_the_chosen_number_of_destinations_up_to_the_hard_limit() {
    assert_eq!(HARD_PEER_LIMIT, 32);
    for limit in [MAX_PEERS + 1, HARD_PEER_LIMIT] {
        let server = serving(server_builder())
            .build()
            .expect("the Server builds");
        let peer = timeout(WAIT, Peer::start_with_limit(server, limit))
            .await
            .expect("the Peer starts in time")
            .expect("the Peer starts");
        assert_holds(&peer, limit);
        joined(peer).await;
    }
}

#[tokio::test]
async fn a_full_peer_refuses_a_second_key_until_the_first_is_forgotten() {
    let server = serving(server_builder())
        .build()
        .expect("the Server builds");
    let peer = timeout(WAIT, Peer::start_with_limit(server, 1))
        .await
        .expect("the Peer starts in time")
        .expect("the Peer starts");
    let (first, second) = (key(1), key(2));
    peer.reserve_destination(first).expect("the one place");
    peer.reserve_destination(first)
        .expect("a registered key takes no further place");
    // Refused at registration: the address is never dialed.
    let target = PeerTarget::direct(second, loopback());
    let refused = timeout(WAIT, peer.connect(target))
        .await
        .expect("the refusal needs no network");
    assert!(
        matches!(
            refused,
            Err(SdkError::Peer(PeerError::LimitReached { limit: 1 }))
        ),
        "{refused:?}"
    );
    assert!(peer.forget(first).await.expect("the lane is forgotten"));
    peer.reserve_destination(second).expect("the freed place");
    assert_eq!(peer.destination_count(), 1);
    joined(peer).await;
}

/// Both values outside the range answer `Setup` for a Server of `own`.
async fn assert_outside_range_refused(own: &Identity) {
    for limit in [0, HARD_PEER_LIMIT + 1] {
        let server = serving(server_builder_for(own.clone()))
            .build()
            .expect("the Server builds");
        let outcome = timeout(WAIT, Peer::start_with_limit(server, limit))
            .await
            .expect("the refusal is immediate");
        assert!(
            matches!(
                outcome,
                Err(SdkError::Setup("peer destination limit must be 1..=32"))
            ),
            "{limit}: {outcome:?}"
        );
    }
}

#[tokio::test]
async fn a_limit_outside_the_range_is_refused_before_the_key_lease() {
    let own = fresh_identity();
    assert_outside_range_refused(&own).await;
    // A refused start left nothing behind: the same key starts right after.
    let server = serving(server_builder_for(own.clone()))
        .build()
        .expect("the Server builds");
    let holder = timeout(WAIT, Peer::start_with_limit(server, 1))
        .await
        .expect("the Peer starts in time")
        .expect("the Peer starts");
    // While the key is leased, a check made after the lease would answer `KeyInUse`.
    assert_outside_range_refused(&own).await;
    joined(holder).await;
}
