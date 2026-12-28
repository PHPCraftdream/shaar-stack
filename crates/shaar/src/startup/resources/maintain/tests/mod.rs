use super::*;

use crate::identity::Identity;
use crate::identity::address_key::AddressKey;
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::network::observe::{SinkHandle, install_sink};
use crate::network::signaling::ports::mapping::{
    Gateway, Keeper, RouterMapping, Timing,
    tests::{Fake, fake, pcp_answer},
};
use crate::network::{Limits, SignaledEndpoint};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::time::Instant;

const BUDGET: Duration = Duration::from_secs(10);
const QUIET: Duration = Duration::from_millis(500);
const VOTE: &str = "203.0.113.9";
const QUEUE_LINE: &str = "shaar-server: record publication queued changed=yes";

/// The controlled rig: one loopback Mainline peer (the only DHT node and PUT
/// observer), one real runtime owner inside the REAL maintenance loop (spawned
/// by `test_access.rs::spawn_controlled_for_tests`), the injected vote sender,
/// and the scoped sink's queued-publication line plus its standalone counter.
struct Rig {
    peer: LoopbackPeer,
    maintenance: Maintenance,
    votes_tx: watch::Sender<Option<std::net::IpAddr>>,
    queued_lines: mpsc::Receiver<String>,
    queue_events: Arc<AtomicUsize>,
    native: SignaledEndpoint,
    publisher: crate::native_discovery::runtime::owner::PublicationHandle,
    /// The signed sequence of the PUT held unanswered, or 0.
    held: u64,
}

async fn rig(seed: u8, publish: PublishAddress, seal: Option<AddressKey>) -> Rig {
    let peer = LoopbackPeer::bind().await;
    let bootstrap = match peer.address {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => panic!("IPv4 loopback bootstrap"),
    };
    let identity = Identity::from_seed([seed; 32]);
    // Loopback bind: the watcher snapshot is deterministic (one candidate),
    // so the hand-derived `base + V:q` expectations cannot vary with the
    // host's interface count or capabilities.
    let native = SignaledEndpoint::bind(
        &identity,
        "127.0.0.1:0".parse().expect("loopback native bind"),
        "127.0.0.1:0".parse().expect("signaling bind"),
        &[],
        Limits::default(),
    )
    .await
    .expect("native endpoint for the endpoint watcher");
    let owner = RuntimeOwner::start_mirrored(
        identity,
        "127.0.0.1:0".parse().expect("Mainline bind"),
        &[bootstrap],
        seal,
        Default::default(),
        None,
    )
    .await
    .expect("owned runtime owner");
    let publisher = owner.publication_handle();
    let (votes_tx, votes) = watch::channel(None);
    // Capacity 1: each test phase expects at most ONE queue event. The
    // standalone counter counts EVERY matching line, so a dropped (channel
    // full) or extra event is caught by the count assertion, not silently.
    let (line_tx, queued_lines) = mpsc::channel(1);
    let queue_events = Arc::new(AtomicUsize::new(0));
    let events = Arc::clone(&queue_events);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        if line.contains("record publication queued") {
            events.fetch_add(1, Ordering::Relaxed);
            let _ = line_tx.try_send(line.to_owned());
        }
    })));
    let maintenance = Maintenance::spawn_controlled_for_tests(
        owner,
        native.native_addr_watcher(),
        publish,
        votes,
        false,
    );
    install_sink(None);
    Rig {
        peer,
        maintenance,
        votes_tx,
        queued_lines,
        queue_events,
        native,
        publisher,
        held: 0,
    }
}

async fn teardown(mut rig: Rig) {
    rig.maintenance.signal_stop();
    assert!(rig.maintenance.wait_watcher_stopped().await);
    if let Some(MaintenanceJoin::Exit(exit)) = rig.maintenance.join_task().await {
        let mut owner = exit.owner;
        owner.close().await.expect("owner joined cleanly");
    }
    rig.native.close().await.expect("native endpoint joined");
}

fn endpoint_id_of(seed: u8) -> EndpointId {
    let identity = Identity::from_seed([seed; 32]);
    EndpointId::from_bytes(&identity.public_key_bytes()).expect("identity key is an EndpointId")
}

fn voted_socket(port: u16) -> SocketAddr {
    SocketAddr::new(VOTE.parse().expect("vote address"), port)
}

fn publish_vote(rig: &mut Rig) {
    let vote: IpAddr = VOTE.parse().expect("vote address");
    rig.votes_tx.send_replace(Some(vote));
}

fn with_voted(base: &[SocketAddr], port: u16) -> Vec<SocketAddr> {
    let mut expected = base.to_vec();
    expected.push(voted_socket(port));
    expected
}

/// Picks two grant ports distinct from the actual base port and from each
/// other, so no fixture constant can collide with the real endpoint port.
fn grant_ports(internal: u16) -> (u16, u16) {
    const CANDIDATES: [u16; 4] = [51_234, 51_235, 51_236, 51_237];
    let mut picks = CANDIDATES.iter().copied().filter(|port| *port != internal);
    let first = picks.next().expect("a shifted port differs from the base");
    let second = picks.next().expect("a second shifted port differs");
    (first, second)
}

/// Decodes a captured signed record, asserting it was signed by the rig's own
/// test identity (the maintenance publisher's signer key), and returns its
/// address list.
fn decode(seed: u8, signed: &iroh_dns::pkarr::SignedPacket) -> Vec<SocketAddr> {
    let record = iroh_dns::endpoint_info::EndpointInfo::from_pkarr_signed_packet(signed)
        .expect("captured signed record decodes");
    assert_eq!(record.endpoint_id, endpoint_id_of(seed), "signer identity");
    record.ip_addrs().copied().collect()
}

fn sequence_of(signed: &iroh_dns::pkarr::SignedPacket) -> u64 {
    signed.timestamp().as_micros()
}

/// Captures the next real PUT, ACKs it, and returns the decoded address list
/// and the signed sequence of the record.
async fn acknowledge_next_put(rig: &mut Rig, seed: u8) -> (Vec<SocketAddr>, u64) {
    let (source, transaction, signed, _item) =
        tokio::time::timeout(BUDGET, rig.peer.capture_put_record_after(rig.held))
            .await
            .expect("the PUT arrived within the bounded window");
    rig.peer.acknowledge(source, &transaction).await;
    (decode(seed, &signed), sequence_of(&signed))
}

/// Captures the next real PUT WITHOUT acknowledging it: the flight stays held.
async fn hold_next_put(rig: &mut Rig) -> (SocketAddr, Vec<u8>, iroh_dns::pkarr::SignedPacket) {
    let (source, transaction, signed, _item) =
        tokio::time::timeout(BUDGET, rig.peer.capture_put_record_after(rig.held))
            .await
            .expect("the held PUT arrived within the bounded window");
    rig.held = sequence_of(&signed);
    (source, transaction, signed)
}

/// ACKs the initial automatic PUT and returns its decoded candidate list: the
/// REAL endpoint watcher snapshot IS the test base, so no invented base is
/// asserted; the loopback bind pins it to EXACTLY one loopback candidate.
async fn acknowledge_initial(rig: &mut Rig, seed: u8) -> Vec<SocketAddr> {
    let (addresses, _) = acknowledge_next_put(rig, seed).await;
    assert_eq!(addresses.len(), 1, "one loopback endpoint candidate");
    addresses
}

/// A keeper together with its fake gateway: the fake's destructor aborts the
/// UDP responder, so the pair must live as long as the test uses the grant;
/// dropping it stops the keeper and closes its watch (a withdrawn grant).
struct Held {
    _keeper: Keeper,
    _gateway: Fake,
}

fn local_gateway(fake_gateway: &Fake) -> Gateway {
    Gateway {
        address: fake_gateway.address,
        upnp: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
        local: IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}

/// A REAL fake-PCP keeper that maps the base's endpoint port `internal` and is
/// granted `external`, built like the `granted_port` fixtures of
/// `maintain/publication.rs` (no `Mapping` literal outside its module).
async fn keeper_for(internal: u16, external: u16) -> (Held, watch::Receiver<State>) {
    let fake_gateway = fake(move |_, request| vec![pcp_answer(request, 0, external)]).await;
    let timing = Timing {
        lifetime: Duration::from_secs(7200),
        request_budget: Duration::from_secs(2),
        min_renew: Duration::from_secs(30),
        retry: Duration::from_millis(100),
        silent_retry: Duration::from_millis(100),
        recheck: Duration::from_secs(60),
    };
    let bound = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), internal);
    let keeper = RouterMapping::Gateway(local_gateway(&fake_gateway), timing)
        .start(bound)
        .expect("the fake gateway grants a live keeper");
    let grant_watch = keeper.watch();
    let held = Held {
        _keeper: keeper,
        _gateway: fake_gateway,
    };
    (held, grant_watch)
}

/// A REAL fake-PCP keeper whose FIRST MAP grant is `shifted` under a ONE
/// SECOND lease and whose RENEWAL of that same mapping grants `second_shift`
/// under a long lease — discriminated on the wire by the suggested external
/// port (initial suggests the internal port), exactly like the keeper tests
/// of `mapping/tests/mod.rs`. One keeper, one nested watch, two grants.
async fn renewal_keeper(
    internal: u16,
    shifted: u16,
    second_shift: u16,
) -> (Held, watch::Receiver<State>) {
    let fake_gateway = fake(move |_, request| {
        let suggested = u16::from_be_bytes([request[42], request[43]]);
        let (granted, lifetime): (u16, u32) = if suggested == internal {
            (shifted, 1)
        } else {
            (second_shift, 7200)
        };
        let mut answer = pcp_answer(request, 0, granted);
        answer[4..8].copy_from_slice(&lifetime.to_be_bytes());
        vec![answer]
    })
    .await;
    let timing = Timing {
        lifetime: Duration::from_secs(2),
        request_budget: Duration::from_millis(300),
        min_renew: Duration::from_millis(50),
        retry: Duration::from_millis(100),
        silent_retry: Duration::from_millis(100),
        recheck: Duration::from_secs(60),
    };
    let keeper = Keeper::start(local_gateway(&fake_gateway), internal, timing);
    let grant_watch = keeper.watch();
    let held = Held {
        _keeper: keeper,
        _gateway: fake_gateway,
    };
    (held, grant_watch)
}

/// Waits until the keeper watch really holds `Mapped` with the EXACT internal
/// (the actual base port) and external grant ports.
async fn wait_mapped(grant_watch: &watch::Receiver<State>, internal: u16, external: u16) {
    let mut owned = grant_watch.clone();
    let wait = owned.wait_for(|state| {
        matches!(
            state,
            State::Mapped(m) if m.internal_port == internal && m.external_port == external
        )
    });
    let granted = tokio::time::timeout(Duration::from_secs(2), wait)
        .await
        .expect("the grant arrived in time")
        .expect("the keeper stays alive");
    assert!(
        matches!(*granted, State::Mapped(_)),
        "the watch holds Mapped"
    );
}

/// The loop's biased select orders `install.changed()` ahead of
/// `commands.recv()`, so once this idle barrier answers, any grant watch
/// installed BEFORE it was sent has already been processed by the loop —
/// a real synchronization barrier, not a timed sleep.
async fn grant_barrier(rig: &Rig) {
    assert!(
        Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await,
        "the maintenance loop answered the idle barrier"
    );
}

#[tokio::test]
async fn terminal_join_failure_is_cached_and_never_repolled() {
    let mut maintenance = Maintenance::spawn_failing_for_tests();
    maintenance.signal_stop();
    assert!(maintenance.wait_watcher_stopped().await);
    assert!(matches!(
        maintenance.join_task().await,
        Some(MaintenanceJoin::Failed(MaintenanceJoinFailure::Panicked))
    ));
    // A second observation replays the cached failure; re-polling the
    // consumed handle would panic and fail this test.
    assert!(matches!(
        maintenance.join_task().await,
        Some(MaintenanceJoin::Failed(MaintenanceJoinFailure::Panicked))
    ));
}

#[test]
fn publication_retry_pauses_grow_and_end_at_a_minute() {
    assert!(RETRIES.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(RETRIES[RETRIES.len() - 1], Duration::from_secs(60));
}

/// Oracle: signed PUTs exactly 2 — the initial base record, then (grant
/// installed first, barrier-ordered, no PUT) the vote record `base + V:q`.
#[tokio::test]
async fn a_grant_before_vote_publishes_the_shifted_tuple() {
    let seed = 0xB1;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let base = acknowledge_initial(&mut rig, seed).await;
    let internal = base.first().expect("the base has a candidate").port();
    let (shifted, _) = grant_ports(internal);
    let (keeper, grant_watch) = keeper_for(internal, shifted).await;
    wait_mapped(&grant_watch, internal, shifted).await;
    assert!(rig.maintenance.hand_mapping_watch(Some(grant_watch)));
    grant_barrier(&rig).await;
    rig.peer.assert_no_put_for(QUIET).await;
    publish_vote(&mut rig);
    let (record, _) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(record, with_voted(&base, shifted));
    rig.peer.assert_no_put_for(QUIET).await;
    drop(keeper);
    teardown(rig).await;
}

/// Oracle: signed PUTs exactly 3 — base, vote-only `base + V:p`, then the
/// grant record `base + V:q` replacing the local voted port.
#[tokio::test]
async fn a_vote_before_grant_publishes_the_shifted_tuple() {
    let seed = 0xB2;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let base = acknowledge_initial(&mut rig, seed).await;
    let internal = base.first().expect("the base has a candidate").port();
    let (shifted, _) = grant_ports(internal);
    publish_vote(&mut rig);
    let (before, _) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(before, with_voted(&base, internal));
    let (keeper, grant_watch) = keeper_for(internal, shifted).await;
    wait_mapped(&grant_watch, internal, shifted).await;
    assert!(rig.maintenance.hand_mapping_watch(Some(grant_watch)));
    let (after, newer) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(after, with_voted(&base, shifted));
    assert!(newer > 0, "a signed sequence is present");
    rig.peer.assert_no_put_for(QUIET).await;
    drop(keeper);
    teardown(rig).await;
}

/// Oracle: signed PUTs exactly 4 — base, vote `V:p`, then the FIRST grant
/// `V:q` and the RENEWAL grant `V:q2` of the SAME nested keeper watch; every
/// replacement sequence strictly increases.
#[tokio::test]
async fn a_changed_grant_port_republishes_the_new_tuple() {
    let seed = 0xB3;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let base = acknowledge_initial(&mut rig, seed).await;
    let internal = base.first().expect("the base has a candidate").port();
    let (shifted, second_shift) = grant_ports(internal);
    publish_vote(&mut rig);
    let (first, first_sequence) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(first, with_voted(&base, internal));
    // ONE real keeper: the first grant (one-second lease) is `shifted`; its
    // renewal on the SAME nested watch grants `second_shift`, so the loop is
    // driven by a changed `Mapped` state, not by a re-installed receiver.
    let (keeper, grant_watch) = renewal_keeper(internal, shifted, second_shift).await;
    wait_mapped(&grant_watch, internal, shifted).await;
    assert!(
        rig.maintenance
            .hand_mapping_watch(Some(grant_watch.clone()))
    );
    let (second, second_sequence) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(second, with_voted(&base, shifted));
    assert!(second_sequence > first_sequence, "replacements go forward");
    // The SAME receiver now moves to the renewed grant; no reinstall happens.
    wait_mapped(&grant_watch, internal, second_shift).await;
    let (third, third_sequence) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(third, with_voted(&base, second_shift));
    assert!(
        third_sequence > second_sequence,
        "the changed record is newer"
    );
    rig.peer.assert_no_put_for(QUIET).await;
    drop(keeper);
    teardown(rig).await;
}

/// Oracle: signed PUTs exactly 2 — base and vote `V:p`; the zero-port grant
/// (a PCP decode success) schedules NO replacement and `V:p` stays newest.
#[tokio::test]
async fn a_zero_grant_port_keeps_the_local_tuple() {
    let seed = 0xB4;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let base = acknowledge_initial(&mut rig, seed).await;
    let internal = base.first().expect("the base has a candidate").port();
    publish_vote(&mut rig);
    let (plain, _) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(plain, with_voted(&base, internal));
    let (keeper, grant_watch) = keeper_for(internal, 0).await;
    wait_mapped(&grant_watch, internal, 0).await;
    assert!(rig.maintenance.hand_mapping_watch(Some(grant_watch)));
    grant_barrier(&rig).await;
    rig.peer.assert_no_put_for(QUIET).await;
    drop(keeper);
    teardown(rig).await;
}

/// Oracle: signed PUTs exactly 4 and exactly ONE queue event of the
/// withdrawal itself (earlier phases are drained and counted away); the fallback
/// queue line arrives BEFORE the held shifted PUT is ACKed; the final record
/// is `base + V:p`, signed NEWER THAN THE HELD SHIFTED RECORD itself.
#[tokio::test]
async fn a_withdrawal_during_an_in_flight_put_queues_the_fallback_before_the_ack() {
    let seed = 0xB5;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let base = acknowledge_initial(&mut rig, seed).await;
    let internal = base.first().expect("the base has a candidate").port();
    let (shifted, _) = grant_ports(internal);
    publish_vote(&mut rig);
    let (vote_only, _) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(vote_only, with_voted(&base, internal));
    let (keeper, grant_watch) = keeper_for(internal, shifted).await;
    wait_mapped(&grant_watch, internal, shifted).await;
    assert!(rig.maintenance.hand_mapping_watch(Some(grant_watch)));
    let (source, transaction, held) = hold_next_put(&mut rig).await;
    let held_sequence = sequence_of(&held);
    assert_eq!(decode(seed, &held), with_voted(&base, shifted));
    // The vote and the grant may have queued behind a flight whose ACK the loop
    // was still completing (CI run 49682657941): drain those and count from here.
    while rig.queued_lines.try_recv().is_ok() {}
    let queued_before = rig.queue_events.load(Ordering::Relaxed);
    // Dropping the keeper stops it and closes the installed nested watch: the
    // loop's keeper-update arm (not the uninstall arm) must withdraw the grant.
    drop(keeper);
    assert!(
        rig.queued_lines.try_recv().is_err(),
        "no queue event before the loop runs the withdrawal"
    );
    let line = tokio::time::timeout(Duration::from_secs(2), rig.queued_lines.recv())
        .await
        .expect("the queue line arrived within the bounded wait")
        .expect("the scoped sink stays installed");
    assert_eq!(line, QUEUE_LINE);
    rig.peer.acknowledge(source, &transaction).await;
    let (fallback, fallback_sequence) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(fallback, with_voted(&base, internal));
    assert!(
        fallback_sequence > held_sequence,
        "the fallback record is signed newer than the held shifted PUT"
    );
    rig.peer.assert_no_put_for(QUIET).await;
    assert_eq!(
        rig.queue_events.load(Ordering::Relaxed),
        queued_before + 1,
        "exactly one queue event was emitted by the withdrawal"
    );
    teardown(rig).await;
}

/// Captures the next real PUT, ACKs it, and returns the signed record.
async fn acknowledge_next_signed(rig: &mut Rig) -> iroh_dns::pkarr::SignedPacket {
    let (source, transaction, signed, _item) =
        tokio::time::timeout(BUDGET, rig.peer.capture_put_record_after(rig.held))
            .await
            .expect("the PUT arrived within the bounded window");
    rig.peer.acknowledge(source, &transaction).await;
    signed
}

/// Opens the sealed list of a captured record with the address key, under the
/// record's own signer and signed timestamp (the AAD of the seal).
fn open_sealed(
    seed: u8,
    key: &AddressKey,
    signed: &iroh_dns::pkarr::SignedPacket,
) -> Vec<SocketAddr> {
    let record = iroh_dns::endpoint_info::EndpointInfo::from_pkarr_signed_packet(signed)
        .expect("captured signed record decodes");
    assert_eq!(
        record.ip_addrs().count(),
        0,
        "a sealed record has no plain address"
    );
    let user_data = record
        .user_data()
        .expect("the sealed record carries user data")
        .to_string();
    let server = Identity::from_seed([seed; 32]).public_key_bytes();
    crate::identity::address_key::open_addresses(key, &server, sequence_of(signed), &user_data)
        .expect("the seal opens with the address key")
}

/// Oracle: signed PUTs exactly 3, none with a plain address. The sealed lists
/// open to `base`, then `base + V:p` (vote first), then `base + V:q` after the
/// grant; each record is signed newer than the one before.
#[tokio::test]
async fn a_sealed_server_record_opens_to_the_shifted_tuple() {
    let seed = 0xB6;
    let key = AddressKey::from_bytes([0x6C; 32]);
    let mut rig = rig(
        seed,
        PublishAddress::Encrypted,
        Some(AddressKey::from_bytes([0x6C; 32])),
    )
    .await;
    let initial = acknowledge_next_signed(&mut rig).await;
    let base = open_sealed(seed, &key, &initial);
    assert_eq!(base.len(), 1, "one loopback endpoint candidate");
    let internal = base.first().expect("the base has a candidate").port();
    let (shifted, _) = grant_ports(internal);
    publish_vote(&mut rig);
    let voted = acknowledge_next_signed(&mut rig).await;
    assert_eq!(open_sealed(seed, &key, &voted), with_voted(&base, internal));
    let (keeper, grant_watch) = keeper_for(internal, shifted).await;
    wait_mapped(&grant_watch, internal, shifted).await;
    assert!(rig.maintenance.hand_mapping_watch(Some(grant_watch)));
    let shifted_record = acknowledge_next_signed(&mut rig).await;
    assert_eq!(
        open_sealed(seed, &key, &shifted_record),
        with_voted(&base, shifted)
    );
    assert!(sequence_of(&voted) > sequence_of(&initial));
    assert!(sequence_of(&shifted_record) > sequence_of(&voted));
    rig.peer.assert_no_put_for(QUIET).await;
    drop(keeper);
    teardown(rig).await;
}

const OUTER: &str = "203.0.113.50";

fn outer_socket() -> SocketAddr {
    SocketAddr::new(OUTER.parse().expect("outer address"), 50_999)
}

/// Oracle: signed PUTs exactly 3 — base, the chain record `base + O:p2` once
/// the chain is `Mapped` (`Pending` publishes nothing), then the plain base
/// again when the chain is `Lost`.
#[tokio::test]
async fn a_mapped_chain_publishes_its_outer_endpoint_and_lost_withdraws_it() {
    let seed = 0xC1;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let base = acknowledge_initial(&mut rig, seed).await;
    let (chain_tx, chain_rx) = watch::channel(ChainState::Pending);
    assert!(rig.maintenance.hand_chain_watch(Some(chain_rx)));
    grant_barrier(&rig).await;
    rig.peer.assert_no_put_for(QUIET).await;
    chain_tx.send_replace(ChainState::Mapped {
        outer: outer_socket(),
    });
    let (mapped, _) = acknowledge_next_put(&mut rig, seed).await;
    let mut expected = base.clone();
    expected.push(outer_socket());
    assert_eq!(mapped, expected);
    chain_tx.send_replace(ChainState::Lost);
    let (lost, _) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(lost, base);
    rig.peer.assert_no_put_for(QUIET).await;
    teardown(rig).await;
}

/// Oracle: signed PUTs exactly 4 — base, the vote record `base + V:p`, the
/// chain record `base + O:p2` REPLACING the vote entry, then the vote record
/// again when the keeper stops and its watch closes (a withdrawn candidate).
#[tokio::test]
async fn a_chain_replaces_the_vote_entry_and_a_closed_watch_restores_it() {
    let seed = 0xC2;
    let mut rig = rig(seed, PublishAddress::Plain, None).await;
    let base = acknowledge_initial(&mut rig, seed).await;
    let internal = base.first().expect("the base has a candidate").port();
    publish_vote(&mut rig);
    let (voted, _) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(voted, with_voted(&base, internal));
    let (chain_tx, chain_rx) = watch::channel(ChainState::Mapped {
        outer: outer_socket(),
    });
    assert!(rig.maintenance.hand_chain_watch(Some(chain_rx)));
    let (chained, _) = acknowledge_next_put(&mut rig, seed).await;
    let mut expected = base.clone();
    expected.push(outer_socket());
    assert_eq!(chained, expected);
    drop(chain_tx);
    let (restored, _) = acknowledge_next_put(&mut rig, seed).await;
    assert_eq!(restored, with_voted(&base, internal));
    rig.peer.assert_no_put_for(QUIET).await;
    teardown(rig).await;
}

pub(super) fn list(last_octet: u8) -> Vec<TransportAddr> {
    vec![TransportAddr::Ip(SocketAddr::from((
        Ipv4Addr::new(192, 0, 2, last_octet),
        443,
    )))]
}

pub(super) fn started() -> Publication {
    let mut publication = Publication::new(list(1));
    assert_eq!(publication.begin(), Some(list(1)));
    publication
}

#[test]
fn a_snapshot_during_a_flight_queues_the_new_list_and_keeps_the_flight() {
    let mut publication = started();
    assert_eq!(
        publication.snapshot(list(2)),
        SnapshotAction::Queued { changed: true }
    );
    assert!(publication.active());
    assert_eq!(publication.current(), Some(&list(1)));
    assert_eq!(publication.latest(), Some(&list(2)));
    assert_eq!(publication.retry_at(), None);
}

#[test]
fn a_snapshot_equal_to_the_flight_or_to_the_waiting_list_is_ignored() {
    let mut publication = started();
    assert_eq!(publication.snapshot(list(1)), SnapshotAction::Ignored);
    assert!(publication.active());
    assert_eq!(publication.current(), Some(&list(1)));
    assert_eq!(publication.latest(), None);
    assert_eq!(
        publication.snapshot(list(2)),
        SnapshotAction::Queued { changed: true }
    );
    assert_eq!(publication.snapshot(list(2)), SnapshotAction::Ignored);
    assert_eq!(publication.latest(), Some(&list(2)));
}

#[test]
fn a_snapshot_that_returns_to_the_flight_drops_the_waiting_list() {
    let mut publication = started();
    assert_eq!(
        publication.snapshot(list(2)),
        SnapshotAction::Queued { changed: true }
    );
    assert_eq!(publication.snapshot(list(1)), SnapshotAction::Ignored);
    assert_eq!(publication.latest(), None);
    assert_eq!(publication.current(), Some(&list(1)));
    // The flight ends and nothing stale starts after it.
    assert_eq!(publication.succeeded(), 0);
    assert_eq!(publication.begin(), None);
}

#[test]
fn the_newest_snapshot_replaces_the_waiting_one() {
    let mut publication = started();
    assert_eq!(
        publication.snapshot(list(2)),
        SnapshotAction::Queued { changed: true }
    );
    assert_eq!(
        publication.snapshot(list(3)),
        SnapshotAction::Queued { changed: true }
    );
    assert_eq!(publication.snapshot(list(3)), SnapshotAction::Ignored);
    assert_eq!(publication.latest(), Some(&list(3)));
    assert_eq!(publication.current(), Some(&list(1)));
    assert!(publication.active());
}

#[test]
fn a_failed_flight_keeps_a_newer_waiting_list_and_waits_to_retry() {
    let mut publication = started();
    assert_eq!(
        publication.snapshot(list(2)),
        SnapshotAction::Queued { changed: true }
    );
    let now = Instant::now();
    assert_eq!(publication.failed(now), (0, Duration::from_secs(2)));
    assert!(!publication.active());
    assert_eq!(publication.current(), None);
    assert_eq!(publication.latest(), Some(&list(2)));
    assert_eq!(publication.retry_at(), Some(now + Duration::from_secs(2)));
    assert_eq!(publication.retry_step(), 1);
    assert_eq!(publication.begin(), None);
    publication.retry_elapsed();
    assert_eq!(publication.begin(), Some(list(2)));
}

mod dial_only_tests;
mod held_lookup_retry_deadline_tests;
mod held_lookup_retry_tests;
mod publication_gate_tests;
mod replacement_tests;
