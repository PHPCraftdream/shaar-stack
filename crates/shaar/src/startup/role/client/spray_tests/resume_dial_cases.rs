//! The Client's resume dial cases (leaf RESUME-2, item 98, and the dial-order rules around
//! them): a dial adopts a mailboxed hit session before any search and before any lookup, saying
//! `route path=native`; a dial over the kept socket reports itself exactly once (`ok`,
//! `failed:deadline`, `failed:no-time`) in the order resume-open → resume line → search entry →
//! candidate start, with the resume line stamped before the caller's deadline; and `lost`
//! decides by the outcome token of the link over a real sink-produced hit pair. Real iroh
//! endpoints and loopback UDP sockets; the resources handle is the detached test construction,
//! so a fall-through search answers `Closed` at once and contacts nothing beyond the loopback
//! candidates a case gives the dialer. A loss of the path is declared with the `#[cfg(test)]`
//! seam on `Session` (`declare_custom_path_lost_for_tests`), and a peer close is requested with
//! `request_peer_close_for_tests` while the hit socket is still attached: a real loss is only
//! provoked live. Every observation is a `RoleEventLog` trace owned by the case — no thread
//! locals.

use std::{
    net::{SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

use iroh_base::PublicKey;
use tokio::{net::UdpSocket, sync::watch};

use super::*;
use crate::identity::{Identity, PeerKey};
use crate::network::{Handover, HitDirection as Direction, HitResume, HitSink};
use crate::path::{Mode, PathKind, StandbyError, StandbyOwner};
use crate::startup::resources::SharedResources;
use crate::startup::role::{RoleEventLog, RoleTrace};

/// Seeds of this file only (0xD4 to 0xD7; the suites of the crate own the rest).
const CLIENT: u8 = 0xD4;
const SERVER: u8 = 0xD5;
const DIALER_HOST: u8 = 0xD6;
const PLAIN_SERVER: u8 = 0xD7;
const WINDOW: Duration = Duration::from_secs(15);

fn identity(seed: u8) -> Identity {
    Identity::from_seed([seed; 32])
}

fn key(seed: u8) -> PublicKey {
    identity(seed).transport_key().public()
}

fn handover_of(seed: u8, allowed: u8) -> Handover {
    Handover::new(
        &identity(seed),
        &[key(allowed)],
        crate::network::Limits::new(2).expect("two sessions fit the limits"),
        crate::network::AdmissionSlots::of(2),
    )
}

async fn socket() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("loopback bind");
    let SocketAddr::V4(address) = socket.local_addr().expect("local addr") else {
        unreachable!("bound to an IPv4 address");
    };
    (socket, address)
}

/// The kinds of the case's trace markers, in insertion order.
fn trace_kinds(log: &RoleEventLog) -> Vec<&'static str> {
    log.trace_snapshot()
        .iter()
        .map(|trace| trace.kind)
        .collect()
}

/// The recorded lines of one trace kind, in insertion order.
fn trace_lines(log: &RoleEventLog, kind: &str) -> Vec<String> {
    log.trace_snapshot()
        .iter()
        .filter(|trace| trace.kind == kind)
        .filter_map(|trace| trace.line.clone())
        .collect()
}

/// How many markers of one kind were recorded.
fn trace_count(log: &RoleEventLog, kind: &str) -> usize {
    log.trace_snapshot()
        .iter()
        .filter(|trace| trace.kind == kind)
        .count()
}

/// The first marker of one kind, with its stamp.
fn first_trace(log: &RoleEventLog, kind: &str) -> Option<RoleTrace> {
    log.trace_snapshot()
        .into_iter()
        .find(|trace| trace.kind == kind)
}

/// A dialer whose every retained operation answers `Closed` at once: a fall-through search
/// without candidates ends typed in milliseconds and touches no network beyond the loopback
/// candidates a case gives the dialer. The endpoint allowlist admits no extra peer; the case's
/// event log is attached, so every dial observation is one of its traces.
async fn detached_dialer(peer: PublicKey, events: &RoleEventLog) -> NativeDialer {
    detached_dialer_with(peer, &[], events).await
}

/// [`detached_dialer`] whose endpoint also admits `extra` peers, for the plain-session fixture.
async fn detached_dialer_with(
    peer: PublicKey,
    extra: &[PublicKey],
    events: &RoleEventLog,
) -> NativeDialer {
    let identity = identity(DIALER_HOST);
    let allowed = extra.to_vec();
    let endpoint = Arc::new(
        SignaledEndpoint::bind(
            &identity,
            SocketAddr::from(([0, 0, 0, 0], 0)),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &allowed,
            crate::network::Limits::default(),
        )
        .await
        .expect("native endpoint binds"),
    );
    let (note, _note_rx) = watch::channel(None);
    NativeDialer::new(
        endpoint,
        peer,
        SharedResources::detached_for_tests(),
        Vec::new(),
        None,
        note,
        None,
        crate::network::signaling::spray::remember_nodes(&[]),
        Some(events.clone()),
    )
}

/// A real hit session in the mailbox, exactly as the Client's own sink leaves it (leaf BDAY-2c-3):
/// the Client identity's handover dials the Server over the hit socket, the Server accepts, and
/// the sink delivers the DIAL-side session (peer SERVER) into its own receiver. The helper
/// returns that receiver together with the SERVER-side `accept.open` session (peer CLIENT),
/// which must stay alive while the dial polls the mailbox.
async fn mailboxed_session() -> (Session, tokio::sync::mpsc::Receiver<Session>) {
    let (sink, receiver) = HitSink::channel(handover_of(CLIENT, SERVER));
    let accept = handover_of(SERVER, CLIENT);
    let (client_socket, client_address) = socket().await;
    let (server_socket, server_address) = socket().await;
    let (delivered, accepted) = tokio::join!(
        sink.deliver(client_socket, server_address, Direction::Dial(key(SERVER))),
        accept.open(server_socket, client_address, Direction::Accept, WINDOW),
    );
    assert!(delivered, "the hit session reached the mailbox");
    let accepted = accepted.expect("the accept completes");
    assert_eq!(
        accepted.peer_id(),
        PeerKey::from_iroh(key(CLIENT)),
        "the accept side session's peer is the Client"
    );
    (accepted, receiver)
}

/// The kept shape of a lost hit: two loopback sockets that know each other's addresses, each
/// with the handover of its side.
async fn kept_resume_pair() -> (HitResume, HitResume) {
    let (client_socket, client_address) = socket().await;
    let (server_socket, server_address) = socket().await;
    (
        HitResume {
            socket: Arc::new(client_socket),
            peer: server_address,
            handover: Arc::new(handover_of(CLIENT, SERVER)),
        },
        HitResume {
            socket: Arc::new(server_socket),
            peer: client_address,
            handover: Arc::new(handover_of(SERVER, CLIENT)),
        },
    )
}

/// A real hit pair with production resume handles: each side's own `HitSink` delivers its
/// session, so both sessions carry the sink's handover — no private field is touched.
async fn resumable_pair() -> (Session, Session) {
    let (client_sink, mut client_rx) = HitSink::channel(handover_of(CLIENT, SERVER));
    let (server_sink, mut server_rx) = HitSink::channel(handover_of(SERVER, CLIENT));
    let (client_socket, client_address) = socket().await;
    let (server_socket, server_address) = socket().await;
    let (client_delivered, server_delivered) = tokio::join!(
        client_sink.deliver(client_socket, server_address, Direction::Dial(key(SERVER))),
        server_sink.deliver(server_socket, client_address, Direction::Accept),
    );
    assert!(client_delivered, "the client side delivered its session");
    assert!(server_delivered, "the server side delivered its session");
    let dialed = client_rx.try_recv().expect("the client side session");
    let accepted = server_rx.try_recv().expect("the server side session");
    (dialed, accepted)
}

/// A real hit pair that no sink made resumable: the sessions carry no handover handle.
async fn hit_pair_without_handle() -> (Session, Session) {
    let client = handover_of(CLIENT, SERVER);
    let server = handover_of(SERVER, CLIENT);
    let (client_socket, client_address) = socket().await;
    let (server_socket, server_address) = socket().await;
    let (dialed, accepted) = tokio::join!(
        client.open(
            client_socket,
            server_address,
            Direction::Dial(key(SERVER)),
            WINDOW
        ),
        server.open(server_socket, client_address, Direction::Accept, WINDOW),
    );
    (
        dialed.expect("dial completes"),
        accepted.expect("accept completes"),
    )
}

/// A real session pair over the plain signaling endpoints, so a link that no hit made: the
/// dialed side is a session of the dialer's endpoint, the accepted side and the server endpoint
/// are returned too — the endpoint must stay alive until the close of the session is observed,
/// or the close frame of the peer could not be trusted.
async fn non_hit_session(endpoint: &Arc<SignaledEndpoint>) -> (Session, Session, SignaledEndpoint) {
    let identity = identity(PLAIN_SERVER);
    let mut server = SignaledEndpoint::bind(
        &identity,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &[key(DIALER_HOST)],
        crate::network::Limits::default(),
    )
    .await
    .expect("plain endpoint binds");
    let address = server.local_addr();
    let (dialed, accepted) = tokio::join!(
        endpoint.connect(key(PLAIN_SERVER), address),
        server.accept(),
    );
    (
        dialed.expect("plain dial completes"),
        accepted.expect("plain accept completes"),
        server,
    )
}

/// A lookup asked before the loss must not answer for the lost link, nor wake its retry.
#[tokio::test]
async fn a_lost_link_drops_the_pending_lookup() {
    let mut dialer = detached_dialer(key(SERVER), &RoleEventLog::new()).await;
    let (link, peer_side, _plain_server) = non_hit_session(&dialer.endpoint).await;
    dialer.pending_resolve = Some(crate::startup::resources::HeldLookup::spawn(
        std::future::pending(),
        |_| (String::new(), 0),
    ));
    // A failed set from earlier attempts, pinned by its sequence: the loss must drop
    // both together, so the next record is judged fresh.
    let failed = SocketAddr::from(([127, 0, 0, 1], 9));
    dialer.failed = vec![failed];
    dialer.failed_sequence = Some(7);
    drop(peer_side);
    tokio::time::timeout(Duration::from_secs(10), link.closed())
        .await
        .expect("the peer close is observed");
    dialer.lost(&link).await;
    assert!(dialer.pending_resolve.is_none());
    assert!(dialer.failed.is_empty());
    assert_eq!(dialer.failed_sequence, None);
}

/// The Server admits another key than the Client's: the handover of the hit is denied, and the
/// owner ends as denied, whether the close arrives inside the connect or after it.
#[tokio::test]
async fn a_key_denied_at_the_handover_of_a_hit_ends_the_owner_as_denied() {
    let log = RoleEventLog::new();
    let dialer = detached_dialer(key(SERVER), &log)
        .await
        .with_hit_handover(handover_of(CLIENT, SERVER));
    let sink = dialer
        .spray
        .as_ref()
        .and_then(|spray| spray.hit_sink())
        .expect("the handover gave the dial a sink");
    let refusing = handover_of(SERVER, PLAIN_SERVER);
    let (client_socket, client_address) = socket().await;
    let (server_socket, server_address) = socket().await;
    let (_, accepted) = tokio::join!(
        sink.deliver(client_socket, server_address, Direction::Dial(key(SERVER))),
        refusing.open(server_socket, client_address, Direction::Accept, WINDOW),
    );
    assert!(matches!(accepted, Err(NetworkError::AccessDenied)));
    let mut owner = StandbyOwner::new(dialer, MissingYggDialer, Mode::Signal, Default::default())
        .expect("the default path policy is valid");
    let outcome = tokio::time::timeout(WINDOW, async {
        match owner.follow().await {
            // The session was taken before its close arrived: the link's end says the same.
            Ok(PathKind::Native) => owner.follow().await,
            outcome => outcome,
        }
    })
    .await
    .expect("the denial ends the owner");
    assert_eq!(outcome, Err(StandbyError::Denied));
    owner.close().await.expect("the owner closes");
}

/// The connect of a hit answers access denied, so no session exists and only the sink's report
/// can say it. A peer's close cannot be forced into the connect (the dialer's handshake ends
/// before the peer checks the key), so the refusal here is the one the connect itself makes: the
/// handover admits another key than the dialed one. A dialer that an accepting side refuses is
/// not a denial of this device.
#[tokio::test]
async fn a_hit_whose_connect_is_denied_is_reported_to_the_dialer_and_an_accept_is_not() {
    for dials in [true, false] {
        let dialer = detached_dialer(key(SERVER), &RoleEventLog::new())
            .await
            .with_hit_handover(handover_of(CLIENT, PLAIN_SERVER));
        let sink = dialer
            .spray
            .as_ref()
            .and_then(|spray| spray.hit_sink())
            .expect("the handover gave the dial a sink");
        let (client_socket, client_address) = socket().await;
        let (server_socket, server_address) = socket().await;
        let delivered = if dials {
            let direction = Direction::Dial(key(SERVER));
            sink.deliver(client_socket, server_address, direction).await
        } else {
            let server = handover_of(SERVER, CLIENT);
            let (delivered, _) = tokio::join!(
                sink.deliver(client_socket, server_address, Direction::Accept),
                server.open(
                    server_socket,
                    client_address,
                    Direction::Dial(key(CLIENT)),
                    WINDOW
                ),
            );
            delivered
        };
        assert!(!delivered);
        assert_eq!(dialer.denied(), dials);
    }
}

/// A mailbox with one session that the peer has ended with its denial.
async fn denied_mailbox() -> tokio::sync::mpsc::Receiver<Session> {
    let (server_side_session, mut mailbox) = mailboxed_session().await;
    let session = mailbox.try_recv().expect("the delivered session");
    server_side_session.deny();
    let ended = tokio::time::timeout(Duration::from_secs(10), session.closed())
        .await
        .expect("the denial is observed");
    assert_eq!(ended, NetworkError::AccessDenied);
    let (sender, mailbox) = tokio::sync::mpsc::channel(1);
    assert!(sender.send(session).await.is_ok(), "the mailbox is open");
    mailbox
}

/// A denial that was reported while a link was held is dropped with that link: the key may be
/// allowed again by then, so the next dial asks the peer instead.
#[tokio::test]
async fn a_denial_left_unread_under_a_held_link_does_not_deny_the_dial_after_it() {
    let mut dialer = detached_dialer(key(SERVER), &RoleEventLog::new()).await;
    let (link, peer_side, plain_server) = non_hit_session(&dialer.endpoint).await;
    // Nobody reads it: the denied session waits in the mailbox under the held link.
    let mailbox = denied_mailbox().await;
    dialer.spray = dialer.spray.map(|spray| spray.with_mailbox(mailbox));
    drop(peer_side);
    tokio::time::timeout(Duration::from_secs(10), link.closed())
        .await
        .expect("the peer close is observed");
    dialer.lost(&link).await;
    let deadline = tokio::time::Instant::now() + WINDOW;
    assert!(dialer.dial(deadline).await.is_err());
    assert!(!dialer.denied());
    drop(plain_server);
}

/// A session that the peer ended with its denial while it waited in the mailbox denies the
/// dialer: it makes the dial ready, the denial is read at once and nothing is searched.
#[tokio::test]
async fn a_denial_of_a_session_that_waits_in_the_mailbox_is_the_answer_of_the_dial() {
    let log = RoleEventLog::new();
    let mut dialer = detached_dialer(key(SERVER), &log).await;
    let mailbox = denied_mailbox().await;
    dialer.spray = dialer.spray.map(|spray| spray.with_mailbox(mailbox));
    tokio::time::timeout(Duration::from_secs(5), dialer.ready())
        .await
        .expect("a denial makes the dial ready");
    assert!(dialer.denial.is_set(), "the wake reads the denial");
    let deadline = tokio::time::Instant::now() + WINDOW;
    assert!(dialer.dial(deadline).await.is_err());
    assert!(dialer.denied());
    assert_eq!(trace_count(&log, "route"), 0);
    assert_eq!(trace_count(&log, "candidate"), 0);
}

#[tokio::test]
async fn a_dial_adopts_the_mailboxed_session_before_any_search_on_the_native_route() {
    let peer = key(SERVER);
    let log = RoleEventLog::new();
    let mut dialer = detached_dialer(peer, &log).await;
    let (server_side_session, mailbox) = mailboxed_session().await;
    // The accepting side of the hit pair: its peer is the Client, and it stays alive so the hit
    // path stays up while the dial polls the mailbox.
    assert_eq!(
        server_side_session.peer_id(),
        PeerKey::from_iroh(key(CLIENT))
    );
    dialer.spray = dialer.spray.map(|spray| spray.with_mailbox(mailbox));
    // The attempt has 300 ms of its budget left: a search would certainly end typed with no
    // answer (no candidates, the detached resources, no punch and no relay), so a returned
    // session can only be the mailbox adoption — and no search step is entered at all.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    let link = dialer
        .dial(deadline)
        .await
        .expect("the mailboxed session is the answer of the attempt");
    // The adopted session is the DIAL-side hit session the sink delivered, and its peer is the
    // Server the dialer addresses (the server-side session stays bound above so the hit path
    // stays alive while the dial polls the mailbox).
    assert_eq!(link.peer_id(), PeerKey::from_iroh(key(SERVER)));
    assert_eq!(
        trace_count(&log, "resolve-entry"),
        0,
        "no search was entered"
    );
    // The adoption is the native route, said once.
    let routes = trace_lines(&log, "route");
    assert_eq!(routes.len(), 1, "{routes:?}");
    assert!(routes[0].contains("path=native"), "{}", routes[0]);
    // No search ran and no resume was involved.
    assert!(dialer.candidates.is_empty());
    assert!(dialer.resume.is_none());
    assert_eq!(
        trace_count(&log, "resume"),
        0,
        "an adoption prints no resume"
    );
}

#[tokio::test]
async fn a_loss_of_the_path_keeps_the_resume_and_a_dial_over_it_reports_ok_once() {
    let peer = key(SERVER);
    let log = RoleEventLog::new();
    let mut dialer = detached_dialer(peer, &log).await;
    let (mut dialed, accepted) = resumable_pair().await;
    // The echo finishes before the loss is declared: no serving task is left behind.
    dialed.echo_bi_for_tests(&accepted, &[7_u8; 4096]).await;
    // The resume handles are read before the loss, from the live sessions.
    let old_resume = dialed
        .hit_resume()
        .expect("the client side keeps its resume");
    let server_kept = accepted
        .hit_resume()
        .expect("the server side keeps its resume");
    // The path is declared lost (the test-only seam on `Session`): the owner's `lost` runs
    // against a live session, keeps the handle for the next dial and prints nothing.
    dialed.declare_custom_path_lost_for_tests();
    dialer.lost(&dialed).await;
    assert!(dialer.resume.is_some(), "a lost path keeps its resume");
    assert_eq!(trace_count(&log, "resume"), 0, "no line without a skip");
    // Both old sessions end, so each kept socket serves the resumed endpoint alone.
    drop(dialed);
    drop(accepted);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let (dialed2, accepted2) = tokio::join!(
        dialer.dial(deadline),
        server_kept.open(Direction::Accept, WINDOW),
    );
    let link = dialed2.expect("the kept socket is the answer of the attempt");
    let server_session = accepted2.expect("the accept side took the resumed handshake");
    assert_eq!(link.peer_id(), PeerKey::from_iroh(peer));
    assert_eq!(server_session.peer_id(), PeerKey::from_iroh(key(CLIENT)));
    // Same socket and same owner: the resumed session kept the mapping and the handover.
    let new_resume = link
        .hit_resume()
        .expect("the resumed session keeps its resume");
    assert!(
        Arc::ptr_eq(&old_resume.socket, &new_resume.socket),
        "the resumed session kept the kept socket"
    );
    assert!(
        Arc::ptr_eq(&old_resume.handover, &new_resume.handover),
        "the resumed session kept the same handover owner"
    );
    // One resume dial was started, one line said ok, and the route is native, said once.
    assert_eq!(trace_count(&log, "resume-open"), 1);
    let lines = trace_lines(&log, "resume");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("shaar: native resume outcome=ok elapsed_ms="),
        "{}",
        lines[0]
    );
    let routes = trace_lines(&log, "route");
    assert_eq!(routes.len(), 1, "{routes:?}");
    assert!(routes[0].contains("path=native"), "{}", routes[0]);
    // The kept dial is the whole attempt: no search was entered and no candidate was started.
    assert_eq!(trace_count(&log, "resolve-entry"), 0);
    assert_eq!(trace_count(&log, "candidate"), 0);
    assert!(dialer.candidates.is_empty() && dialer.failed.is_empty());
    assert!(dialer.resume.is_none(), "the kept handle is consumed");
    // The resumed session carries a real echo again.
    link.echo_bi_for_tests(&server_session, &[9_u8; 4096]).await;
}

#[tokio::test]
async fn a_resume_that_nobody_answers_reports_deadline_and_the_search_begins_in_order() {
    let peer = key(SERVER);
    let log = RoleEventLog::new();
    let mut dialer = detached_dialer(peer, &log).await;
    // A real silent loopback candidate: the search that follows the failed resume is observed by
    // this candidate being attempted and recorded as failed.
    let blackhole = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("blackhole binds");
    let blackhole_address = blackhole.local_addr().expect("blackhole address");
    dialer.candidates = vec![blackhole_address];
    let (kept, _silent) = kept_resume_pair().await;
    let socket = kept.socket.clone();
    dialer.resume = Some((kept, std::time::Instant::now()));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    // Wrapped in the caller's deadline with no slack. The search that follows the failed resume
    // may run to that deadline (the owner then cancels the dial), so how the attempt as a whole
    // ends is not asserted; what is asserted is that the resume ended by its own window, with
    // its own line, before the cutoff (the trace stamp below), and the order of the events.
    let _ = tokio::time::timeout_at(deadline, dialer.dial(deadline)).await;
    // The order is the resume dial, then the resume line, then the search entry, then the
    // candidate connect — and the resume line was emitted inside the attempt: its stamp is
    // strictly before the caller's deadline.
    let kinds = trace_kinds(&log);
    assert_eq!(
        kinds,
        vec!["resume-open", "resume", "resolve-entry", "candidate"]
    );
    let (resume_marker, resume_at) = {
        let trace = first_trace(&log, "resume").expect("the resume line was traced");
        (trace.kind, trace.at)
    };
    assert_eq!(resume_marker, "resume");
    assert!(
        resume_at < deadline,
        "the resume line was emitted before the attempt deadline"
    );
    let lines = trace_lines(&log, "resume");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("shaar: native resume outcome=failed:deadline elapsed_ms="),
        "{}",
        lines[0]
    );
    // The silent candidate was attempted and recorded as failed.
    assert_eq!(dialer.failed, vec![blackhole_address]);
    assert!(dialer.candidates.is_empty());
    assert_eq!(
        Arc::strong_count(&socket),
        1,
        "the failed resume released the socket"
    );
    assert!(dialer.resume.is_none());
}

#[tokio::test]
async fn a_peer_close_after_a_kept_resume_reports_not_resumable_once() {
    let peer = key(SERVER);
    let log = RoleEventLog::new();
    let mut dialer = detached_dialer(peer, &log).await;
    let (mut dialed, accepted) = resumable_pair().await;
    dialed.echo_bi_for_tests(&accepted, &[3_u8; 1024]).await;
    // The peer requests an application close while its hit endpoint and socket are still
    // attached, so the close frame really travels (a `Drop` detaches the socket first).
    accepted.request_peer_close_for_tests();
    tokio::time::timeout(Duration::from_secs(10), dialed.closed())
        .await
        .expect("the peer close is observed");
    assert_eq!(dialed.loss_token(), "peer-closed");
    // The close is no path loss: the declared-loss seam makes the observation of `lost`
    // deterministic, and what was kept is dropped with the skip line naming it.
    dialed.declare_custom_path_lost_for_tests();
    dialer.lost(&dialed).await;
    assert!(dialer.resume.is_none(), "a peer close keeps nothing");
    assert_eq!(
        trace_lines(&log, "resume"),
        vec!["shaar: native resume outcome=failed:not-resumable elapsed_ms=0".to_owned()],
    );
}

#[tokio::test]
async fn a_loss_of_a_hit_session_without_a_handle_reports_not_kept() {
    let peer = key(SERVER);
    let log = RoleEventLog::new();
    let mut dialer = detached_dialer(peer, &log).await;
    let (mut dialed, _accepted) = hit_pair_without_handle().await;
    assert!(dialed.hit_resume().is_none(), "no handover was set");
    // The custom path is declared lost, so `lost` observes a path loss deterministically on the
    // live session; no peer close is needed for this outcome.
    dialed.declare_custom_path_lost_for_tests();
    dialer.lost(&dialed).await;
    assert!(dialer.resume.is_none());
    assert_eq!(
        trace_lines(&log, "resume"),
        vec!["shaar: native resume outcome=failed:not-kept elapsed_ms=0".to_owned()],
    );
}

#[tokio::test]
async fn a_loss_of_a_link_that_is_no_hit_session_prints_nothing() {
    let mut dialer = detached_dialer(key(SERVER), &RoleEventLog::new()).await;
    let (session, server_session, plain_server) = non_hit_session(&dialer.endpoint).await;
    // A session no hit made knows no silence of a hit path and keeps no handle.
    assert!(
        session.hit_silence().is_none(),
        "a session that no hit made knows no hit silence"
    );
    // Terminal loss by the peer's application close, with the peer's endpoint still alive so the
    // close frame really travelled: deterministic, no timing weakened.
    drop(server_session);
    tokio::time::timeout(Duration::from_secs(10), session.closed())
        .await
        .expect("the peer close is observed");
    assert_eq!(session.loss_token(), "peer-closed");
    dialer.lost(&session).await;
    assert!(dialer.resume.is_none());
    assert!(
        dialer
            .events
            .as_ref()
            .map(RoleEventLog::trace_snapshot)
            .unwrap_or_default()
            .is_empty(),
        "a link that is no hit session prints nothing"
    );
    drop(plain_server);
}

#[test]
fn the_resume_line_grammar_is_exact_for_ok_and_every_failure_token() {
    assert_eq!(
        native_resume_line(Ok(()), 412),
        "shaar: native resume outcome=ok elapsed_ms=412"
    );
    for token in [
        "deadline",
        "no-time",
        "not-kept",
        "not-resumable",
        "cancelled",
        "access-denied",
        "closed",
    ] {
        assert_eq!(
            native_resume_line(Err(token), 3_001),
            format!("shaar: native resume outcome=failed:{token} elapsed_ms=3001")
        );
    }
}
