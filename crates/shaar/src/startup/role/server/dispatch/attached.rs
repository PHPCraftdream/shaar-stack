//! The attach seam of the live composed Server (MES-1a): the attach-count
//! gate the joined close awaits, the stack the role accessor hands out, and
//! the bounded wait of the close path. No consumer exists yet: the attached
//! Client role (MES-1b) is the first one, and the in-crate tests drive the
//! seam meanwhile.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{Semaphore, watch};

use crate::network::observe::SinkHandle;
use crate::network::{ForwardError, NativeDial, SignaledEndpoint, YggDial};
use crate::path::StandbyError;
use crate::startup::resources::SharedResources;
use crate::startup::role::client::route_link::Refreshes;
use crate::startup::role::server::ServerParts;
use crate::startup::role::server_close::{ATTACHED_ATTACH_BOUND, DeskHandle};

/// The immutable shared state of one attach gate: an atomic live count and
/// the watch that publishes every change, so the close waiter wakes on each
/// attach and release without polling. No lock is taken.
struct GateInner {
    count: AtomicUsize,
    sender: watch::Sender<usize>,
}

/// The attach-count gate of a live composed Server (MES-1a): every attached
/// role holds one [`AttachGuard`] taken through [`AttachGate::attach`], and
/// the Server's joined close waits, bounded, for the count to reach zero
/// before the live owners are restored and the shared resources shut down.
/// No lock is ever held across an await: the count is an atomic, the wake is
/// a watch.
#[derive(Clone)]
pub(crate) struct AttachGate {
    inner: Arc<GateInner>,
}

impl AttachGate {
    /// One gate at count zero, created together with the live Server parts.
    pub(in crate::startup) fn new() -> Self {
        let (sender, _) = watch::channel(0);
        Self {
            inner: Arc::new(GateInner {
                count: AtomicUsize::new(0),
                sender,
            }),
        }
    }

    /// Takes one owning guard: the live count rises at once and the change is
    /// published. The guard is not `Clone` — a second stake calls `attach`
    /// again — and an early release (also when a spawn fails before the role
    /// ever runs) drops the count back.
    pub(crate) fn attach(&self) -> AttachGuard {
        self.inner.count.fetch_add(1, Ordering::AcqRel);
        self.inner
            .sender
            .send_replace(self.inner.count.load(Ordering::Acquire));
        AttachGuard {
            gate: Arc::clone(&self.inner),
        }
    }

    /// The live number of held guards.
    pub(crate) fn count(&self) -> usize {
        self.inner.count.load(Ordering::Acquire)
    }

    /// Waits until the count reaches zero or `bound` expires: `true` when the
    /// count is zero, `false` on expiry. Every decrement publishes through
    /// the watch, which orders it against this waiter; the atomic is
    /// re-checked after every wake and once more after the bound, so a
    /// concurrent release is never misread as an expiry. No lock is held.
    pub(in crate::startup::role) async fn wait_zero_bounded(&self, bound: Duration) -> bool {
        let mut receiver = self.inner.sender.subscribe();
        let observed_zero = tokio::time::timeout(bound, async {
            loop {
                if self.count() == 0 {
                    return true;
                }
                // Unreachable while the caller holds a gate clone: the sender
                // lives in the borrowed gate. A broken invariant degrades to
                // the bounded-expiry answer instead of spinning or hanging.
                if receiver.changed().await.is_err() {
                    return false;
                }
            }
        })
        .await
        .unwrap_or(false);
        if observed_zero {
            return true;
        }
        // The bound expired while a concurrent release may have landed.
        self.count() == 0
    }
}

/// One attached role's stake in the live Server (MES-1a): owning, `Send`,
/// never cloned — a second stake calls [`AttachGate::attach`] again. Dropping
/// the guard releases the stake, also when a spawn failed before the role ran.
pub(crate) struct AttachGuard {
    gate: Arc<GateInner>,
}

// The guard crosses thread boundaries with the attached role future.
const _: () = {
    const fn assert_guard_traits<T: Send>() {}
    assert_guard_traits::<AttachGuard>();
};

impl Drop for AttachGuard {
    fn drop(&mut self) {
        self.gate.count.fetch_sub(1, Ordering::AcqRel);
        self.gate
            .sender
            .send_replace(self.gate.count.load(Ordering::Acquire));
    }
}

/// The live Server's attach seam (MES-1a): the attach gate, a native dial
/// handle that shares the Server's endpoint socket and its ONE admission
/// pool without taking the endpoint, and a clone of the retained composition
/// handle. The dial handle's close contract matches [`NativeDial`]'s
/// documentation: the Server's close does not depend on remaining clones.
#[derive(Clone)]
pub(crate) struct AttachedStack {
    pub(crate) gate: AttachGate,
    pub(crate) dial: NativeDial,
    pub(crate) resources: SharedResources,
    /// Where the operator lines of the attached roles go; set by the Server's owner.
    pub(crate) sink: Option<SinkHandle>,
    /// The punch desk the lanes claim their links on; `None` for a relay-pinned or
    /// bridgeless composition, whose lanes dial natively only.
    pub(in crate::startup) desk: Option<DeskHandle>,
    /// The dial side of the Server's Yggdrasil payload endpoint, the standby of the lanes;
    /// `None` without one (`fallback: signal`).
    pub(crate) standby: Option<YggDial>,
    /// The turn that the record lookups of the lanes take; set by the Server's owner to the
    /// one of its own lookups.
    pub(crate) turn: Arc<Semaphore>,
    /// The rest between the refresh walks of the lanes that share this stack.
    pub(crate) refreshes: Arc<Refreshes>,
    pub(crate) policy: crate::path::PolicyConfig,
    /// The live admission table, used to gate autonomous retries for this peer.
    pub(crate) allowlist: crate::network::Allowlist,
}

/// Maps a spent owner's outcome to the answer of an open; `None` is a closed lane.
pub(in crate::startup) fn owner_error(spent: StandbyError) -> Option<ForwardError> {
    match spent {
        StandbyError::Exhausted | StandbyError::Unavailable => Some(ForwardError::PathUnavailable),
        StandbyError::Denied => Some(ForwardError::AccessDenied),
        StandbyError::Closed => None,
    }
}

/// Builds the stack from the live parts; `None` without a live endpoint.
pub(in crate::startup::role) fn stack_of(
    parts: &ServerParts,
    allowlist: &crate::network::Allowlist,
) -> Option<AttachedStack> {
    parts
        .endpoint
        .as_ref()
        .map(SignaledEndpoint::native_dial)
        .map(|dial| AttachedStack {
            gate: parts.attach.clone(),
            dial,
            resources: parts.resources.clone(),
            sink: None,
            desk: parts.desk.clone(),
            standby: parts
                .payload
                .as_ref()
                .map(|(endpoint, _)| endpoint.dial_handle()),
            turn: Arc::new(Semaphore::new(1)),
            refreshes: Arc::default(),
            policy: parts.policy,
            allowlist: allowlist.clone(),
        })
}

/// The test-only attach-gate bound (MES-1a): the expiry test runs the same
/// close wait at one second, clamped by the declared production bound, so it
/// proves the bound is honored without waiting out the two seconds; the margin
/// also keeps an ordinary close (the lane stops first) from expiring on a
/// loaded runner.
#[cfg(test)]
const ATTACHED_TEST_BOUND: Duration = Duration::from_millis(1000);

/// The gate bound the joined close awaits with (MES-1a): the production
/// value is the constant declared beside the close's other bounds; the test
/// override above runs the same wait at one second.
pub(in crate::startup::role) fn attach_bound() -> Duration {
    #[cfg(test)]
    let bound = ATTACHED_TEST_BOUND.min(ATTACHED_ATTACH_BOUND);
    #[cfg(not(test))]
    let bound = ATTACHED_ATTACH_BOUND;
    bound
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;
    use std::task::Poll;
    use std::time::Duration;

    use shaar_ygg::{YggConfig, YggError, YggTransport};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::sync::oneshot;

    use super::AttachGate;
    use crate::config::{ServerConfig, ServerOverrides};
    use crate::identity::{Identity, PeerKey};
    use crate::network::{Allowlist, Limits, NetworkError, ServiceStream};
    use crate::startup::StartupError;
    use crate::startup::role::{RoleOptions, ServerRole, StreamHandler};

    /// The MES-1a seed cohort: the byte 0x15 is used by no other identity or
    /// transit seed in this test binary, and every derived seed starts with
    /// it, so all of them stay pairwise distinct from the uniform
    /// `[byte; 32]` seeds of the other suites.
    const COHORT: u8 = 0x15;

    /// Generous real-clock bounds: a healthy start, stop and joined close
    /// joins far inside them; the bounds only turn a hang into a loud
    /// failure, they are never an oracle.
    const START_BUDGET: Duration = Duration::from_secs(60);
    const RUN_BUDGET: Duration = Duration::from_secs(60);
    const CLOSE_BUDGET: Duration = Duration::from_secs(60);
    const WAIT_BOUND: Duration = Duration::from_secs(60);
    const WAIT: Duration = Duration::from_secs(20);
    const REPLY: &[u8] = b"attach-dial-reply";

    fn attach_seed(tag: u8) -> [u8; 32] {
        let mut seed = [COHORT; 32];
        seed[31] = tag;
        seed
    }

    /// One allowed key that is NOT the role's own: the preflight refuses an application peer
    /// equal to the local identity.
    fn allow_of(tag: u8) -> Allowlist {
        let identity = Identity::from_seed(attach_seed(tag));
        Allowlist::new(&[PeerKey::of(&identity)]).expect("the allowlist builds")
    }

    fn silent_udp_bootstrap() -> (std::net::UdpSocket, SocketAddr) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("the silent bootstrap binds");
        let address = socket.local_addr().expect("the bootstrap address");
        (socket, address)
    }

    fn reserved_udp_bind() -> SocketAddrV4 {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("the mainline bind reserves");
        let address = socket.local_addr().expect("the mainline bind address");
        drop(socket);
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port())
    }

    fn reserved_tcp_bind() -> SocketAddr {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("the signaling bind reserves");
        listener.local_addr().expect("the signaling bind address")
    }

    fn loopback_of(address: SocketAddr) -> SocketAddr {
        if address.ip().is_unspecified() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
        } else {
            address
        }
    }

    /// One loopback Yggdrasil transit listener of its own seed (the composed
    /// fixtures' pattern: reserve the port, then start; a bind collision on
    /// the just-reserved port is retried).
    async fn transit_listener(seed: [u8; 32]) -> (YggTransport, u16) {
        for _ in 0..50 {
            let reservation = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("the transit port reservation binds");
            let port = reservation.local_addr().expect("the reserved port").port();
            drop(reservation);
            let config = YggConfig {
                seed,
                listen: vec![format!("tcp://127.0.0.1:{port}")],
                peers: Vec::new(),
                allowed_public_keys: Vec::new(),
                group_password: None,
            };
            match YggTransport::start(config).await {
                Ok(transit) => return (transit, port),
                Err(YggError::Start { .. }) => {}
                Err(error) => panic!("the loopback Ygg listener failed: {error}"),
            }
        }
        panic!("could not bind the loopback Ygg listener");
    }

    /// The fixture server config (ktav): fallback `signal`, so no Yggdrasil
    /// payload binds; a silent loopback Mainline bootstrap; the signaling
    /// section keeps only its bind; the fixed target is never reached when a
    /// handler is installed.
    fn role_config(
        mainline_bind: SocketAddrV4,
        bootstrap: SocketAddr,
        signaling_bind: SocketAddr,
        transit_port: u16,
    ) -> ServerConfig {
        let text = format!(
            "target: 127.0.0.1:9\n\
             publish_address: off\nfallback: signal\nnetwork: {{\n    mainline: {{\n        \
             bind: {mainline_bind}\n        bootstrap: [\n            {bootstrap}\n        ]\n    \
             }}\n    signaling: {{\n        bind: {signaling_bind}\n    }}\n    ygg: {{\n        \
             peers: [\n            tcp://127.0.0.1:{transit_port}\n        ]\n    }}\n}}\n",
        );
        ServerConfig::from_text(&text, &ServerOverrides::default())
            .expect("the fixture server role config parses")
    }

    /// Starts one live composed Server role (harness): the full composition
    /// through `ServerRole::start`, into the Live phase. Returns the role,
    /// its config (the bind-release oracle), its transit and the bootstrap
    /// socket (both kept alive for the test).
    async fn start_live_role(
        identity_tag: u8,
        transit_tag: u8,
        allow: Allowlist,
        handler: Option<StreamHandler>,
    ) -> (ServerRole, ServerConfig, YggTransport, std::net::UdpSocket) {
        let (bootstrap, bootstrap_address) = silent_udp_bootstrap();
        let (transit, transit_port) = transit_listener(attach_seed(transit_tag)).await;
        let config = role_config(
            reserved_udp_bind(),
            bootstrap_address,
            reserved_tcp_bind(),
            transit_port,
        );
        let identity = Identity::from_seed(attach_seed(identity_tag));
        let mut role = ServerRole::new(
            config.clone(),
            &identity,
            allow,
            Limits::new(4).expect("fixture limits"),
            RoleOptions::default(),
        )
        .expect("the composed server role builds");
        if let Some(handler) = handler {
            role = role.with_handler(handler);
        }
        tokio::time::timeout(START_BUDGET, role.start())
            .await
            .expect("the composed server role starts within the budget")
            .expect("the composed server role admits and goes live");
        (role, config, transit, bootstrap)
    }

    /// The joined close released both retained binds: the Mainline UDP bind
    /// and the signaling TCP bind rebind as an outsider would.
    fn assert_binds_released(config: &ServerConfig) {
        let network = config
            .network()
            .expect("the role config retains network settings");
        let mainline = network
            .mainline()
            .expect("the mainline settings are present");
        std::net::UdpSocket::bind(mainline.bind()).expect("the close released the mainline bind");
        let signaling = network
            .signaling()
            .expect("the signaling settings are present");
        std::net::TcpListener::bind(signaling.bind())
            .expect("the close released the signaling bind");
    }

    /// Exactly one poll of the future: asserts it is still parked, with no
    /// sleep and no clock manipulation involved.
    async fn one_poll_parked<T>(
        mut waiter: std::pin::Pin<&mut impl std::future::Future<Output = T>>,
    ) {
        poll_fn(|cx| {
            assert!(
                matches!(waiter.as_mut().poll(cx), Poll::Pending),
                "the future must stay parked on this single poll"
            );
            Poll::Ready(())
        })
        .await;
    }

    // Gate unit oracles (MES-1a acceptance a): counts, drop decrements, the
    // exact zero wake, and the at-zero fast path.

    #[tokio::test]
    async fn the_gate_counts_attach_and_release_exactly() {
        let gate = AttachGate::new();
        assert_eq!(gate.count(), 0);
        let first = gate.attach();
        assert_eq!(gate.count(), 1);
        let second = gate.attach();
        assert_eq!(gate.count(), 2);
        drop(first);
        assert_eq!(gate.count(), 1);
        drop(second);
        assert_eq!(gate.count(), 0);
    }

    #[tokio::test]
    async fn a_zero_waiter_wakes_exactly_when_the_last_guard_drops() {
        let gate = AttachGate::new();
        let first = gate.attach();
        let second = gate.attach();
        let mut waiter = std::pin::pin!(gate.wait_zero_bounded(WAIT_BOUND));
        one_poll_parked(waiter.as_mut()).await;
        drop(first);
        // One poll after the first release: still parked at count one.
        one_poll_parked(waiter.as_mut()).await;
        assert_eq!(gate.count(), 1);
        drop(second);
        // The last release wakes the waiter on its own; no timer is needed.
        let woke = tokio::time::timeout(WAIT_BOUND, waiter.as_mut())
            .await
            .expect("the zero waiter wakes after the last guard drops");
        assert!(woke);
        assert_eq!(gate.count(), 0);
    }

    #[tokio::test]
    async fn a_waiter_started_at_zero_answers_on_the_first_poll() {
        let gate = AttachGate::new();
        let mut waiter = std::pin::pin!(gate.wait_zero_bounded(WAIT_BOUND));
        let woke = poll_fn(|cx| match waiter.as_mut().poll(cx) {
            Poll::Ready(answered) => Poll::Ready(answered),
            Poll::Pending => panic!("a waiter at count zero must answer on the first poll"),
        })
        .await;
        assert!(woke);
    }

    // Role-level close-order oracles (MES-1a acceptance b and c), on the real
    // clock: no paused clock and no sleep anywhere. The acceptance's
    // single-poll oracle proves the close has not completed while the guard
    // lives; the expiry case proves the bound itself with the injected
    // one-second test bound (`attach_bound`).

    #[tokio::test]
    async fn the_joined_close_waits_for_a_live_attach_guard_then_closes_cleanly() {
        let (mut role, config, transit, _bootstrap) =
            start_live_role(0x11, 0x12, allow_of(0x1f), None).await;
        let stack = role
            .attached_stack()
            .expect("the live role exposes the attach stack");
        assert_eq!(stack.gate.count(), 0);
        assert_eq!(
            stack.resources.ygg_phase(),
            role.shared_resources()
                .expect("the live role retains its composition handle")
                .ygg_phase()
        );
        let guard = stack.gate.attach();
        assert_eq!(stack.gate.count(), 1);

        {
            // Request the stop: the live loop ends while the parts stay owned.
            let (stop_tx, stop_rx) = oneshot::channel();
            let mut shutdown = std::pin::pin!(async move {
                let _ = stop_rx.await;
            });
            let _ = stop_tx.send(());
            let mut run = std::pin::pin!(role.run(&mut shutdown));
            let run_result = tokio::time::timeout(RUN_BUDGET, &mut run)
                .await
                .expect("the live loop ends on the stop signal within the budget");
            assert_eq!(run_result, Ok(()));
        }

        // With the guard live the joined close must not have completed: the
        // acceptance's single-poll oracle (one poll, no sleep; the ordered
        // close parks on its first bounded join, the attach gate follows).
        let mut close = std::pin::pin!(role.shutdown());
        one_poll_parked(close.as_mut()).await;
        assert_eq!(stack.gate.count(), 1);

        // Releasing the guard lets the SAME continuation finish, cleanly.
        drop(guard);
        let result = tokio::time::timeout(CLOSE_BUDGET, close.as_mut())
            .await
            .expect("the joined close completes within the budget after the guard drops");
        assert_eq!(result, Ok(()));
        assert_eq!(stack.gate.count(), 0);
        assert_binds_released(&config);
        tokio::time::timeout(CLOSE_BUDGET, transit.close())
            .await
            .expect("the transit closes within the budget")
            .expect("the transit closes cleanly");
    }

    #[tokio::test]
    async fn the_close_records_the_attached_error_when_a_guard_is_never_released() {
        let (mut role, config, transit, _bootstrap) =
            start_live_role(0x13, 0x14, allow_of(0x1e), None).await;
        let stack = role
            .attached_stack()
            .expect("the live role exposes the attach stack");
        let guard = stack.gate.attach();
        assert_eq!(stack.gate.count(), 1);

        {
            let (stop_tx, stop_rx) = oneshot::channel();
            let mut shutdown = std::pin::pin!(async move {
                let _ = stop_rx.await;
            });
            let _ = stop_tx.send(());
            let mut run = std::pin::pin!(role.run(&mut shutdown));
            let run_result = tokio::time::timeout(RUN_BUDGET, &mut run)
                .await
                .expect("the live loop ends on the stop signal within the budget");
            assert_eq!(run_result, Ok(()));
        }

        // The guard is never released: the injected one-second test bound expires
        // (`attach_bound`), the typed `attached` close error is recorded, and
        // the close still PROCEEDS to terminal cleanup instead of hanging.
        let result = tokio::time::timeout(CLOSE_BUDGET, role.shutdown())
            .await
            .expect("the joined close never hangs past its bounds");
        assert_eq!(result, Err(StartupError::Close { stage: "attached" }));
        drop(guard);
        assert_binds_released(&config);
        tokio::time::timeout(CLOSE_BUDGET, transit.close())
            .await
            .expect("the transit closes within the budget")
            .expect("the transit closes cleanly");
    }

    // The dial-handle oracle (MES-1a acceptance d), on the real clock: the
    // handle of a live Server A dials a second live composed Server B, B's
    // handler answers, and after A's joined close the same handle answers the
    // typed closed error instead of panicking. No guard is taken, so the
    // close path with gate count zero is exercised unchanged.

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_native_dial_handle_dials_a_second_composed_server_and_the_stream_opens() {
        let identity_a = Identity::from_seed(attach_seed(0x21));
        let identity_b = Identity::from_seed(attach_seed(0x23));
        let key_a = PeerKey::of(&identity_a);
        let key_b = PeerKey::of(&identity_b);
        // A allows B as its client; B allows A and answers every admitted
        // stream with one fixed reply.
        let handler: StreamHandler = Arc::new(move |_peer, mut stream: ServiceStream| {
            Box::pin(async move {
                let mut request = Vec::new();
                let _ = tokio::time::timeout(WAIT, stream.read_to_end(&mut request)).await;
                let _ = stream.write_all(REPLY).await;
                let _ = tokio::time::timeout(WAIT, stream.shutdown()).await;
            })
        });
        let (mut role_a, config_a, transit_a, _bootstrap_a) = start_live_role(
            0x21,
            0x22,
            Allowlist::new(&[key_b]).expect("A allows B"),
            None,
        )
        .await;
        let (mut role_b, config_b, transit_b, _bootstrap_b) = start_live_role(
            0x23,
            0x24,
            Allowlist::new(&[key_a]).expect("B allows A"),
            Some(handler),
        )
        .await;
        let stack = role_a
            .attached_stack()
            .expect("the live dialer exposes the attach stack");
        assert_eq!(stack.gate.count(), 0, "no guard is taken in this case");
        let native_b = role_b
            .native_addr()
            .expect("the dialed server has a native address");
        let address_b = loopback_of(native_b);

        // B's live loop accepts while A dials and exchanges one stream. The
        // B dial-handle clone lives only for this block.
        {
            let dial_b = role_b
                .attached_stack()
                .expect("the dialed server exposes the attach stack")
                .dial;
            let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
            let mut run_b = std::pin::pin!(role_b.run(&mut shutdown_b));
            let exchange = async {
                let dial_started = std::time::Instant::now();
                let session =
                    match tokio::time::timeout(WAIT, stack.dial.dial(key_b, address_b)).await {
                        Ok(Ok(session)) => session,
                        // Failure-only, bounded diagnostic: elapsed, the dial
                        // target, and both peers' bound sockets. No output is
                        // produced on the success path; every oracle below stays
                        // unchanged.
                        Ok(Err(error)) => panic!(
                            "the dial handle opens the session to the live server: {error:?}; \
                          dialer={} dialed={} elapsed_ms={} dialer_bound={:?} dialed_bound={:?}",
                            stack.dial.local_addr(),
                            address_b,
                            dial_started.elapsed().as_millis(),
                            stack.dial.bound_sockets(),
                            dial_b.bound_sockets(),
                        ),
                        Err(_elapsed) => {
                            panic!("the dial resolves within the budget")
                        }
                    };
                let mut stream = tokio::time::timeout(WAIT, session.open_stream())
                    .await
                    .expect("the stream opens within the budget")
                    .expect("the stream opens");
                stream
                    .write_all(b"attach-dial")
                    .await
                    .expect("the request is written");
                stream.shutdown().await.expect("the request is finished");
                let mut reply = Vec::new();
                stream
                    .read_to_end(&mut reply)
                    .await
                    .expect("the reply is read");
                reply
            };
            let reply = tokio::select! {
                result = &mut run_b => panic!("the dialed server ended early: {result:?}"),
                reply = exchange => reply,
            };
            assert_eq!(reply, REPLY);
        }

        // A closes first, with the stack in hand and no guard taken: the
        // close is clean, and a later dial through the same handle answers
        // the typed closed error instead of panicking.
        let closed_a = tokio::time::timeout(CLOSE_BUDGET, role_a.shutdown())
            .await
            .expect("the dialer's joined close completes within the budget");
        assert_eq!(closed_a, Ok(()));
        assert_binds_released(&config_a);
        let refused = match tokio::time::timeout(WAIT, stack.dial.dial(key_b, address_b)).await {
            Ok(Ok(_session)) => panic!("a dial after the server close must not succeed"),
            Ok(Err(error)) => error,
            Err(_elapsed) => panic!("the post-close dial did not resolve within the budget"),
        };
        assert!(
            matches!(refused, NetworkError::Closed),
            "the post-close dial answers Closed: {refused:?}"
        );

        // The dialed server still closes cleanly.
        let closed_b = tokio::time::timeout(CLOSE_BUDGET, role_b.shutdown())
            .await
            .expect("the dialed server's joined close completes within the budget");
        assert_eq!(closed_b, Ok(()));
        assert_binds_released(&config_b);
        tokio::time::timeout(CLOSE_BUDGET, transit_a.close())
            .await
            .expect("transit A closes within the budget")
            .expect("transit A closes cleanly");
        tokio::time::timeout(CLOSE_BUDGET, transit_b.close())
            .await
            .expect("transit B closes within the budget")
            .expect("transit B closes cleanly");
    }

    // Included, not `#[path]`: a path inside this inline module resolves through
    // the absent `attached/tests/` directory, which a Linux open refuses.
    mod attached_role_cases {
        include!("tests/attached_role_cases.rs");
    }
}
