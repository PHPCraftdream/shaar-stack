use futures::io::{AsyncReadExt, AsyncWriteExt};
use hickory_resolver::{
    net::runtime::iocompat::AsyncIoTokioAsStd,
    proto::{
        op::{Message, ResponseCode},
        rr::{RData, Record, rdata::A},
    },
};
use std::{
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub(crate) async fn bounded<T>(future: impl Future<Output = T>, marker: &'static str) -> T {
    match tokio::time::timeout(Duration::from_secs(15), future).await {
        Ok(value) => value,
        Err(_) => panic!("{marker}"),
    }
}

pub(crate) fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

pub(crate) struct Server {
    pub(crate) udp: UdpSocket,
    pub(crate) tcp: TcpListener,
    pub(crate) address: SocketAddr,
}

impl Server {
    pub(crate) async fn new() -> Self {
        Self::bind(loopback())
            .await
            .expect("owned DNS socket pair allocation")
    }

    pub(crate) async fn bind(local: SocketAddr) -> io::Result<Self> {
        socket_pair(local, UdpSocket::bind).await
    }

    /// cancel-safe: yes — receives one complete datagram without partial-read state.
    pub(crate) async fn question(&self) -> (Message, SocketAddr) {
        let mut buffer = [0; 4096];
        let (size, source) = self.udp.recv_from(&mut buffer).await.unwrap();
        (Message::from_vec(&buffer[..size]).unwrap(), source)
    }

    pub(crate) async fn answer(&self, data: RData) -> SocketAddr {
        let (query, source) = self.question().await;
        let response = response(&query, Some(data), ResponseCode::NoError);
        self.udp
            .send_to(&response.to_vec().unwrap(), source)
            .await
            .unwrap();
        source
    }

    pub(crate) fn quiet(&self) {
        let mut buffer = [0; 4096];
        assert_eq!(
            self.udp.try_recv_from(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "UNEXPECTED_DNS_IO"
        );
    }
}

const PAIR_ATTEMPTS: usize = 16;
/// Ports the TCP-first fallback offers before it gives up.
const TCP_FIRST_PORTS: usize = 4 * PAIR_ATTEMPTS;

/// cancel-safe: yes — each attempt owns both sockets until the complete pair is returned.
async fn socket_pair<F: Future<Output = io::Result<UdpSocket>>>(
    local: SocketAddr,
    bind_udp: impl FnMut(SocketAddr) -> F,
) -> io::Result<Server> {
    socket_pair_with_diagnostic(
        local,
        TcpListener::bind,
        bind_udp,
        |stage, address, error| {
            eprintln!(
                "owned DNS {stage} bind failed at {address}: {error} (kind: {:?}, raw_os_error: {:?})",
                error.kind(),
                error.raw_os_error()
            );
        },
    )
    .await
}

async fn socket_pair_with_diagnostic<FT, FU>(
    local: SocketAddr,
    mut bind_tcp: impl FnMut(SocketAddr) -> FT,
    mut bind_udp: impl FnMut(SocketAddr) -> FU,
    mut diagnostic: impl FnMut(&str, SocketAddr, &io::Error),
) -> io::Result<Server>
where
    FT: Future<Output = io::Result<TcpListener>>,
    FU: Future<Output = io::Result<UdpSocket>>,
{
    let mut last_retry_error = None;
    for _ in 0..PAIR_ATTEMPTS {
        let udp = match bind_udp(local).await {
            Ok(udp) => udp,
            Err(error) => {
                diagnostic("UDP", local, &error);
                if error.kind() == io::ErrorKind::AddrInUse {
                    last_retry_error = Some(error);
                    continue;
                }
                return Err(error);
            }
        };
        let address = udp.local_addr()?;
        // Retain the UDP reservation while binding the same TCP port.
        match bind_tcp(address).await {
            Ok(tcp) => return Ok(Server { udp, tcp, address }),
            Err(error) => {
                diagnostic("TCP", address, &error);
                // A UDP-selected ephemeral port may be unavailable for TCP on Windows.
                let excluded =
                    cfg!(windows) && local.port() == 0 && error.raw_os_error() == Some(10013);
                if error.kind() == io::ErrorKind::AddrInUse || excluded {
                    // Sequential UDP ports can stay inside a TCP-excluded block for longer than the
                    // retry bound; the TCP allocator skips such blocks, so let it choose the port.
                    if excluded
                        && let Some(server) =
                            tcp_first(local, &mut bind_tcp, &mut bind_udp, &mut diagnostic).await
                    {
                        return Ok(server);
                    }
                    last_retry_error = Some(error);
                    continue;
                }
                return Err(error);
            }
        }
    }
    match last_retry_error {
        Some(error) if error.kind() != io::ErrorKind::AddrInUse => Err(error),
        _ => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "owned DNS socket pair allocation exhausted",
        )),
    }
}

/// cancel-safe: yes — the pair is returned only when both sockets are bound.
async fn tcp_first<FT, FU>(
    local: SocketAddr,
    mut bind_tcp: impl FnMut(SocketAddr) -> FT,
    mut bind_udp: impl FnMut(SocketAddr) -> FU,
    mut diagnostic: impl FnMut(&str, SocketAddr, &io::Error),
) -> Option<Server>
where
    FT: Future<Output = io::Result<TcpListener>>,
    FU: Future<Output = io::Result<UdpSocket>>,
{
    // A TCP-chosen port can still be unusable for UDP (an excluded block on Windows, or a port
    // taken by another socket). Keep each such listener alive so that the allocator offers
    // another port instead of the same one, and try more ports than a block is wide.
    let mut held = Vec::new();
    for _ in 0..TCP_FIRST_PORTS {
        let tcp = bind_tcp(local).await.ok()?;
        let address = tcp.local_addr().ok()?;
        match bind_udp(address).await {
            Ok(udp) => return Some(Server { udp, tcp, address }),
            Err(error) => {
                diagnostic("UDP", address, &error);
                held.push(tcp);
            }
        }
    }
    None
}

#[tokio::test]
async fn owned_dns_pair_diagnostics_identify_failed_stage_and_address_without_retrying_other_errors()
 {
    use std::cell::Cell;

    let raw_code = if cfg!(windows) { 10013 } else { 13 };
    let expected_kind = io::Error::from_raw_os_error(raw_code).kind();
    let tcp_raw_code = if cfg!(windows) { 10047 } else { raw_code };
    let tcp_expected_kind = io::Error::from_raw_os_error(tcp_raw_code).kind();

    let tcp_attempts = Cell::new(0);
    let attempted_tcp = Cell::new(None);
    let tcp_diagnostics = std::cell::RefCell::new(Vec::new());
    let tcp_result = socket_pair_with_diagnostic(
        loopback(),
        |address| {
            tcp_attempts.set(tcp_attempts.get() + 1);
            attempted_tcp.set(Some(address));
            std::future::ready(Err(io::Error::from_raw_os_error(tcp_raw_code)))
        },
        UdpSocket::bind,
        |stage, address, error| {
            tcp_diagnostics.borrow_mut().push((
                stage.to_owned(),
                address,
                error.kind(),
                error.raw_os_error(),
            ));
        },
    )
    .await;
    let tcp_error = tcp_result.err().unwrap();
    // Take ownership so no RefCell borrow is held across the next await.
    let tcp_diagnostic = tcp_diagnostics.into_inner();
    assert_eq!(tcp_diagnostic.len(), 1);
    assert_eq!(tcp_diagnostic[0].0, "TCP");
    assert_eq!(tcp_diagnostic[0].1, attempted_tcp.get().unwrap());
    assert_ne!(tcp_diagnostic[0].1.port(), 0);
    assert_eq!(tcp_diagnostic[0].2, tcp_expected_kind);
    assert_eq!(tcp_diagnostic[0].3, Some(tcp_raw_code));
    assert_eq!(tcp_error.kind(), tcp_expected_kind);
    assert_eq!(tcp_error.raw_os_error(), Some(tcp_raw_code));
    assert_eq!(
        tcp_attempts.get(),
        1,
        "PAIR_RETRIED_NON_COLLISION_TCP_ERROR"
    );

    let udp_attempts = Cell::new(0);
    let tcp_reached = Cell::new(0);
    let attempted_address = Cell::new(None);
    let udp_diagnostics = std::cell::RefCell::new(Vec::new());
    let result = socket_pair_with_diagnostic(
        loopback(),
        |_| {
            tcp_reached.set(tcp_reached.get() + 1);
            std::future::ready(Err(io::Error::other("TCP must not be reached")))
        },
        |address| {
            udp_attempts.set(udp_attempts.get() + 1);
            attempted_address.set(Some(address));
            std::future::ready(Err(io::Error::from_raw_os_error(raw_code)))
        },
        |stage, address, error| {
            udp_diagnostics.borrow_mut().push((
                stage.to_owned(),
                address,
                error.kind(),
                error.raw_os_error(),
            ));
        },
    )
    .await;
    let error = result.err().unwrap();
    let diagnostics = udp_diagnostics.borrow();
    let actual_address = attempted_address.get().unwrap();
    assert_eq!(
        udp_attempts.get(),
        1,
        "PAIR_RETRIED_NON_COLLISION_UDP_ERROR"
    );
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].0, "UDP");
    assert_eq!(diagnostics[0].1, actual_address);
    assert_eq!(actual_address, loopback());
    assert_eq!(
        tcp_reached.get(),
        0,
        "TCP_BIND_AFTER_FAILED_UDP_RESERVATION"
    );
    assert_eq!(diagnostics[0].2, expected_kind);
    assert_eq!(diagnostics[0].3, Some(raw_code));
    assert_eq!(error.kind(), expected_kind);
    assert_eq!(error.raw_os_error(), Some(raw_code));
}

/// Failure diagnostics of one test: entries are kept in memory and printed as one JSON object only
/// when the test panics, so a passing test prints nothing.
pub(crate) struct Trace {
    test: &'static str,
    started: std::time::Instant,
    entries: std::cell::RefCell<Vec<(u128, String, String)>>,
}

impl Trace {
    pub(crate) fn new(test: &'static str) -> Self {
        Self {
            test,
            started: std::time::Instant::now(),
            entries: std::cell::RefCell::default(),
        }
    }

    pub(crate) fn note(&self, label: &str, value: impl std::fmt::Debug) {
        self.entries.borrow_mut().push((
            self.started.elapsed().as_millis(),
            label.to_owned(),
            format!("{value:?}"),
        ));
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let thread = format!("{:?}", std::thread::current().id());
            eprintln!(
                "[failure diagnostics] {}",
                render_report(self.test, &thread, &self.entries.borrow())
            );
        }
    }
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render_report(test: &str, thread: &str, entries: &[(u128, String, String)]) -> String {
    let items: Vec<String> = entries
        .iter()
        .map(|(at, label, value)| {
            format!(
                "{{\"at_ms\":{at},\"label\":{},\"value\":{}}}",
                json_string(label),
                json_string(value)
            )
        })
        .collect();
    format!(
        "{{\"test\":{},\"thread\":{},\"entries\":[{}]}}",
        json_string(test),
        json_string(thread),
        items.join(",")
    )
}

#[test]
fn a_failure_report_is_one_json_object_with_times_labels_and_escaped_values() {
    let entry = (5, "bind".to_owned(), "Err(\"x\")".to_owned());
    assert_eq!(
        render_report("t", "ThreadId(3)", &[entry]),
        r#"{"test":"t","thread":"ThreadId(3)","entries":[{"at_ms":5,"label":"bind","value":"Err(\"x\")"}]}"#
    );
    assert_eq!(
        render_report("t", "x", &[]),
        r#"{"test":"t","thread":"x","entries":[]}"#
    );
}

/// The kind and the raw OS code of a bind result, for the failure report.
fn bind_outcome<T>(result: &io::Result<T>) -> String {
    match result {
        Ok(_) => "ok".to_owned(),
        Err(error) => format!("{:?}/{:?}", error.kind(), error.raw_os_error()),
    }
}

#[tokio::test]
async fn owned_dns_pair_allocator_retries_tcp_collision_while_retaining_udp() {
    use std::cell::Cell;
    let trace = Trace::new("owned_dns_pair_allocator_retries_tcp_collision_while_retaining_udp");
    let attempts = Cell::new(0);
    let collision = Cell::new(false);
    let server = socket_pair_with_diagnostic(
        loopback(),
        |address| {
            attempts.set(attempts.get() + 1);
            let (collision, trace, call) = (&collision, &trace, attempts.get());
            async move {
                trace.note("tcp-closure-call", (call, address));
                // The reservation is held for the fixed port of a UDP-first attempt; the TCP-first
                // escape after a refused port block (Windows) asks for port 0 and has none.
                if address.port() != 0 {
                    let probe = UdpSocket::bind(address).await;
                    trace.note("udp-probe", bind_outcome(&probe));
                    assert_eq!(
                        probe.err().map(|error| error.kind()),
                        Some(io::ErrorKind::AddrInUse),
                        "PAIR_UDP_RESERVATION_RELEASED_EARLY"
                    );
                }
                if !collision.get() && address.port() != 0 {
                    let first = TcpListener::bind(address).await;
                    trace.note("occupying-bind", bind_outcome(&first));
                    let occupied = match first {
                        Ok(occupied) => occupied,
                        // A TCP-excluded port block refuses the bind itself and stands in for the
                        // collision, so the retry path is still exercised on such a runner.
                        Err(error) if cfg!(windows) && error.raw_os_error() == Some(10013) => {
                            collision.set(true);
                            return Err(io::Error::from(io::ErrorKind::AddrInUse));
                        }
                        Err(error) => return Err(error),
                    };
                    collision.set(true);
                    let result = TcpListener::bind(address).await;
                    trace.note("second-bind", bind_outcome(&result));
                    assert_eq!(
                        result.as_ref().err().unwrap().kind(),
                        io::ErrorKind::AddrInUse
                    );
                    drop(occupied);
                    result
                } else {
                    let result = TcpListener::bind(address).await;
                    trace.note("plain-bind", bind_outcome(&result));
                    result
                }
            }
        },
        UdpSocket::bind,
        |_, _, _| {},
    )
    .await
    .unwrap();
    trace.note("pair", (attempts.get(), server.udp.local_addr()));
    assert!(collision.get(), "CONTROLLED_TCP_COLLISION_NOT_EXERCISED");
    assert!((2..=PAIR_ATTEMPTS + TCP_FIRST_PORTS).contains(&attempts.get()));
    assert_eq!(
        server.tcp.local_addr().unwrap(),
        server.udp.local_addr().unwrap()
    );
}

#[tokio::test]
async fn owned_dns_pair_selects_ephemeral_udp_port_before_tcp() {
    use std::cell::Cell;
    let trace = Trace::new("owned_dns_pair_selects_ephemeral_udp_port_before_tcp");
    let calls = Cell::new(0);
    let first_port = Cell::new(None);
    let server = socket_pair(loopback(), |address| {
        calls.set(calls.get() + 1);
        if first_port.get().is_none() {
            first_port.set(Some(address.port()));
        }
        trace.note("udp-request", (calls.get(), address));
        UdpSocket::bind(address)
    })
    .await;
    trace.note("result", bind_outcome(&server));
    let server = server.unwrap();
    // The UDP socket is asked for first and with port 0, so the OS chooses the port; a runner whose
    // TCP port block refuses it makes the allocator rebind UDP on the TCP-chosen port, one more call
    // per attempt.
    assert_eq!(first_port.get(), Some(0), "UDP_PORT_NOT_CHOSEN_FIRST");
    // One UDP call per attempt, plus one paired UDP bind per TCP-first fallback port.
    assert!((1..=2 * PAIR_ATTEMPTS + TCP_FIRST_PORTS).contains(&calls.get()));
    assert_ne!(server.address.port(), 0);
    assert_eq!(server.address, server.udp.local_addr().unwrap());
    assert_eq!(server.address, server.tcp.local_addr().unwrap());
}

#[tokio::test]
async fn owned_dns_pair_allocator_bounds_collisions_and_propagates_other_errors() {
    use std::cell::Cell;
    for kind in [io::ErrorKind::AddrInUse, io::ErrorKind::PermissionDenied] {
        let attempts = Cell::new(0);
        let result = socket_pair(loopback(), |_| {
            attempts.set(attempts.get() + 1);
            std::future::ready(Err(io::Error::new(kind, "allocator control failure")))
        })
        .await;
        let error = result.err().unwrap();
        assert_eq!(error.kind(), kind);
        if kind == io::ErrorKind::AddrInUse {
            assert_eq!(attempts.get(), PAIR_ATTEMPTS, "PAIR_RETRY_BOUND_CHANGED");
            assert_eq!(
                error.to_string(),
                "owned DNS socket pair allocation exhausted"
            );
        } else {
            assert_eq!(attempts.get(), 1, "PAIR_RETRIED_NON_COLLISION_ERROR");
            assert_eq!(error.to_string(), "allocator control failure");
        }
    }
    let occupied = UdpSocket::bind(loopback()).await.unwrap();
    let tcp_attempts = Cell::new(0);
    let result = socket_pair_with_diagnostic(
        occupied.local_addr().unwrap(),
        |_| {
            tcp_attempts.set(tcp_attempts.get() + 1);
            std::future::ready(Err(io::Error::other("unexpected TCP bind")))
        },
        UdpSocket::bind,
        |_, _, _| {},
    )
    .await;
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::AddrInUse);
    assert_eq!(
        tcp_attempts.get(),
        0,
        "TCP_BIND_AFTER_FAILED_UDP_RESERVATION"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn owned_dns_pair_retries_tcp_access_denied_on_udp_selected_ephemeral_port() {
    let trace =
        Trace::new("owned_dns_pair_retries_tcp_access_denied_on_udp_selected_ephemeral_port");
    let attempts = std::cell::Cell::new(0);
    let diagnostics = std::cell::RefCell::new(Vec::new());
    let server = socket_pair_with_diagnostic(
        loopback(),
        |address| {
            let (attempts, trace) = (&attempts, &trace);
            async move {
                attempts.set(attempts.get() + 1);
                trace.note("tcp-closure-call", (attempts.get(), address));
                if attempts.get() == 1 {
                    Err(io::Error::from_raw_os_error(10013))
                } else {
                    TcpListener::bind(address).await
                }
            }
        },
        UdpSocket::bind,
        |stage, address, error| {
            trace.note("bind-diagnostic", (stage, address, error.raw_os_error()));
            diagnostics
                .borrow_mut()
                .push((stage.to_owned(), address, error.raw_os_error()));
        },
    )
    .await
    .unwrap();
    let diagnostics = diagnostics.into_inner();
    // The retry reaches the TCP-first fallback, which offers up to `TCP_FIRST_PORTS` ports.
    assert!(
        (2..=PAIR_ATTEMPTS + TCP_FIRST_PORTS).contains(&attempts.get()),
        "TCP_BIND_COUNT attempts={} diagnostics={diagnostics:?}",
        attempts.get()
    );
    assert_eq!(diagnostics[0].0, "TCP");
    assert_ne!(diagnostics[0].1.port(), 0);
    assert_eq!(diagnostics[0].2, Some(10013));
    assert_eq!(
        server.tcp.local_addr().unwrap(),
        server.udp.local_addr().unwrap()
    );
}

#[cfg(windows)]
#[tokio::test]
async fn owned_dns_pair_bounds_tcp_access_denied_retries_and_preserves_os_error() {
    let attempts = std::cell::Cell::new(0);
    let result = socket_pair_with_diagnostic(
        loopback(),
        |_| {
            attempts.set(attempts.get() + 1);
            std::future::ready(Err(io::Error::from_raw_os_error(10013)))
        },
        UdpSocket::bind,
        |_, _, _| {},
    )
    .await;
    // Every attempt tries the UDP-chosen port and then the TCP-chosen fallback.
    assert_eq!(attempts.get(), 2 * PAIR_ATTEMPTS);
    let error = result.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.raw_os_error(), Some(10013));
}

#[cfg(windows)]
#[tokio::test]
async fn owned_dns_pair_escapes_a_tcp_excluded_port_block_by_letting_tcp_choose() {
    // Regression: upstream CI refused 16 sequential UDP-chosen ports (49720..=49735) with 10013 for TCP.
    let requested_tcp = std::cell::RefCell::new(Vec::new());
    let server = socket_pair_with_diagnostic(
        loopback(),
        |address| {
            requested_tcp.borrow_mut().push(address);
            let refused = address.port() != 0;
            async move {
                if refused {
                    Err(io::Error::from_raw_os_error(10013))
                } else {
                    TcpListener::bind(address).await
                }
            }
        },
        UdpSocket::bind,
        |_, _, _| {},
    )
    .await
    .unwrap();
    let requested_tcp = requested_tcp.into_inner();
    // The first fixed-port refusal must immediately hand port choice to the TCP allocator.
    let first_refusal = requested_tcp
        .iter()
        .position(|address| address.port() != 0)
        .unwrap();
    assert!(
        requested_tcp
            .get(first_refusal + 1)
            .is_some_and(|address| address.port() == 0),
        "TCP_FALLBACK_NOT_USED_AFTER_EXCLUDED_PORT requested={requested_tcp:?}"
    );
    assert_ne!(server.address.port(), 0);
    assert_eq!(server.address, server.tcp.local_addr().unwrap());
    assert_eq!(server.address, server.udp.local_addr().unwrap());
}

#[tokio::test]
async fn owned_dns_pair_fixed_tcp_access_denied_and_generic_permission_errors_are_terminal() {
    let udp = UdpSocket::bind(loopback()).await.unwrap();
    let address = udp.local_addr().unwrap();
    let mut reserved = Some(udp);
    let attempts = std::cell::Cell::new(0);
    let result = socket_pair_with_diagnostic(
        address,
        |_| {
            attempts.set(attempts.get() + 1);
            std::future::ready(Err(io::Error::from_raw_os_error(10013)))
        },
        |requested| {
            assert_eq!(requested, address);
            std::future::ready(
                reserved
                    .take()
                    .ok_or_else(|| io::Error::other("unexpected UDP retry")),
            )
        },
        |_, _, _| {},
    )
    .await;
    assert_eq!(attempts.get(), 1);
    assert_eq!(result.err().unwrap().raw_os_error(), Some(10013));

    attempts.set(0);
    let result = socket_pair_with_diagnostic(
        loopback(),
        |_| {
            attempts.set(attempts.get() + 1);
            std::future::ready(Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "not a port-specific OS error",
            )))
        },
        UdpSocket::bind,
        |_, _, _| {},
    )
    .await;
    assert_eq!(attempts.get(), 1);
    let error = result.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.raw_os_error(), None);
}

pub(crate) fn a() -> RData {
    RData::A(A(Ipv4Addr::LOCALHOST))
}

pub(crate) fn response(query: &Message, data: Option<RData>, code: ResponseCode) -> Message {
    let mut response = Message::response(query.metadata.id, query.metadata.op_code);
    response.metadata.recursion_desired = query.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.response_code = code;
    response.queries = query.queries.clone();
    if let Some(data) = data {
        response
            .answers
            .push(Record::from_rdata(query.queries[0].name.clone(), 60, data));
    }
    response
}

/// cancel-safe: NO — cancellation can consume a partial frame; the fixture drops the stream.
pub(crate) async fn tcp_question(stream: &mut AsyncIoTokioAsStd<TcpStream>) -> Message {
    let mut size = [0; 2];
    stream.read_exact(&mut size).await.unwrap();
    let mut body = vec![0; usize::from(u16::from_be_bytes(size))];
    stream.read_exact(&mut body).await.unwrap();
    Message::from_vec(&body).unwrap()
}

pub(crate) async fn tcp_answer(stream: &mut AsyncIoTokioAsStd<TcpStream>, response: Message) {
    let body = response.to_vec().unwrap();
    stream
        .write_all(&u16::try_from(body.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&body).await.unwrap();
    stream.flush().await.unwrap();
}
