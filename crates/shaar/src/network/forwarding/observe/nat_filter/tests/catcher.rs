//! The catcher cases: they live here so the parent tests module stays under its size cap.

use super::*;

/// The catcher's first probe, bounded: a catcher that never sends fails the test with its own
/// result instead of hanging it before any deadline starts.
async fn first_probe(
    phone: &UdpSocket,
    catcher: &mut JoinHandle<Result<(), String>>,
    buffer: &mut [u8],
) -> (usize, std::net::SocketAddr) {
    match tokio::time::timeout(Duration::from_secs(5), phone.recv_from(buffer)).await {
        Ok(received) => received.expect("the first probe"),
        Err(_) => {
            let ended = tokio::time::timeout(Duration::from_millis(200), &mut *catcher).await;
            panic!("no first probe within 5 s; the catcher: {ended:?}");
        }
    }
}

#[tokio::test]
async fn the_catcher_probes_until_it_catches_a_sweep_datagram_and_then_sends_c() {
    let (phone, target) = loopback_socket().await;
    let options = Catch {
        target,
        window: Duration::from_millis(900),
        every: Duration::from_millis(100),
    };
    let (mut lines, mut catcher) = spawn_catcher(options);

    let mut buffer = [0_u8; 64];
    let (length, catcher_at) = first_probe(&phone, &mut catcher, &mut buffer).await;
    assert_eq!(parse(&buffer[..length]), Some((b'A', 1)));
    // The sweep hits the port the catcher's NAT uses. A sweep is many datagrams and UDP may drop
    // one, so it goes out again with every probe still labelled A: the first to arrive counts.
    let sweep = datagram(b'S', catcher_at.port());
    // Failure-only evidence: whether this platform lets a second socket share the catcher's
    // port (a sibling test could then take the sweep). The probe socket is gone before the send.
    let shared_bind = UdpSocket::bind((Ipv4Addr::LOCALHOST, catcher_at.port()))
        .await
        .map(drop)
        .map_err(|error| error.kind());
    phone
        .send_to(&sweep, catcher_at)
        .await
        .expect("a sweep datagram");
    let mut sweeps = 1_u16;

    // Failure-only diagnostics: arrival time of every probe and the number of sweeps sent.
    let (mut labels, mut trace) = (Vec::new(), Vec::new());
    let (begun, end) = (Instant::now(), Instant::now() + Duration::from_millis(1100));
    while let Ok(Ok((length, from))) =
        tokio::time::timeout_at(end, phone.recv_from(&mut buffer)).await
    {
        assert_eq!(from, catcher_at, "every probe leaves the same socket");
        let probe = parse(&buffer[..length]).expect("a probe");
        trace.push((begun.elapsed().as_millis(), probe));
        if probe.0 != b'A' {
            labels.push(probe);
            continue;
        }
        assert!(labels.is_empty(), "an A probe after a C probe: {trace:?}");
        sweeps += 1;
        phone
            .send_to(&sweep, catcher_at)
            .await
            .expect("a sweep datagram");
    }
    catcher.await.expect("joined").expect("caught");

    let expected: Vec<(u8, u16)> = (1..=u16::try_from(labels.len()).expect("few probes"))
        .map(|seq| (b'C', seq))
        .collect();
    let mut all = Vec::new();
    drain(&mut lines, &mut all);
    let caught = labels.len() >= 3 && labels == expected;
    // Failure-only control: do fresh catchers still catch a sweep on this platform right now?
    let controls = if caught {
        Vec::new()
    } else {
        vec![
            control_catch().await,
            control_catch().await,
            control_catch().await,
        ]
    };
    assert!(
        caught,
        "after the catch at least three C probes and no other follow: {labels:?}; {sweeps} sweeps \
         sent, same-port bind {shared_bind:?}, fresh catchers caught {controls:?}, arrivals \
         {trace:?}, {all:?}"
    );
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(all[0].starts_with("nat-filter catch caught "), "{all:?}");
    assert_eq!(
        field(&all[0], "external_port"),
        catcher_at.port().to_string()
    );
    assert_eq!(field(&all[0], "from_port"), target.port().to_string());
    assert_eq!(field(&all[0], "from_target"), "true");
    assert_eq!(field(&all[1], "caught"), "true");
    assert_eq!(
        field(&all[1], "external_port"),
        catcher_at.port().to_string()
    );
    let count = |name: &str| field(&all[1], name).parse::<u16>().expect("a count");
    assert!(
        (1..=sweeps).contains(&count("sweep_seen")),
        "{all:?}, {sweeps} sweeps sent"
    );
    assert!(
        count("a_sent") >= sweeps,
        "{all:?}, {sweeps} sweeps answered"
    );
    assert_eq!(field(&all[1], "c_sent"), labels.len().to_string());
}

#[tokio::test]
async fn the_catcher_that_catches_nothing_keeps_sending_a_and_says_so() {
    let (phone, target) = loopback_socket().await;
    let options = Catch {
        target,
        window: Duration::from_millis(450),
        every: Duration::from_millis(100),
    };
    let (mut lines, mut catcher) = spawn_catcher(options);
    let mut buffer = [0_u8; 64];
    let (_, catcher_at) = first_probe(&phone, &mut catcher, &mut buffer).await;
    // Noise that is not a sweep datagram changes nothing.
    phone.send_to(b"hello", catcher_at).await.expect("noise");
    phone
        .send_to(&datagram(b'K', 1), catcher_at)
        .await
        .expect("a knock");
    phone
        .send_to(&datagram(b'A', 1), catcher_at)
        .await
        .expect("a probe");
    catcher.await.expect("joined").expect("finished");

    let mut all = Vec::new();
    drain(&mut lines, &mut all);
    assert_eq!(all.len(), 1, "only the summary: {all:?}");
    assert_eq!(field(&all[0], "caught"), "false");
    assert_eq!(field(&all[0], "external_port"), "none");
    assert_eq!(field(&all[0], "sweep_seen"), "0");
    assert_eq!(field(&all[0], "c_sent"), "0");
    let a_sent: u32 = field(&all[0], "a_sent").parse().expect("a count");
    assert!((3..=6).contains(&a_sent), "{all:?}");
}

#[tokio::test]
async fn the_catcher_refuses_targets_and_windows_that_cannot_work() {
    let (sink, target) = loopback_socket().await;
    let good = Catch {
        target,
        window: Duration::from_millis(100),
        every: Duration::from_millis(50),
    };
    let bad = [
        Catch {
            target: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            ..good
        },
        Catch {
            target: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 5000),
            ..good
        },
        Catch {
            target: SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 1), 5000),
            ..good
        },
        Catch {
            window: Duration::ZERO,
            ..good
        },
        Catch {
            every: Duration::ZERO,
            ..good
        },
    ];
    for options in bad {
        let mut printed = Vec::new();
        let result = catch(&options, &mut |line| printed.push(line)).await;
        assert!(result.is_err(), "{options:?}");
        assert!(printed.is_empty(), "{printed:?}");
    }
    drop(sink);
}

/// Failure-only control of the first case: a fresh catcher that gets a sweep right after its
/// first probe, true when it caught it.
async fn control_catch() -> bool {
    let (phone, target) = loopback_socket().await;
    let options = Catch {
        target,
        window: Duration::from_millis(600),
        every: Duration::from_millis(100),
    };
    let (mut lines, catcher) = spawn_catcher(options);
    let mut buffer = [0_u8; 64];
    let Ok((_, catcher_at)) = phone.recv_from(&mut buffer).await else {
        return false;
    };
    let _ = phone
        .send_to(&datagram(b'S', catcher_at.port()), catcher_at)
        .await;
    let _ = catcher.await;
    let mut all = Vec::new();
    drain(&mut lines, &mut all);
    all.iter().any(|line| line.contains("caught=true"))
}
