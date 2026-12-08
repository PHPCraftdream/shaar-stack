//! The sweep timing test: it needs the announcement-time stamp helper and lives here so the
//! parent tests module stays under its size cap.

use super::*;

#[tokio::test]
async fn the_sweep_sends_one_datagram_to_every_port_of_its_range_from_the_listening_socket() {
    let (host, bootstrap) = bootstrap_host().await;
    // The receivers are bound first and hold the whole range, so the sweep reaches only them.
    let receivers = consecutive_receivers(3).await;
    let sweep = Sweep {
        ip: Ipv4Addr::LOCALHOST,
        from: receivers[0].1,
        to: receivers[2].1,
        after: Duration::from_millis(300),
        rate: 1000,
    };
    let options = Listen {
        sweep: Some(sweep),
        ..listening(1500, None, false)
    };
    let (mut lines, listener, announced) = spawn_listener_timed(host, options);
    let (first, _) = external_target(&mut lines).await;
    let local: u16 = field(&first, "local_port").parse().expect("a port");
    // The timer is armed right after the endpoint line is emitted; measure from that instant.
    let opened = announced.get().copied().expect("the endpoint announcement");

    // Only datagrams of the listening socket count; those of other senders are named on failure.
    let mut strays = Vec::new();
    for (index, (receiver, port)) in receivers.iter().enumerate() {
        let wait = Duration::from_millis(1200);
        let Some((sent, received_at)) = next_from_at(receiver, local, wait, &mut strays).await
        else {
            panic!("the listening socket sent nothing to port {port}; others sent {strays:?}");
        };
        if index == 0 {
            // The sweep must be late relative to its timer's origin, as of the arrival instant.
            let delay = received_at.saturating_duration_since(opened);
            assert!(
                delay >= Duration::from_millis(250),
                "the sweep started before its delay: {delay:?}"
            );
        }
        assert_eq!(
            parse(&sent),
            Some((b'S', *port)),
            "the datagram carries its port"
        );
        let more = next_from_at(receiver, local, Duration::from_millis(100), &mut strays).await;
        assert!(
            more.is_none(),
            "one datagram per port; others sent {strays:?}"
        );
    }
    listened(listener, &bootstrap).await;

    let mut all = Vec::new();
    drain(&mut lines, &mut all);
    let swept = all
        .iter()
        .find(|line| line.contains(" swept "))
        .unwrap_or_else(|| panic!("no swept line: {all:?}"));
    assert_eq!(field(swept, "sent"), "3", "{swept}");
    assert_eq!(field(swept, "errors"), "0", "{swept}");
    assert_eq!(field(swept, "from"), sweep.from.to_string());
    assert_eq!(field(swept, "to"), sweep.to.to_string());
    let summary = all.last().expect("summary");
    assert_eq!(field(summary, "sweep_sent"), "3", "{summary}");
    bootstrap.abort();
}
