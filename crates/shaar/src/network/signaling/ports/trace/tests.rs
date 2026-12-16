//! Unit tests of the trace leaf: classification boundaries, the scripted walk, and the gate.

use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, Barrier, Mutex},
    thread,
    time::Duration,
};

use super::{
    ChainTrace, FIRST_TTL, HopProber, Reply, TraceEnd,
    gate::PROCESS_TRACE_CAP,
    gate::process_gate,
    gate::{GateRefusal, TraceGate},
    hop::HopClass,
    hop::classify,
    trace_chain,
};

const DESTINATION: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 443);

/// The classification of every boundary the walk cares about.
#[test]
fn classify_boundaries() {
    let cases: [(Ipv4Addr, HopClass); 32] = [
        (Ipv4Addr::new(0, 0, 0, 0), HopClass::Other),
        (Ipv4Addr::new(0, 0, 0, 1), HopClass::Other),
        (Ipv4Addr::new(10, 255, 255, 255), HopClass::Private),
        (Ipv4Addr::new(11, 0, 0, 0), HopClass::Public),
        (Ipv4Addr::new(100, 63, 255, 255), HopClass::Public),
        (Ipv4Addr::new(100, 64, 0, 0), HopClass::Shared),
        (Ipv4Addr::new(100, 127, 255, 255), HopClass::Shared),
        (Ipv4Addr::new(100, 128, 0, 0), HopClass::Public),
        (Ipv4Addr::new(127, 0, 0, 1), HopClass::Other),
        (Ipv4Addr::new(169, 253, 255, 255), HopClass::Public),
        (Ipv4Addr::new(169, 254, 0, 0), HopClass::LinkLocal),
        (Ipv4Addr::new(172, 15, 255, 255), HopClass::Public),
        (Ipv4Addr::new(172, 16, 0, 0), HopClass::Private),
        (Ipv4Addr::new(172, 31, 255, 255), HopClass::Private),
        (Ipv4Addr::new(172, 32, 0, 0), HopClass::Public),
        (Ipv4Addr::new(192, 0, 0, 1), HopClass::Other),
        (Ipv4Addr::new(192, 0, 2, 1), HopClass::Other),
        (Ipv4Addr::new(192, 88, 99, 0), HopClass::Other),
        (Ipv4Addr::new(192, 88, 99, 255), HopClass::Other),
        (Ipv4Addr::new(192, 88, 98, 255), HopClass::Public),
        (Ipv4Addr::new(192, 88, 100, 0), HopClass::Public),
        (Ipv4Addr::new(192, 167, 255, 255), HopClass::Public),
        (Ipv4Addr::new(192, 168, 0, 0), HopClass::Private),
        (Ipv4Addr::new(192, 168, 255, 255), HopClass::Private),
        (Ipv4Addr::new(192, 169, 0, 0), HopClass::Public),
        (Ipv4Addr::new(198, 18, 0, 1), HopClass::Other),
        (Ipv4Addr::new(198, 51, 100, 1), HopClass::Other),
        (Ipv4Addr::new(203, 0, 113, 1), HopClass::Other),
        (Ipv4Addr::new(224, 0, 0, 1), HopClass::Other),
        (Ipv4Addr::new(240, 0, 0, 0), HopClass::Other),
        (Ipv4Addr::new(255, 255, 255, 255), HopClass::Other),
        (Ipv4Addr::new(8, 8, 8, 8), HopClass::Public),
    ];
    for (address, expected) in cases {
        assert_eq!(classify(address), expected, "classifying {address}");
    }
}

/// Adjacent non-special neighbors of the special prefixes stay Public, while
/// the special boundaries themselves stay Other.
#[test]
fn classify_special_prefix_adjacency() {
    let public_neighbors = [
        Ipv4Addr::new(192, 0, 1, 1),
        Ipv4Addr::new(192, 0, 3, 1),
        Ipv4Addr::new(198, 51, 99, 1),
        Ipv4Addr::new(198, 51, 101, 1),
        Ipv4Addr::new(203, 0, 112, 1),
        Ipv4Addr::new(203, 0, 114, 1),
    ];
    for address in public_neighbors {
        assert_eq!(
            classify(address),
            HopClass::Public,
            "the neighbor {address} of a special prefix must be public"
        );
    }
    let special = [
        Ipv4Addr::new(192, 0, 0, 255),
        Ipv4Addr::new(192, 0, 2, 255),
        Ipv4Addr::new(198, 18, 255, 255),
        Ipv4Addr::new(198, 19, 0, 0),
        Ipv4Addr::new(198, 51, 100, 255),
        Ipv4Addr::new(203, 0, 113, 255),
    ];
    for address in special {
        assert_eq!(
            classify(address),
            HopClass::Other,
            "the special address {address} must stay other"
        );
    }
}

/// A prober with one scripted reply per TTL, recording every call it received.
///
/// The script is a vector indexed by `ttl - FIRST_TTL`; it is never consumed, so a
/// repeated probe of one TTL would answer the same way, and the walk never gets a
/// LIFO-popped step it did not ask for.
struct Script {
    steps: Vec<Reply>,
    calls: Mutex<Vec<(u8, Duration)>>,
    destinations: Mutex<Vec<SocketAddrV4>>,
}

impl Script {
    fn new(steps: &[Reply]) -> Self {
        Self {
            steps: steps.to_vec(),
            calls: Mutex::new(Vec::new()),
            destinations: Mutex::new(Vec::new()),
        }
    }
}

impl HopProber for Script {
    fn probe(&self, destination: SocketAddrV4, ttl: u8, wait: Duration) -> Reply {
        self.calls
            .lock()
            .expect("the call log is never poisoned")
            .push((ttl, wait));
        self.destinations
            .lock()
            .expect("the destination log is never poisoned")
            .push(destination);
        let index = usize::from(ttl - FIRST_TTL);
        self.steps
            .get(index)
            .cloned()
            .unwrap_or_else(|| panic!("the script has no step for ttl {ttl}"))
    }
}

fn call_log(script: &Script) -> Vec<(u8, Duration)> {
    script
        .calls
        .lock()
        .expect("the call log is never poisoned")
        .clone()
}

fn expired(source: u8) -> Reply {
    Reply::Expired(Ipv4Addr::new(10, 0, 0, source))
}

#[test]
fn reached_reply_ends_the_walk_without_hops() {
    let script = Script::new(&[Reply::Reached(DESTINATION.ip().to_owned())]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(
        trace,
        ChainTrace {
            hops: Vec::new(),
            end: TraceEnd::DestinationReached(DESTINATION.ip().to_owned()),
        }
    );
    assert_eq!(
        call_log(&script),
        vec![(2, Duration::from_millis(250))],
        "reached stops after exactly one probe"
    );
}

#[test]
fn unreachable_reply_reports_the_ttl_and_address() {
    let source = Ipv4Addr::new(10, 0, 0, 3);
    let script = Script::new(&[expired(2), Reply::Unreachable(source)]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::UnreachableAt(3, source));
    assert_eq!(trace.hops.len(), 1, "the earlier candidate stays kept");
    assert_eq!(
        call_log(&script),
        vec![
            (2, Duration::from_millis(250)),
            (3, Duration::from_millis(250))
        ],
        "unreachable stops after the ttl it answered at"
    );
}

#[test]
fn silent_reply_ends_the_walk_without_skipping_the_next_probe() {
    let script = Script::new(&[expired(2), Reply::Silent]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::SilentAt(3));
    assert_eq!(trace.hops.len(), 1, "the earlier candidate stays kept");
    // The walk stops: the ttl after the silent one is never probed.
    assert_eq!(
        call_log(&script),
        vec![
            (2, Duration::from_millis(250)),
            (3, Duration::from_millis(250))
        ],
        "silent stops before the next ttl"
    );
}

#[test]
fn unsupported_reply_ends_the_walk() {
    let script = Script::new(&[Reply::Unsupported]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::Unsupported);
    assert!(trace.hops.is_empty());
    assert_eq!(
        call_log(&script),
        vec![(2, Duration::from_millis(250))],
        "unsupported stops after one probe"
    );
}

#[test]
fn failed_reply_keeps_the_error_kind() {
    let kind = io::ErrorKind::PermissionDenied;
    let script = Script::new(&[Reply::Failed(kind)]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::Failed(kind));
    assert!(trace.hops.is_empty());
    assert_eq!(
        call_log(&script),
        vec![(2, Duration::from_millis(250))],
        "a failed probe stops the walk at once"
    );
}

#[test]
fn candidate_expiries_are_kept_in_order_with_their_classes() {
    let shared = Ipv4Addr::new(100, 64, 0, 1);
    let link_local = Ipv4Addr::new(169, 254, 0, 1);
    let script = Script::new(&[
        expired(3),
        Reply::Expired(shared),
        Reply::Expired(link_local),
        expired(9),
    ]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::Exhausted);
    let kept: Vec<(u8, Ipv4Addr, HopClass)> = trace
        .hops
        .iter()
        .map(|hop| (hop.ttl, hop.addr, hop.class))
        .collect();
    assert_eq!(
        kept,
        vec![
            (2, Ipv4Addr::new(10, 0, 0, 3), HopClass::Private),
            (3, shared, HopClass::Shared),
            (4, link_local, HopClass::LinkLocal),
            (5, Ipv4Addr::new(10, 0, 0, 9), HopClass::Private),
        ]
    );
}

#[test]
fn public_expiry_ends_the_walk_without_pushing_a_hop() {
    let public = Ipv4Addr::new(8, 8, 8, 8);
    let script = Script::new(&[expired(2), Reply::Expired(public)]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::PublicHop(public));
    // The earlier private candidate stays kept; the public hop is only reported.
    assert_eq!(trace.hops.len(), 1, "a public hop is reported, never kept");
    assert_eq!(trace.hops[0].addr, Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(trace.hops[0].class, HopClass::Private);
    assert_eq!(
        call_log(&script),
        vec![
            (2, Duration::from_millis(250)),
            (3, Duration::from_millis(250))
        ],
        "a public expiry stops before the next ttl"
    );
}

#[test]
fn other_expiry_fails_as_invalid_data_without_pushing_a_hop() {
    let script = Script::new(&[expired(2), Reply::Expired(Ipv4Addr::new(127, 0, 0, 1))]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::Failed(io::ErrorKind::InvalidData));
    // The earlier valid private candidate is preserved despite the failure.
    assert_eq!(trace.hops.len(), 1);
    assert_eq!(trace.hops[0].addr, Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(
        call_log(&script),
        vec![
            (2, Duration::from_millis(250)),
            (3, Duration::from_millis(250))
        ],
        "an other-class expiry stops before the next ttl"
    );
}

#[test]
fn public_expiry_from_the_boundary_cannot_become_a_candidate() {
    let boundary = Ipv4Addr::new(11, 0, 0, 0);
    let script = Script::new(&[Reply::Expired(boundary)]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::PublicHop(boundary));
    assert!(trace.hops.is_empty());
    assert_eq!(
        call_log(&script),
        vec![(2, Duration::from_millis(250))],
        "a boundary expiry is exactly one probe"
    );
}

#[test]
fn other_expiry_from_a_boundary_cannot_become_a_candidate() {
    for address in [
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(255, 255, 255, 255),
    ] {
        let script = Script::new(&[Reply::Expired(address)]);
        let trace = trace_chain(&script, DESTINATION);
        assert_eq!(
            trace.end,
            TraceEnd::Failed(io::ErrorKind::InvalidData),
            "other-class {address} must fail the walk"
        );
        assert!(trace.hops.is_empty());
        assert_eq!(
            call_log(&script),
            vec![(2, Duration::from_millis(250))],
            "an other boundary expiry is exactly one probe"
        );
    }
}

#[test]
fn consecutive_duplicate_candidate_fails_as_invalid_data() {
    let script = Script::new(&[expired(4), expired(4)]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::Failed(io::ErrorKind::InvalidData));
    // Only the first of the duplicates is kept before the walk refuses.
    assert_eq!(trace.hops.len(), 1);
    assert_eq!(
        call_log(&script),
        vec![
            (2, Duration::from_millis(250)),
            (3, Duration::from_millis(250))
        ],
        "duplicate expiries stop after the second probe"
    );
}

/// A repeated address must fail whether the second reply is `Reached` or `Unreachable`.
#[test]
fn expired_then_reached_from_the_same_address_fails() {
    let source = Ipv4Addr::new(10, 0, 0, 4);
    let script = Script::new(&[expired(4), Reply::Reached(source)]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::Failed(io::ErrorKind::InvalidData));
    assert_eq!(trace.hops.len(), 1, "the earlier valid hop stays kept");
    assert_eq!(trace.hops[0].addr, source, "it is the original hop");
    assert_eq!(
        call_log(&script),
        vec![
            (2, Duration::from_millis(250)),
            (3, Duration::from_millis(250))
        ]
    );
}

#[test]
fn expired_then_unreachable_from_the_same_address_fails() {
    let source = Ipv4Addr::new(10, 0, 0, 4);
    let script = Script::new(&[expired(4), Reply::Unreachable(source)]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::Failed(io::ErrorKind::InvalidData));
    assert_eq!(trace.hops.len(), 1, "the earlier valid hop stays kept");
    assert_eq!(trace.hops[0].addr, source, "it is the original hop");
    assert_eq!(
        call_log(&script),
        vec![
            (2, Duration::from_millis(250)),
            (3, Duration::from_millis(250))
        ]
    );
}

#[test]
fn non_consecutive_duplicate_candidates_are_kept() {
    let script = Script::new(&[expired(4), expired(2), expired(4), expired(2)]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::Exhausted);
    assert_eq!(trace.hops.len(), 4);
}

#[test]
fn exhaustion_probes_every_hop_with_the_full_wait() {
    // Distinct private candidates per step, so the walk only stops on its budget.
    let script = Script::new(&[expired(9), expired(10), expired(11), expired(12)]);
    let trace = trace_chain(&script, DESTINATION);
    assert_eq!(trace.end, TraceEnd::Exhausted);
    assert_eq!(
        trace.hops.len(),
        4,
        "all four budgeted hops are probed and kept"
    );
    // The budget oracle is literal on purpose: it must not track production constants.
    assert_eq!(
        call_log(&script),
        vec![
            (2, Duration::from_millis(250)),
            (3, Duration::from_millis(250)),
            (4, Duration::from_millis(250)),
            (5, Duration::from_millis(250)),
        ]
    );
    let destinations = script
        .destinations
        .lock()
        .expect("the destination log is never poisoned")
        .clone();
    assert!(destinations.iter().all(|d| *d == DESTINATION));
}

#[test]
fn every_probe_wait_is_nonzero_and_within_the_budget() {
    let script = Script::new(&[expired(9), expired(10), expired(11), expired(12)]);
    let _ = trace_chain(&script, DESTINATION);
    let calls = call_log(&script);
    assert!(!calls.is_empty());
    let total = calls.iter().map(|(_, wait)| *wait).sum::<Duration>();
    assert_eq!(
        total,
        Duration::from_millis(1000),
        "the whole budget is debited"
    );
    for (ttl, wait) in calls {
        assert!(
            !wait.is_zero(),
            "the wait probed at ttl {ttl} is never zero"
        );
        assert!(
            wait <= Duration::from_millis(1000),
            "the wait probed at ttl {ttl} fits the budget"
        );
    }
}

// ---- The gate ----

#[test]
fn gate_admits_the_first_generation_once() {
    let gate = TraceGate::default();
    let permit = gate.try_begin(1).expect("the first admission must succeed");
    drop(permit);
    // After the permit is dropped the same generation is already traced.
    assert!(matches!(gate.try_begin(1), Err(GateRefusal::AlreadyTraced)));
}

#[test]
fn gate_refuses_the_next_generation_while_a_permit_lives() {
    let gate = TraceGate::default();
    let permit = gate.try_begin(1).expect("the first admission must succeed");
    assert!(matches!(gate.try_begin(2), Err(GateRefusal::InFlight)));
    drop(permit);
    let permit = gate
        .try_begin(2)
        .expect("a fresh generation admits after the drop");
    drop(permit);
    assert!(matches!(gate.try_begin(2), Err(GateRefusal::AlreadyTraced)));
}

#[test]
fn process_trace_cap_is_four() {
    assert_eq!(PROCESS_TRACE_CAP, 4);
}

#[test]
fn gate_reaches_the_cap_after_four_started_generations() {
    let gate = TraceGate::default();
    for generation in 0..4u8 {
        let permit = gate
            .try_begin(u64::from(generation))
            .expect("generation must be admitted under the cap");
        drop(permit);
    }
    assert!(matches!(gate.try_begin(100), Err(GateRefusal::CapReached)));
}

#[test]
fn a_refusal_does_not_consume_cap() {
    let gate = TraceGate::default();
    let permit = gate.try_begin(1).expect("the first admission must succeed");
    // Refused while the first trace is in flight: this must not burn cap.
    assert!(matches!(gate.try_begin(2), Err(GateRefusal::InFlight)));
    drop(permit);
    // The valid generations after the refusal still fill the whole cap.
    for generation in 2..=4u8 {
        let permit = gate
            .try_begin(u64::from(generation))
            .expect("a refusal must not consume cap");
        drop(permit);
    }
    assert!(matches!(gate.try_begin(200), Err(GateRefusal::CapReached)));
}

#[test]
fn concurrent_racers_admit_exactly_one_winner_per_generation() {
    let gate = TraceGate::default();
    let barrier = Arc::new(Barrier::new(2));
    let wins = Arc::new(Mutex::new(Vec::new()));
    thread::scope(|scope| {
        for _ in 0..2 {
            let gate = gate.clone();
            let barrier = Arc::clone(&barrier);
            let wins = Arc::clone(&wins);
            scope.spawn(move || {
                // Both threads wait at the barrier, then race for one generation.
                barrier.wait();
                let won = gate.try_begin(1).is_ok();
                wins.lock()
                    .expect("the win log is never poisoned")
                    .push(won);
            });
        }
    });
    let wins = wins.lock().expect("the win log is never poisoned").clone();
    assert_eq!(wins.len(), 2);
    assert_eq!(
        wins.iter().filter(|won| **won).count(),
        1,
        "exactly one racer may win the generation"
    );
}

// ---- The process-wide gate ----

/// The process gate is one shared instance, and only its clones share state.
#[test]
fn process_gate_is_one_shared_instance_and_defaults_are_independent() {
    assert!(std::ptr::eq(process_gate(), process_gate()));
    let probe = 9_000u64;
    let permit = process_gate().try_begin(probe).expect("first use admits");
    drop(permit);
    assert!(matches!(
        process_gate().try_begin(probe),
        Err(GateRefusal::AlreadyTraced)
    ));
    // A clone of the process gate shares its state.
    let clone = process_gate().clone();
    assert!(matches!(
        clone.try_begin(probe),
        Err(GateRefusal::AlreadyTraced)
    ));
    // A fresh default gate does not share the process gate's state.
    let fresh = TraceGate::default();
    let permit = fresh.try_begin(probe).expect("a fresh gate has no history");
    drop(permit);
}
