//! The address registry: refusals before any effect, one stop among several, reuse of ids
//! and keys, cancellation and the bulk shutdown.

use std::future::poll_fn;
use std::num::NonZeroU32;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll, Waker};

use tokio::time::timeout;

use crate::identity::{Identity, PeerKey};
use crate::startup::facade::tests::direct::{WAIT, exchange, loopback, pong_handler};
use crate::startup::facade::{
    AddressError, AddressId, AddressRegistry, AllowList, Client, DEFAULT_LIVE_LIMIT,
    HARD_LIVE_LIMIT, ProgramBudget, SdkError, Server, ServerBuilder, ServingState,
};

const ONE: NonZeroU32 = NonZeroU32::MIN;

fn identity(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l5Rh");
    seed[4] = tag;
    Identity::from_seed(seed)
}

fn key(tag: u8) -> PeerKey {
    PeerKey::of(&identity(tag))
}

fn id(raw: u64) -> AddressId {
    AddressId::new(raw)
}

fn budget() -> ProgramBudget {
    ProgramBudget::isolated(NonZeroU32::new(64)).expect("the isolated budget builds")
}

fn registry(limit: u32) -> AddressRegistry {
    AddressRegistry::with_live_limit(budget(), limit).expect("the limit is valid")
}

fn builder(tag: u8) -> ServerBuilder {
    Server::builder(identity(tag))
        .allow(AllowList::new([key(0xC0)]).expect("the allowlist builds"))
        .bind(loopback())
        .handler(pong_handler(Arc::new(AtomicUsize::new(0))))
}

async fn start(registry: &AddressRegistry, raw: u64, tag: u8) {
    timeout(WAIT, registry.start(id(raw), builder(tag), ONE))
        .await
        .expect("the start resolves in time")
        .expect("the address starts");
}

/// The first poll of a start; a refusal must need no more.
fn poll_once(
    registry: &AddressRegistry,
    raw: u64,
    builder: ServerBuilder,
) -> Option<Option<SdkError>> {
    let mut start = pin!(registry.start(id(raw), builder, ONE));
    match start.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(outcome) => Some(outcome.err()),
        Poll::Pending => None,
    }
}

fn assert_refused(registry: &AddressRegistry, raw: u64, tag: u8, expected: AddressError) {
    // No service: `build` would refuse this builder, so the registry must answer first.
    let unbuildable = Server::builder(identity(tag));
    match poll_once(registry, raw, unbuildable) {
        Some(Some(SdkError::Address(error))) => assert_eq!(error, expected),
        other => panic!("expected {expected:?} on the first poll, got {other:?}"),
    }
}

/// One exchange of the allowed client with the Server of `tag`.
async fn answers(registry: &AddressRegistry, tag: u8) {
    let info = registry
        .list()
        .into_iter()
        .find(|info| info.key == key(tag))
        .expect("the address is listed");
    let client = timeout(
        WAIT,
        Client::builder(identity(0xC0), info.key)
            .server_address(info.local_addr.expect("a live address is bound"))
            .build()
            .expect("the Client builds")
            .start(),
    )
    .await
    .expect("the Client starts in time")
    .expect("the Client starts");
    assert_eq!(
        exchange(&client, b"ping").await,
        format!("pong:ping:{}", key(0xC0)).into_bytes()
    );
    timeout(WAIT, client.shutdown())
        .await
        .expect("the Client shuts down in time")
        .expect("the Client shuts down cleanly");
}

async fn ends(registry: &AddressRegistry, raw: u64) {
    timeout(WAIT, registry.stop_and_wait(id(raw)))
        .await
        .expect("the stop resolves in time")
        .expect("the address ends cleanly");
}

fn listed(registry: &AddressRegistry) -> Vec<(u64, ServingState)> {
    let entry = |info: crate::startup::facade::AddressInfo| (info.id.get(), info.state);
    registry.list().into_iter().map(entry).collect()
}

#[test]
fn a_limit_outside_its_range_is_refused() {
    for limit in [0, HARD_LIVE_LIMIT + 1] {
        assert_eq!(
            AddressRegistry::with_live_limit(budget(), limit).err(),
            Some(AddressError::InvalidLimit { limit })
        );
    }
}

#[tokio::test]
async fn one_of_two_addresses_pauses_and_stops_alone() {
    let registry = registry(2);
    start(&registry, 2, 0x02).await;
    start(&registry, 1, 0x01).await;
    let serving = ServingState::Serving;
    assert_eq!(listed(&registry), [(1, serving), (2, serving)]);

    let control = registry
        .control(id(1))
        .expect("a live address has a control");
    timeout(WAIT, control.pause())
        .await
        .expect("the pause resolves in time")
        .expect("the pause succeeds");
    assert_eq!(listed(&registry), [(1, ServingState::Paused), (2, serving)]);
    answers(&registry, 0x02).await;

    ends(&registry, 1).await;
    assert_eq!(listed(&registry), [(2, serving)]);
    assert!(registry.control(id(1)).is_none());
    assert_eq!(registry.stop(id(1)), Err(AddressError::UnknownId));
    answers(&registry, 0x02).await;

    // The id, the key and the place are free again without a retry.
    start(&registry, 1, 0x01).await;
    answers(&registry, 0x01).await;
    let failures = timeout(WAIT, registry.shutdown())
        .await
        .expect("the shutdown resolves in time");
    assert!(failures.is_empty(), "{failures:?}");
    assert!(registry.list().is_empty());
    assert_refused(&registry, 1, 0x01, AddressError::RegistryClosed);

    let elsewhere = self::registry(2);
    start(&elsewhere, 1, 0x01).await;
    start(&elsewhere, 2, 0x02).await;
    ends(&elsewhere, 1).await;
    ends(&elsewhere, 2).await;
}

#[tokio::test]
async fn refusals_come_in_order_before_the_build() {
    let registry = registry(2);
    start(&registry, 1, 0x11).await;
    assert_refused(&registry, 1, 0x12, AddressError::IdInUse);
    assert_refused(&registry, 2, 0x11, AddressError::KeyInUse);
    // A build error is the builder's own and gives the place back.
    assert!(matches!(
        poll_once(&registry, 2, Server::builder(identity(0x12))),
        Some(Some(error)) if !matches!(error, SdkError::Address(_))
    ));
    start(&registry, 2, 0x12).await;
    assert_refused(&registry, 1, 0x11, AddressError::IdInUse);
    assert_refused(&registry, 3, 0x11, AddressError::LiveLimit { limit: 2 });
    ends(&registry, 1).await;
    ends(&registry, 2).await;
}

#[tokio::test]
async fn the_default_limit_is_eight() {
    assert_eq!(DEFAULT_LIVE_LIMIT, 8);
    let registry = AddressRegistry::new(budget());
    for tag in 0x20..0x28 {
        start(&registry, u64::from(tag), tag).await;
    }
    assert_refused(&registry, 0x28, 0x28, AddressError::LiveLimit { limit: 8 });
    let failures = timeout(WAIT, registry.shutdown())
        .await
        .expect("the shutdown resolves in time");
    assert!(failures.is_empty(), "{failures:?}");
}

#[tokio::test]
async fn a_dropped_start_gives_the_id_and_the_place_back() {
    let registry = registry(1);
    match poll_once(&registry, 1, builder(0x31)) {
        None => {}
        // The Server may be up before the first poll ends: then there is nothing to drop.
        Some(None) => ends(&registry, 1).await,
        Some(Some(error)) => panic!("the start fails: {error}"),
    }
    assert!(registry.list().is_empty());
    start(&registry, 1, 0x32).await;
    ends(&registry, 1).await;
}

#[tokio::test]
async fn an_address_that_ended_is_listed_and_its_id_is_reusable() {
    let registry = registry(1);
    start(&registry, 1, 0x41).await;
    let control = registry
        .control(id(1))
        .expect("a live address has a control");
    let mut status = control.status();
    control.request_stop();
    timeout(
        WAIT,
        status.wait_for(|state| *state == ServingState::Stopped),
    )
    .await
    .expect("the end is seen in time")
    .expect("the control stays alive");
    assert_eq!(listed(&registry), [(1, ServingState::Stopped)]);
    // Same id, same key, limit one: the start joins the old Server first.
    start(&registry, 1, 0x41).await;
    answers(&registry, 0x41).await;
    ends(&registry, 1).await;
}

/// Asks the Server of `raw` to stop and waits for `Stopped`; the entry stays.
async fn ended(registry: &AddressRegistry, raw: u64) {
    let control = registry
        .control(id(raw))
        .expect("a live address has a control");
    let mut status = control.status();
    control.request_stop();
    timeout(
        WAIT,
        status.wait_for(|state| *state == ServingState::Stopped),
    )
    .await
    .expect("the end is seen in time")
    .expect("the control stays alive");
}

#[tokio::test]
async fn an_ended_id_cannot_take_the_key_of_a_live_address() {
    let registry = registry(2);
    start(&registry, 1, 0x42).await;
    start(&registry, 2, 0x43).await;
    ended(&registry, 1).await;
    assert_refused(&registry, 1, 0x43, AddressError::KeyInUse);
    assert_eq!(
        listed(&registry),
        [(1, ServingState::Stopped), (2, ServingState::Serving)],
        "a refusal keeps the entry"
    );
    ends(&registry, 1).await;
    ends(&registry, 2).await;
}

#[tokio::test]
async fn ended_entries_are_bounded() {
    let registry = registry(1);
    let last = u64::from(HARD_LIVE_LIMIT) + 2;
    for (raw, tag) in (1..=last).zip(0xD0_u8..) {
        start(&registry, raw, tag).await;
        ended(&registry, raw).await;
    }
    let ids: Vec<_> = listed(&registry).into_iter().map(|(raw, _)| raw).collect();
    // The newest start came when the ends before it were already bounded.
    let kept: Vec<_> = (2..=last).collect();
    assert_eq!(ids, kept);
    assert!(registry.shutdown().await.is_empty());
}

#[tokio::test]
async fn a_dropped_registry_asks_its_servers_to_stop() {
    let registry = registry(1);
    start(&registry, 1, 0x44).await;
    let mut status = registry
        .control(id(1))
        .expect("a live address has a control")
        .status();
    drop(registry);
    timeout(
        WAIT,
        status.wait_for(|state| *state == ServingState::Stopped),
    )
    .await
    .expect("the end is seen in time")
    .expect("the status outlives the Server");
}

#[tokio::test]
async fn a_stop_or_shutdown_during_a_start_ends_the_new_server() {
    for (tag, all) in [(0x51, false), (0x52, true)] {
        let registry = registry(1);
        let mut starting = Box::pin(registry.start(id(1), builder(tag), ONE));
        // The Server may be up before the first poll ends: such a round is repeated.
        while let Poll::Ready(outcome) = starting
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            outcome.expect("the address starts");
            ends(&registry, 1).await;
            starting = Box::pin(registry.start(id(1), builder(tag), ONE));
        }
        assert_eq!(listed(&registry), [(1, ServingState::Starting)]);
        assert!(registry.control(id(1)).is_none());
        if all {
            assert!(registry.shutdown().await.is_empty());
        } else {
            registry.stop(id(1)).expect("a starting address is known");
        }
        // The id keeps its place until the unwanted Server has ended.
        let resolved = poll_fn(|context| {
            let outcome = starting.as_mut().poll(context);
            if outcome.is_pending() {
                assert_eq!(listed(&registry), [(1, ServingState::Starting)]);
            }
            outcome
        });
        let outcome = timeout(WAIT, resolved).await.expect("the start resolves");
        assert!(
            matches!(outcome, Err(SdkError::Address(AddressError::Stopped))),
            "{outcome:?}"
        );
        assert!(registry.list().is_empty());
        // The key is free: the call returned after the ordered end.
        let other = self::registry(1);
        start(&other, 1, tag).await;
        ends(&other, 1).await;
    }
}

#[tokio::test]
async fn waiting_twice_and_a_cancelled_wait_both_resolve() {
    let registry = registry(1);
    // The Server ends on the thread of its role, which can finish before the first poll of a
    // wait returns. Such a round has no pending wait to cancel, so it is repeated.
    let mut cancelled_while_pending = false;
    for _ in 0..64 {
        start(&registry, 1, 0x61).await;
        let mut cancelled = pin!(registry.stop_and_wait(id(1)));
        match cancelled
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Pending => {
                cancelled_while_pending = true;
                break;
            }
            Poll::Ready(outcome) => outcome.expect("a wait that ends at once is clean"),
        }
    }
    assert!(cancelled_while_pending, "no wait was ever pending");
    assert_eq!(registry.list().len(), 1, "the id waits for a later call");
    let both = async { tokio::join!(registry.stop_and_wait(id(1)), registry.stop_and_wait(id(1))) };
    let (first, second) = timeout(WAIT, both).await.expect("both waits resolve");
    first.expect("the first wait is clean");
    // The first wait may forget the id before the second one looks it up.
    assert!(
        matches!(
            second,
            Ok(()) | Err(SdkError::Address(AddressError::UnknownId))
        ),
        "{second:?}"
    );
    assert!(registry.list().is_empty());
}

#[tokio::test]
async fn debug_names_ids_and_states_but_no_key() {
    let registry = registry(1);
    start(&registry, 7, 0x71).await;
    let text = format!("{registry:?}");
    assert!(text.contains("AddressId(7)"), "{text}");
    assert!(text.contains("Serving"), "{text}");
    assert!(!text.contains(&key(0x71).to_string()), "{text}");
    ends(&registry, 7).await;
}

/// The registration of the weight lives as long as the Server and leaves with it.
#[tokio::test]
async fn a_stopped_address_gives_its_budget_registration_back() {
    let budget = ProgramBudget::isolated(NonZeroU32::new(2)).expect("the budget builds");
    let registry = AddressRegistry::with_live_limit(budget.clone(), 2).expect("a valid limit");
    let weight = NonZeroU32::new(3).expect("a positive weight");
    timeout(WAIT, registry.start(id(1), builder(0x81), weight))
        .await
        .expect("the start resolves in time")
        .expect("the address starts");
    assert_eq!(registry.list()[0].weight, weight);
    // One key has one weight while its Server is registered.
    let conflicting = builder(0x81).budget(budget.clone(), 1).build();
    assert!(matches!(conflicting, Err(SdkError::Budget(_))));
    ends(&registry, 1).await;
    let free = builder(0x81).budget(budget, 1).build();
    assert!(free.is_ok(), "the registration left with the Server");
}
