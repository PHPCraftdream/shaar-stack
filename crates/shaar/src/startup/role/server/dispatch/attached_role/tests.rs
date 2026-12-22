//! The attached lane loop over a scripted dialer, under paused time.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;

use tokio::time::Instant;

use super::*;
use crate::network::FailureKind;
use crate::path::DialError;
use crate::startup::role::dialers::MissingYggDialer;

/// What the next dials of the fake do.
#[derive(Clone, Copy)]
pub(super) enum Next {
    Link,
    Fail,
    Silent,
    Refuse(NetworkError),
    /// A denial noted at this instant, by a dial that is still running then.
    RefuseAt(Instant),
}

/// The scripted world of one lane under test.
pub(super) struct World {
    pub(super) next: Cell<Next>,
    /// Set: opening a stream answers this error and ends the link.
    pub(super) refuse_open: Cell<Option<ForwardError>>,
    owners: Cell<u32>,
    /// The numbers of the links that something still holds.
    live: RefCell<BTreeSet<u32>>,
    dials: watch::Sender<u32>,
    closes: watch::Sender<u32>,
    /// The numbers of the links whose connection has closed.
    closed: watch::Sender<BTreeSet<u32>>,
    /// Every closed link numbered up to this one was denied by the peer.
    pub(super) denied: Cell<u32>,
    /// Every link numbered up to this one has no path left.
    lost: watch::Sender<u32>,
    pub(super) refusals: watch::Sender<Option<NetworkError>>,
    pub(super) paths: watch::Sender<Option<StreamPath>>,
    /// What the streams opened on the links hold; clearing it drops them.
    users: RefCell<Vec<watch::Receiver<()>>>,
}

impl World {
    pub(super) fn new(next: Next) -> Rc<Self> {
        Rc::new(Self {
            next: Cell::new(next),
            refuse_open: Cell::new(None),
            owners: Cell::new(0),
            live: RefCell::default(),
            dials: watch::channel(0).0,
            closes: watch::channel(0).0,
            closed: watch::channel(BTreeSet::new()).0,
            denied: Cell::new(0),
            lost: watch::channel(0).0,
            refusals: watch::channel(None).0,
            paths: watch::channel(None).0,
            users: RefCell::default(),
        })
    }

    pub(super) fn dials(&self) -> u32 {
        *self.dials.borrow()
    }

    fn closes(&self) -> u32 {
        *self.closes.borrow()
    }

    fn live_links(&self) -> usize {
        self.live.borrow().len()
    }

    /// The connection of one link closes.
    pub(super) fn close_link(&self, number: u32) {
        self.closed.send_modify(|closed| {
            closed.insert(number);
        });
    }

    /// The paths of every link go; the connections stay open.
    pub(super) fn lose_paths(&self) {
        self.lost.send_replace(self.dials());
    }

    /// Every connection closes.
    fn cut_links(&self) {
        for number in 1..=self.dials() {
            self.close_link(number);
        }
        self.lose_paths();
    }

    /// The peer closes every connection with its access denial.
    fn deny_links(&self) {
        self.denied.set(self.dials());
        self.cut_links();
    }
}

/// A link numbered by the dial that made it; a stream on it is that number.
struct FakeLink {
    world: Rc<World>,
    number: u32,
}

impl Drop for FakeLink {
    fn drop(&mut self) {
        self.world.live.borrow_mut().remove(&self.number);
    }
}

impl LaneLink for FakeLink {
    fn is_open(&self) -> bool {
        !self.world.closed.borrow().contains(&self.number)
    }

    fn is_denied(&self) -> bool {
        self.number <= self.world.denied.get()
    }

    async fn ended(&self) {
        let mut closed = self.world.closed.subscribe();
        let _ = closed
            .wait_for(|closed| closed.contains(&self.number))
            .await;
    }
}

impl LaneStream<u32> for FakeLink {
    async fn open(&self, user: watch::Receiver<()>) -> Result<u32, ForwardError> {
        self.world.users.borrow_mut().push(user);
        if *self.world.lost.borrow() >= self.number {
            self.ended().await;
        }
        match self.world.refuse_open.get() {
            Some(error) => {
                self.world.cut_links();
                Err(error)
            }
            None => Ok(self.number),
        }
    }
}

struct FakeDialer(Rc<World>);

impl Dialer for FakeDialer {
    type Link = FakeLink;

    async fn dial(&mut self, _deadline: Instant) -> Result<FakeLink, DialError> {
        let world = &self.0;
        world.dials.send_modify(|dials| *dials += 1);
        match world.next.get() {
            Next::Link => {
                let number = world.dials();
                world.live.borrow_mut().insert(number);
                Ok(FakeLink {
                    world: Rc::clone(world),
                    number,
                })
            }
            Next::Fail => Err(DialError),
            Next::Silent => std::future::pending().await,
            Next::Refuse(error) => {
                world.refusals.send_replace(Some(error));
                Err(DialError)
            }
            Next::RefuseAt(at) => {
                tokio::time::sleep_until(at).await;
                world
                    .refusals
                    .send_replace(Some(NetworkError::AccessDenied));
                Err(DialError)
            }
        }
    }

    async fn lost(&mut self, link: &FakeLink) {
        let mut lost = self.0.lost.subscribe();
        let _ = lost.wait_for(|lost| *lost >= link.number).await;
        // As the real dialer does (`LaneDial::lost`).
        if link.is_denied() {
            self.0
                .refusals
                .send_replace(Some(NetworkError::AccessDenied));
        }
    }

    async fn close(&mut self) -> Result<(), DialError> {
        self.0.closes.send_modify(|closes| *closes += 1);
        Ok(())
    }
}

type Opened = Result<(u32, PathKind), ForwardError>;
pub(super) type Opens = mpsc::Sender<Reply<u32>>;

/// Runs `script` beside the lane loop over the fake until both end; the script stops
/// the loop through the sender it is given, or by returning.
pub(super) async fn with_lane<Script>(
    world: &Rc<World>,
    script: impl FnOnce(Opens, oneshot::Sender<()>) -> Script,
) where
    Script: Future<Output = Option<oneshot::Sender<()>>>,
{
    let (opens, requests) = mpsc::channel::<Reply<u32>>(4);
    let (stop, stopped) = oneshot::channel::<()>();
    let built = Rc::clone(world);
    let build = move || {
        built.owners.set(built.owners.get() + 1);
        StandbyOwner::new(
            FakeDialer(Rc::clone(&built)),
            MissingYggDialer,
            Mode::Signal,
            PolicyConfig::default(),
        )
        .expect("the default path policy is valid")
    };
    let serve = serve_opens(
        requests,
        async {
            let _ = stopped.await;
        },
        world.refusals.subscribe(),
        build,
        world.paths.clone(),
    );
    let driven = async {
        if let Some(stop) = script(opens, stop).await {
            let _ = stop.send(());
        }
    };
    tokio::join!(serve, driven);
}

async fn request(opens: &Opens) -> oneshot::Receiver<Opened> {
    let (reply, answer) = oneshot::channel();
    opens.send(reply).await.expect("the lane takes the open");
    answer
}

pub(super) async fn open(opens: &Opens) -> Opened {
    request(opens)
        .await
        .await
        .expect("the lane answers the open")
}

#[tokio::test(start_paused = true)]
async fn opens_share_one_link_and_a_lost_link_is_dialed_again_by_the_next_open() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        assert_eq!(script.dials(), 1);
        script.cut_links();
        let before = Instant::now();
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        assert_eq!(before.elapsed(), Duration::ZERO, "dialed at once");
        assert_eq!(script.live_links(), 1, "the lost link was released");
        Some(stop)
    })
    .await;
    assert_eq!(world.live_links(), 0, "the stop released the link");
}

/// Waits until the fake has dialed `count` times.
async fn dialed(world: &World, count: u32) {
    let mut dials = world.dials.subscribe();
    dials
        .wait_for(|dials| *dials == count)
        .await
        .expect("the lane dials");
}

#[tokio::test(start_paused = true)]
async fn a_session_without_paths_is_kept_for_its_streams_until_it_ends() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        script.lose_paths();
        dialed(&script, 2).await;
        assert_eq!(script.live_links(), 2, "the stream's session stays");
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        assert_eq!(script.live_links(), 2, "a newer stream cuts no older one");
        // The older connection ends; the idle lane releases its session. Under paused time the
        // sleep ends only once the lane has nothing left to do.
        script.close_link(1);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(script.live_links(), 1);
        Some(stop)
    })
    .await;
    assert_eq!(world.live_links(), 0);
}

#[tokio::test(start_paused = true)]
async fn an_idle_lane_holds_one_session_after_a_loss_and_a_redial() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        script.cut_links();
        dialed(&script, 2).await;
        assert_eq!(script.live_links(), 1, "the ended session was released");
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_lane_keeps_no_more_than_two_sessions() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        for number in 2..=3 {
            script.lose_paths();
            dialed(&script, number).await;
            assert_eq!(script.live_links(), 2, "an idle lane, before the open");
            assert_eq!(open(&opens).await, Ok((number, PathKind::Native)));
            assert_eq!(script.live_links(), 2);
        }
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_denial_of_a_served_session_drops_the_owner_and_nothing_redials() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        script.deny_links();
        // Virtual time, long past every backoff: a kept owner would have dialed.
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!((script.dials(), script.closes()), (1, 1));
        assert_eq!(script.live_links(), 0);
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_denial_of_an_unserved_redial_drops_the_owner_and_nothing_redials() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        script.lose_paths();
        dialed(&script, 2).await;
        // Only the dialer learns of this one: no held session has ended.
        script.denied.set(2);
        script.lose_paths();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!((script.dials(), script.closes()), (2, 1));
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_background_dial_that_is_refused_is_not_repeated_before_the_next_open() {
    for refusal in [NetworkError::AccessDenied, NetworkError::Capacity] {
        let world = World::new(Next::Link);
        let script = Rc::clone(&world);
        with_lane(&world, |opens, stop| async move {
            assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
            script.next.set(Next::Refuse(refusal));
            script.cut_links();
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!((script.dials(), script.closes()), (2, 1), "{refusal:?}");
            script.next.set(Next::Link);
            assert_eq!(open(&opens).await, Ok((3, PathKind::Native)));
            Some(stop)
        })
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_link_lost_while_idle_is_redialed_until_the_owner_is_spent() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        script.next.set(Next::Fail);
        script.cut_links();
        let mut closes = script.closes.subscribe();
        closes
            .wait_for(|closes| *closes == 1)
            .await
            .expect("the spent owner is closed");
        // The ordinary budget of six attempts, the successful one included.
        assert_eq!(script.dials(), 6);
        script.next.set(Next::Link);
        assert_eq!(open(&opens).await, Ok((7, PathKind::Native)));
        assert_eq!(script.owners.get(), 2);
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_spent_owner_answers_unavailable_and_the_next_open_builds_another() {
    let world = World::new(Next::Fail);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        for round in 1..=2 {
            assert_eq!(open(&opens).await, Err(ForwardError::PathUnavailable));
            assert_eq!(script.dials(), 6 * round);
            assert_eq!(script.owners.get(), round);
            assert_eq!(script.closes(), round);
        }
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_peer_ends_at_the_open_bound_and_the_owner_is_kept() {
    let world = World::new(Next::Silent);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        let before = Instant::now();
        assert_eq!(open(&opens).await, Err(ForwardError::Deadline));
        assert!(before.elapsed() >= DIAL_BUDGET);
        assert!(before.elapsed() < DIAL_BUDGET + Duration::from_secs(1));
        assert_eq!((script.owners.get(), script.closes()), (1, 0));
        assert_eq!(script.dials(), 5);
        // The kept owner runs out inside this open and is replaced once.
        assert_eq!(open(&opens).await, Err(ForwardError::Deadline));
        assert_eq!((script.owners.get(), script.closes()), (2, 1));
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_typed_refusal_answers_at_once_and_drops_the_owner() {
    for (refusal, expected) in [
        (NetworkError::AccessDenied, ForwardError::AccessDenied),
        (NetworkError::Capacity, ForwardError::Capacity),
        (NetworkError::Closed, ForwardError::PathUnavailable),
    ] {
        let world = World::new(Next::Refuse(refusal));
        let script = Rc::clone(&world);
        with_lane(&world, |opens, stop| async move {
            let before = Instant::now();
            assert_eq!(open(&opens).await, Err(expected));
            assert_eq!(before.elapsed(), Duration::ZERO, "{refusal:?}");
            assert_eq!((script.dials(), script.closes()), (1, 1), "{refusal:?}");
            script.next.set(Next::Link);
            assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
            Some(stop)
        })
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_refusal_noted_before_an_open_does_not_answer_it() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        script
            .refusals
            .send_replace(Some(NetworkError::AccessDenied));
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_stream_that_ends_the_link_releases_it_before_the_answer() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        script.refuse_open.set(Some(ForwardError::AccessDenied));
        assert_eq!(open(&opens).await, Err(ForwardError::AccessDenied));
        assert_eq!((script.live_links(), script.closes()), (0, 1));
        script.refuse_open.set(None);
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_stop_during_a_dial_ends_the_loop_at_once_and_drops_the_answer() {
    let world = World::new(Next::Silent);
    let script = Rc::clone(&world);
    let before = Instant::now();
    with_lane(&world, |opens, stop| async move {
        let answer = request(&opens).await;
        let mut dials = script.dials.subscribe();
        dials
            .wait_for(|dials| *dials == 1)
            .await
            .expect("the dial starts");
        stop.send(()).expect("the loop listens for its stop");
        assert!(answer.await.is_err(), "the open is not answered");
        None
    })
    .await;
    assert_eq!(before.elapsed(), Duration::ZERO);
    assert_eq!(world.closes(), 1, "the owner was closed");
}

#[tokio::test(start_paused = true)]
async fn a_full_list_gives_up_an_ended_session_before_one_that_is_open() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        script.lose_paths();
        dialed(&script, 2).await;
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        script.lose_paths();
        tokio::time::sleep(Duration::from_millis(1)).await;
        let answer = request(&opens).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        // The second session ends while the open waits for the third.
        script.close_link(2);
        assert_eq!(answer.await, Ok(Ok((3, PathKind::Native))));
        assert_eq!(*script.live.borrow(), BTreeSet::from([1, 3]));
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_queued_open_whose_caller_gave_up_never_dials() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        drop(request(&opens).await);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!((script.owners.get(), script.dials()), (0, 0));
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_running_open_is_given_up_with_its_caller_and_the_owner_stays() {
    let world = World::new(Next::Silent);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        let answer = request(&opens).await;
        dialed(&script, 1).await;
        drop(answer);
        let before = Instant::now();
        assert_eq!(open(&opens).await, Err(ForwardError::Deadline));
        assert!(
            before.elapsed() < DIAL_BUDGET + Duration::from_secs(1),
            "the next open did not wait out the abandoned one"
        );
        assert_eq!((script.owners.get(), script.closes()), (1, 0));
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_refusal_noted_as_the_open_bound_ends_still_drops_the_owner() {
    let world = World::new(Next::Silent);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        // The fifth attempt runs from 19.5 s: its note and the bound fall in one poll.
        script
            .next
            .set(Next::RefuseAt(Instant::now() + DIAL_BUDGET));
        assert_eq!(open(&opens).await, Err(ForwardError::Deadline));
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(script.closes(), 1, "the refused owner was dropped");
        Some(stop)
    })
    .await;
}

#[test]
fn every_owner_outcome_and_dial_refusal_has_its_present_error() {
    for (spent, expected) in [
        (StandbyError::Exhausted, Some(ForwardError::PathUnavailable)),
        (
            StandbyError::Unavailable,
            Some(ForwardError::PathUnavailable),
        ),
        (StandbyError::Closed, None),
    ] {
        assert_eq!(owner_error(spent), expected, "{spent:?}");
    }
    let kind = FailureKind::Closed;
    for (refusal, expected) in [
        (NetworkError::AccessDenied, ForwardError::AccessDenied),
        (NetworkError::Deadline, ForwardError::Deadline),
        (NetworkError::Capacity, ForwardError::Capacity),
        (NetworkError::Closed, ForwardError::PathUnavailable),
        (NetworkError::PeerMismatch, ForwardError::PathUnavailable),
        (NetworkError::InvalidAddress, ForwardError::PathUnavailable),
        (
            NetworkError::NativePath { kind },
            ForwardError::PathUnavailable,
        ),
    ] {
        assert_eq!(forward_error(refusal), expected, "{refusal:?}");
    }
}

/// The two sides of one standby lane over fakes, served while `script` runs.
pub(super) async fn with_standby_lane<Script>(
    native: &Rc<World>,
    standby: &Rc<World>,
    script: impl FnOnce(Opens) -> Script,
) where
    Script: Future<Output = ()>,
{
    let (built, side) = (Rc::clone(native), Rc::clone(standby));
    let build = move || {
        StandbyOwner::new(
            FakeDialer(Rc::clone(&built)),
            FakeDialer(Rc::clone(&side)),
            Mode::Standby,
            PolicyConfig::default(),
        )
        .expect("the default path policy is valid")
        .on_demand()
    };
    let (opens, requests) = mpsc::channel::<Reply<u32>>(4);
    let (stop, stopped) = oneshot::channel::<()>();
    let serve = serve_opens(
        requests,
        async {
            let _ = stopped.await;
        },
        native.refusals.subscribe(),
        build,
        native.paths.clone(),
    );
    let driven = async {
        script(opens).await;
        drop(stop);
    };
    tokio::join!(serve, driven);
}

/// Turns red if the standby that native replaced is cut while a stream holds it, dialed
/// beside native, or kept once its streams are gone.
#[tokio::test(start_paused = true)]
async fn a_replaced_standby_is_kept_for_its_streams_and_then_let_go() {
    let (native, standby) = (World::new(Next::Fail), World::new(Next::Link));
    let (script_native, script_standby) = (Rc::clone(&native), Rc::clone(&standby));
    with_standby_lane(&native, &standby, |opens| async move {
        let (native, standby) = (script_native, script_standby);
        // The first native attempt has failed: the standby serves.
        assert_eq!(open(&opens).await, Ok((1, PathKind::Yggdrasil)));
        native.next.set(Next::Link);
        // Virtual time, long past the backoff and the hold.
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(standby.live_links(), 1, "its stream is open");
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        assert_eq!((native.live_links(), standby.live_links()), (1, 1));
        assert_eq!(standby.dials(), 1, "no standby beside native");
        standby.users.borrow_mut().clear();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!((native.live_links(), standby.live_links()), (1, 0));
    })
    .await;
}

/// Turns red if a full pool drops an owner whose standby holds a link, or fails an open that
/// the standby serves.
#[tokio::test(start_paused = true)]
async fn a_full_pool_beside_a_standby_link_drops_nothing_and_fails_no_open() {
    let (native, standby) = (World::new(Next::Fail), World::new(Next::Link));
    let script_native = Rc::clone(&native);
    let script_standby = Rc::clone(&standby);
    with_standby_lane(&native, &standby, |opens| async move {
        let (native, standby) = (script_native, script_standby);
        assert_eq!(open(&opens).await, Ok((1, PathKind::Yggdrasil)));
        // The standby has the last slot: every further native attempt finds none.
        native.next.set(Next::Refuse(NetworkError::Capacity));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(native.dials() > 1, "native attempts went on");
        assert_eq!(open(&opens).await, Ok((1, PathKind::Yggdrasil)));
        assert_eq!((native.closes(), standby.dials()), (0, 1), "one owner");
    })
    .await;
}
