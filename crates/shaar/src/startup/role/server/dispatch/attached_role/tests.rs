//! The attached lane loop over a scripted dialer, under paused time.

use std::cell::Cell;
use std::rc::Rc;

use tokio::time::Instant;

use super::*;
use crate::network::FailureKind;
use crate::path::DialError;

/// What the next dials of the fake do.
#[derive(Clone, Copy)]
enum Next {
    Link,
    Fail,
    Silent,
    Refuse(NetworkError),
}

/// The scripted world of one lane under test.
struct World {
    next: Cell<Next>,
    /// Set: opening a stream answers this error and ends the link.
    refuse_open: Cell<Option<ForwardError>>,
    owners: Cell<u32>,
    live_links: Cell<u32>,
    dials: watch::Sender<u32>,
    closes: watch::Sender<u32>,
    /// Every link numbered up to this one has closed.
    cut: watch::Sender<u32>,
    /// Every closed link numbered up to this one was denied by the peer.
    denied: Cell<u32>,
    /// Every link numbered up to this one has no path left.
    lost: watch::Sender<u32>,
    refusals: watch::Sender<Option<NetworkError>>,
}

impl World {
    fn new(next: Next) -> Rc<Self> {
        Rc::new(Self {
            next: Cell::new(next),
            refuse_open: Cell::new(None),
            owners: Cell::new(0),
            live_links: Cell::new(0),
            dials: watch::channel(0).0,
            closes: watch::channel(0).0,
            cut: watch::channel(0).0,
            denied: Cell::new(0),
            lost: watch::channel(0).0,
            refusals: watch::channel(None).0,
        })
    }

    fn dials(&self) -> u32 {
        *self.dials.borrow()
    }

    fn closes(&self) -> u32 {
        *self.closes.borrow()
    }

    /// The paths of every link go; the connections stay open.
    fn lose_paths(&self) {
        self.lost.send_replace(self.dials());
    }

    /// Every connection closes.
    fn cut_links(&self) {
        self.cut.send_replace(self.dials());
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
        self.world.live_links.set(self.world.live_links.get() - 1);
    }
}

impl LaneLink for FakeLink {
    fn is_open(&self) -> bool {
        self.number > *self.world.cut.borrow()
    }

    fn is_denied(&self) -> bool {
        self.number <= self.world.denied.get()
    }

    async fn ended(&self) {
        let mut cut = self.world.cut.subscribe();
        let _ = cut.wait_for(|cut| *cut >= self.number).await;
    }
}

impl LaneStream<u32> for FakeLink {
    async fn open(&self) -> Result<u32, ForwardError> {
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
                world.live_links.set(world.live_links.get() + 1);
                Ok(FakeLink {
                    world: Rc::clone(world),
                    number: world.dials(),
                })
            }
            Next::Fail => Err(DialError),
            Next::Silent => std::future::pending().await,
            Next::Refuse(error) => {
                world.refusals.send_replace(Some(error));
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
type Opens = mpsc::Sender<Reply<u32>>;

/// Runs `script` beside the lane loop over the fake until both end; the script stops
/// the loop through the sender it is given, or by returning.
async fn with_lane<Script>(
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

async fn open(opens: &Opens) -> Opened {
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
        assert_eq!(script.live_links.get(), 1, "the lost link was released");
        Some(stop)
    })
    .await;
    assert_eq!(world.live_links.get(), 0, "the stop released the link");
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
        assert_eq!(script.live_links.get(), 2, "the stream's session stays");
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        assert_eq!(
            script.live_links.get(),
            2,
            "a newer stream cuts no older one"
        );
        // The older connection ends; the idle lane releases its session. Under paused time the
        // sleep ends only once the lane has nothing left to do.
        script.cut.send_replace(1);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(script.live_links.get(), 1);
        Some(stop)
    })
    .await;
    assert_eq!(world.live_links.get(), 0);
}

#[tokio::test(start_paused = true)]
async fn an_idle_lane_holds_one_session_after_a_loss_and_a_redial() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        script.cut_links();
        dialed(&script, 2).await;
        assert_eq!(script.live_links.get(), 1, "the ended session was released");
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
            assert_eq!(open(&opens).await, Ok((number, PathKind::Native)));
            assert_eq!(script.live_links.get(), 2);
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
        assert_eq!(script.live_links.get(), 0);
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
        assert_eq!((script.live_links.get(), script.closes()), (0, 1));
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
