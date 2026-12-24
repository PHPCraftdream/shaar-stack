//! Both sides of a pair offering: one trial remains, whatever arrives and however late.

use super::*;

async fn offers_at_once(lower_role: Role, loser_reads_first: bool) {
    let (one, two) = (identity(0xd1), identity(0xd2));
    let (low, high) = if public(&one).as_bytes() < public(&two).as_bytes() {
        (one, two)
    } else {
        (two, one)
    };
    let (low_key, high_key) = (public(&low), public(&high));
    let (low_bytes, high_bytes) = (*low_key.as_bytes(), *high_key.as_bytes());
    let higher_role = match lower_role {
        Role::Hard => Role::Easy,
        Role::Easy => Role::Hard,
    };
    let (low_socket, low_address) = loopback().await;
    let (high_socket, high_address) = loopback().await;
    let trials = LaneTrials::new();
    let low_sink = HitSink::over(handover(&low, high_key), trials.sender());
    let (high_sink, mut served) = HitSink::channel(handover(&high, low_key));

    let low_lane = Scripted::new(
        lower_role,
        delivering(low_sink, low_socket, high_address, Some(high_key)),
    );
    let high_lane = Scripted::new(higher_role, instant_trial());
    let (low_book, high_book) = (TrialBook::default(), TrialBook::default());
    let gate = AdmissionGate::new();
    let offers = LaneOffers::new(
        low_book.clone(),
        members(&[high_bytes]),
        gate.clone(),
        trials,
    );
    let mut low_dial = SprayDial::for_lane(low_lane.clone(), offers);
    let offers = LaneOffers::new(
        high_book.clone(),
        members(&[low_bytes]),
        gate,
        LaneTrials::new(),
    );
    let mut high_dial = SprayDial::for_lane(high_lane.clone(), offers);
    let mut low_answers = Scripted::new(lower_role, instant_trial());
    low_answers.pairs = Some((low_book, low_bytes));
    let mut high_answers = Scripted::new(
        higher_role,
        delivering(high_sink, high_socket, low_address, None),
    );
    high_answers.pairs = Some((high_book, high_bytes));
    // Each device has one right for its hard side, whichever half is the hard one.
    low_answers.hard = low_lane.hard.clone();
    high_answers.hard = high_lane.hard.clone();
    let mut low_responder = Spray::new(low_answers.clone());
    let mut high_responder = Spray::new(high_answers.clone());

    let (low_out, mut low_offers) = mpsc::unbounded_channel();
    let (high_out, mut high_offers) = mpsc::unbounded_channel();
    let (to_low, from_high) = mpsc::unbounded_channel();
    let (to_high, from_low) = mpsc::unbounded_channel();
    let mut low_link = Link {
        out: low_out,
        inbound: from_high,
    };
    let mut high_link = Link {
        out: high_out,
        inbound: from_low,
    };
    let mut reply_to_low = Link {
        out: to_low,
        inbound: mpsc::unbounded_channel().1,
    };
    let mut reply_to_high = Link {
        out: to_high,
        inbound: mpsc::unbounded_channel().1,
    };
    // Both Offers are out before either responder reads one.
    let exchange = async {
        let of_low = low_offers.recv().await.expect("the lower side offers");
        let of_high = high_offers.recv().await.expect("the higher side offers");
        if loser_reads_first {
            low_responder
                .handle(&of_high, high_bytes, &mut reply_to_high)
                .await;
        }
        high_responder
            .handle(&of_low, low_bytes, &mut reply_to_low)
            .await;
        if !loser_reads_first {
            low_responder
                .handle(&of_high, high_bytes, &mut reply_to_high)
                .await;
        }
    };
    let (low_began, high_began, ()) = tokio::join!(
        attempt(&mut low_dial, &mut low_link, high_bytes, 1),
        attempt(&mut high_dial, &mut high_link, low_bytes, 1),
        exchange,
    );
    assert!(low_began, "the lower key keeps its Offer");
    assert!(!high_began, "the higher key yields");

    timeout(WAIT, low_dial.ready())
        .await
        .expect("the session reaches the offering lane");
    let session = low_dial.take_session().expect("an open session");
    let other = timeout(WAIT, served.recv())
        .await
        .expect("the yielding side gets the session")
        .expect("a session");
    timeout(WAIT, session.echo_bi_for_tests(&other, b"one trial"))
        .await
        .expect("the yielding side serves a stream of it");

    let starts = [&low_lane, &low_answers, &high_lane, &high_answers].map(Scripted::starts);
    assert_eq!(starts, [1, 0, 0, 1], "the two halves of one trial");
    // The yielding side had its trial with this contact.
    let mut model = Model::new(true);
    assert!(!attempt(&mut high_dial, &mut model, low_bytes, 2).await);
    assert_eq!(model.offers(), 0);
}

#[tokio::test]
async fn two_peers_that_offer_at_once_run_one_trial_that_reaches_the_offering_lane() {
    offers_at_once(Role::Hard, true).await;
    offers_at_once(Role::Easy, false).await;
}

/// A lane's trial that counts how often it was built.
fn counted() -> (Script, Arc<AtomicUsize>) {
    let starts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&starts);
    let script: Script = Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {})
    });
    (script, starts)
}

/// The contact sends its own Offer to our responder, and then answers ours.
struct OfferingAnswerer {
    responder: Spray<Scripted>,
    contact: [u8; 32],
    model: Model,
    replies: Link,
}

impl PunchLink for OfferingAnswerer {
    async fn send(&self, _: &PunchMessage, _: Duration) -> Result<(), SendError> {
        Err(SendError::Closed)
    }

    async fn send_raw(&self, bytes: &[u8], budget: Duration) -> Result<(), SendError> {
        self.model.send_raw(bytes, budget).await
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        let offer = client_offer(1);
        self.responder
            .handle(&offer, self.contact, &mut self.replies)
            .await;
        self.model.recv_raw().await
    }
}

#[tokio::test(start_paused = true)]
async fn a_contact_that_offers_and_answers_gets_one_trial() {
    // The contact's key is the lower one, so its Offer is answered beside our own.
    let (own, contact) = ([0xff; 32], *public(&identity(1)).as_bytes());
    let book = TrialBook::default();
    let allowed = members(&[contact]);
    let gate = AdmissionGate::new();
    let (lane_script, lane_starts) = counted();
    let mut dial = lane(&book, &allowed, &gate, LaneTrials::new(), lane_script);
    let (half, half_ended) = endless();
    let mut answers = Scripted::new(Role::Easy, half);
    answers.pairs = Some((book.clone(), own));
    let mut link = OfferingAnswerer {
        responder: Spray::new(answers.clone()),
        contact,
        model: Model::new(true),
        replies: Link {
            out: mpsc::unbounded_channel().0,
            inbound: mpsc::unbounded_channel().1,
        },
    };
    assert!(!attempt(&mut dial, &mut link, contact, 1).await);
    until(|| book.is_free()).await;
    assert_eq!(answers.starts(), 1, "the contact's Offer was answered");
    assert_eq!(lane_starts.load(Ordering::SeqCst), 0, "no second trial");
    assert!(
        !half_ended.load(Ordering::SeqCst),
        "the answered half runs on"
    );
}

/// The known limit. The lower key drops the higher one's Offer, never reads its Answer and then
/// answers a later copy of that Offer.
#[tokio::test(start_paused = true)]
async fn a_lost_answer_after_a_glare_gives_the_pair_no_second_trial_for_ten_minutes() {
    let (one, two) = (
        *public(&identity(1)).as_bytes(),
        *public(&identity(2)).as_bytes(),
    );
    let (low, high) = (one.min(two), one.max(two));
    let (low_book, high_book) = (TrialBook::default(), TrialBook::default());
    let gate = AdmissionGate::new();
    let (script, _) = endless();
    let mut low_dial = lane(
        &low_book,
        &members(&[high]),
        &gate,
        LaneTrials::new(),
        script,
    );
    let (script, high_lane_starts) = counted();
    let mut high_dial = lane(
        &high_book,
        &members(&[low]),
        &gate,
        LaneTrials::new(),
        script,
    );
    // `lane` offers as the hard side, so the answering halves are easy.
    let (script, _) = endless();
    let mut low_answers = Scripted::new(Role::Easy, script);
    low_answers.pairs = Some((low_book.clone(), low));
    let (script, _) = endless();
    let mut high_answers = Scripted::new(Role::Easy, script);
    high_answers.pairs = Some((high_book.clone(), high));
    let mut low_responder = Spray::new(low_answers.clone());
    let mut high_responder = Spray::new(high_answers.clone());

    let (low_out, mut low_offers) = mpsc::unbounded_channel();
    let (high_out, mut high_offers) = mpsc::unbounded_channel();
    // Kept open and never written: the Answer to the lower side is lost.
    let (_lost, from_high) = mpsc::unbounded_channel();
    let (to_high, from_low) = mpsc::unbounded_channel();
    let mut low_link = Link {
        out: low_out,
        inbound: from_high,
    };
    let mut high_link = Link {
        out: high_out,
        inbound: from_low,
    };
    let mut lost = Link {
        out: mpsc::unbounded_channel().0,
        inbound: mpsc::unbounded_channel().1,
    };
    let mut reply_to_high = Link {
        out: to_high,
        inbound: mpsc::unbounded_channel().1,
    };
    let low_gave_up = Notify::new();
    let low_offer = async {
        let began = attempt(&mut low_dial, &mut low_link, high, 1).await;
        low_gave_up.notify_one();
        began
    };
    // Later than the lower side, so its window outlasts that one.
    let high_offer = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        attempt(&mut high_dial, &mut high_link, low, 1).await
    };
    let exchange = async {
        let of_low = low_offers.recv().await.expect("the lower side offers");
        let of_high = high_offers.recv().await.expect("the higher side offers");
        low_responder
            .handle(&of_high, high, &mut reply_to_high)
            .await;
        high_responder.handle(&of_low, low, &mut lost).await;
        low_gave_up.notified().await;
        low_responder
            .handle(&of_high, high, &mut reply_to_high)
            .await;
    };
    let (low_began, high_began, ()) = tokio::join!(low_offer, high_offer, exchange);
    assert!(!low_began, "its Offer got no Answer");
    assert!(!high_began, "its half already had the pair's trial");
    assert_eq!(high_lane_starts.load(Ordering::SeqCst), 0);
    let starts = (low_answers.starts(), high_answers.starts());
    assert_eq!(starts, (1, 1), "each side answered one Offer");
    advance(MIN_INTERVAL - Duration::from_secs(5)).await;
    for (book, peer) in [(&low_book, high), (&high_book, low)] {
        let refused = book.offer(peer, Instant::now()).err();
        assert_eq!(refused, Some("cooldown"));
    }
    advance(Duration::from_secs(5)).await;
    assert!(low_book.offer(high, Instant::now()).is_ok());
}
