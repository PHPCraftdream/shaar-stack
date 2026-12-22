//! Which dialed session gives its lane to a waiting text.

use std::time::Duration;

use super::super::limits::MAX_LANES;
use super::*;

fn contact(number: u64) -> ContactId {
    ContactId::new(number)
}

/// Bob and the contacts 2 to 7, each accepted, with a conversation of its number.
fn crowd() -> Model {
    let mut model = model();
    let name = DisplayName::new("name").expect("the name is valid");
    for number in 2..=7_u64 {
        let added = Command::AddContact {
            id: contact(number),
            address: HOME,
            conversation: ConversationId::new(number),
            name: name.clone(),
            key: PeerKey::of(&identity(0x80 + number as u8)),
        };
        model.apply(added).expect("the contact is added");
        let accepted = Command::SetTrust {
            contact: contact(number),
            trust: TrustState::Accepted,
        };
        model.apply(accepted).expect("the contact is accepted");
    }
    model
}

/// A dialed session with nothing under way, and its channel.
fn dialed(owner: &mut Owner<Seams>, number: u64) -> mpsc::Receiver<DriverCommand> {
    let (commands, inbox) = mpsc::channel(4);
    owner.sessions.talk(contact(number), HOME).session = Some(Session {
        epoch: number,
        commands,
        cut: None,
        peer: PeerKey::of(&identity(0x72)),
        dialed: true,
        ending: false,
        greeted: true,
        parted: false,
        used: Instant::now(),
        handed: HashSet::new(),
        backlog: false,
    });
    inbox
}

fn waits(owner: &mut Owner<Seams>, number: u64) {
    let conversation = ConversationId::new(number);
    let added = owner
        .history
        .insert_outgoing(conversation, mid(number), 0, body());
    added.expect("there is room");
}

#[tokio::test(start_paused = true)]
async fn only_a_session_with_nothing_under_way_gives_its_lane_away() {
    let mut owner = owner_of(crowd(), Vec::new()).await;
    // In the order of their idle time: each is older than the next.
    let mut inboxes = Vec::new();
    for number in 2..=7 {
        inboxes.push(dialed(&mut owner, number));
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    // 2 holds a text the peer has not acknowledged.
    let session = owner.sessions.live(contact(2)).expect("it is live");
    session.handed.insert(mid(2));
    // 3 owes a confirmation, 4 a text not yet durable, 5 a read mark, 6 a text.
    owner
        .sessions
        .talk(contact(3), HOME)
        .confirms
        .push_back(mid(3));
    owner.sessions.unconfirmed.push(contact(4), 999, mid(4));
    owner.not_queued(contact(5), mid(5), ConversationError::Backpressure);
    waits(&mut owner, 6);
    tokio::time::advance(Duration::from_secs(60)).await;

    // Bob has a text, waits in line, and every lane is held.
    waits(&mut owner, 1);
    owner.sessions.talk(BOB, HOME);
    owner.sessions.queue(BOB);
    owner.sessions.lines.entry(HOME).or_default().lanes = MAX_LANES;
    owner.make_room(BOB, HOME);

    let said: Vec<_> = inboxes.iter_mut().map(taken).collect();
    let none = Vec::new;
    assert_eq!(
        said,
        [
            none(),
            none(),
            none(),
            none(),
            none(),
            vec![DriverCommand::Bye],
        ]
    );
}
