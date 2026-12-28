use std::sync::atomic::Ordering::SeqCst;

use super::{Directory, Raw, address, asked, befriend, contact, followed, within};
use crate::bridge::{ContactFollowedView, FollowResult};
use crate::core::{DisplayName, state};
use crate::runtime::RequestAction::{Accept, Read};

#[tokio::test]
async fn an_offer_cannot_take_a_request_key_awaiting_durable_acceptance() {
    let directory = Directory::default();
    let (home, mut app, own) = asked(&directory).await;
    let mut old = Raw::start(&directory, 214, 1, own).await;
    let requester = Raw::unlisted(214, 2, own).await;
    befriend(&mut app, old.key).await;
    let talk = old.talk(own).await;
    let inbox = state::AddressId::new(1);
    let requests = app.handle.requests();
    requester.refused(&directory, own).await;
    within(async {
        loop {
            let view = requests.apply(inbox, Read).await.expect("request inbox");
            if view.rows.iter().any(|row| row.key == requester.key) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;

    app.journal.held.store(true, SeqCst);
    let name = DisplayName::new("Requester").expect("valid name");
    let sender = requests.clone();
    let acceptance = sender.apply(inbox, Accept(requester.key, name));
    let challenge = async {
        while !requests
            .apply(inbox, Read)
            .await
            .expect("request inbox")
            .accepting
        {
            tokio::task::yield_now().await;
        }
        // Only the reservation protects this key until the new contact is published.
        old.offer(own, requester.key);
        talk.signal().await;
        assert_eq!(
            followed(&mut app).await,
            ContactFollowedView {
                address_id: address(1),
                contact_id: contact(1),
                result: FollowResult::RefusedOtherContact,
            }
        );
        app.journal.release();
    };
    let (answer, ()) = within(async { tokio::join!(acceptance, challenge) }).await;
    let view = answer.expect("request accepted");
    assert!(!view.accepting && view.rows.is_empty());
    within(app.handle.shutdown()).await;
    assert_eq!(home.offered_to(1).await, None);
    assert_eq!(home.keys_of_contact().await, (vec![old.key], old.key));
    old.gone().await;
    requester.gone().await;
}
