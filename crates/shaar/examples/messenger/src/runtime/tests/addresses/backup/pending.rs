//! The acceptance that waits for durability: the export refusal, a fatal
//! journal failure, and several pending acceptances at once.

use std::sync::atomic::Ordering::SeqCst;

use super::*;
use crate::bridge::ShareCodeText;
use crate::runtime::RequestAction::{Accept, Read};

/// One running address whose journal holds one request row and a held journal
/// with an acceptance in flight; the reply is still waiting for durability.
async fn accepting(
    journal: &Arc<TestJournal>,
    case: u8,
) -> (
    Installation,
    Arc<TestKeys>,
    state::AddressId,
    PeerKey,
    PeerKey,
    tokio::task::JoinHandle<Result<crate::runtime::RequestView, crate::bridge::ErrorCode>>,
) {
    let keys = Arc::<TestKeys>::default();
    let mut model = saved_addresses(&keys, &[(1, "Home", RunState::Running)]).await;
    let address = state::AddressId::new(1);
    let host = model.address(address).unwrap().key();
    let key = crate::runtime::tests::key(case, 1);
    model
        .apply(Command::ObserveRequest {
            address,
            key,
            first: 23,
        })
        .unwrap();
    save(journal, &model);
    journal.release();
    let source = Installation::over(Arc::clone(&keys), Arc::clone(journal)).await;
    assert!(source.net.places(host).is_some());
    journal.held.store(true, SeqCst);
    let requests = source.app.handle.requests();
    let sender = requests.clone();
    let accept =
        tokio::spawn(async move { sender.apply(address, Accept(key, named("New"))).await });
    within(async {
        while !requests.apply(address, Read).await.unwrap().accepting {
            assert!(!accept.is_finished());
            settle().await;
        }
    })
    .await;
    assert!(!accept.is_finished());
    (source, keys, address, host, key, accept)
}

#[tokio::test(start_paused = true)]
async fn an_export_cut_by_the_shutdown_is_cancelled_only_while_no_file_was_touched() {
    for replacement in [false, true] {
        let (installation, _, _) = source().await;
        let before = lock(&installation.picker.saved).clone();
        installation.picker.save_barrier.send_replace(0);
        let keys = installation.keys();
        let exporting = tokio::spawn(async move { keys.export(secret("pw")).await });
        let mut barrier = installation.picker.save_barrier.subscribe();
        barrier
            .wait_for(|step| *step >= 1)
            .await
            .map(drop)
            .expect("save reached its barrier");
        if replacement {
            installation.picker.save_barrier.send_replace(2);
            barrier
                .wait_for(|step| *step >= 3)
                .await
                .map(drop)
                .expect("replacement was recorded");
        }

        within(installation.app.handle.shutdown()).await;
        let outcome = match replacement {
            true => KeysError::SaveUnknown,
            false => KeysError::Cancelled,
        };
        assert_eq!(
            within(exporting).await.expect("export task ends"),
            Err(outcome)
        );
        let saved = lock(&installation.picker.saved);
        assert_eq!(saved.len(), before.len() + usize::from(replacement));
        assert_eq!(&saved[..before.len()], before.as_slice());
        if replacement {
            assert!(
                !saved[before.len()].is_empty(),
                "the export wrote bytes before its reply"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_fatal_journal_failure_blocks_export_but_the_retained_frames_agree_with_the_live_model() {
    let journal = Arc::<TestJournal>::default();
    let (source, keys, address, host, key, accept) = accepting(&journal, 191).await;
    // The typed refusal repeats while the acceptance is not durable, and no
    // file is written.
    assert_eq!(source.export("pw").await, Err(KeysError::AcceptancePending));
    assert_eq!(source.export("pw").await, Err(KeysError::AcceptancePending));
    assert!(lock(&source.picker.saved).is_empty());
    journal.lose();
    // The reply still arrives after the fatal failure, with the warning that
    // the acceptance may only live in retained frames.
    let view = within(accept).await.unwrap().unwrap();
    assert!(!view.accepting);
    assert_eq!(view.may_be_accepted_on_restart, vec![key]);
    assert!(view.rows.is_empty());
    assert!(!source.net.allowed(host).contains(&key));
    // Export stays blocked after the failure: durability was never confirmed.
    assert_eq!(source.export("pw").await, Err(KeysError::AcceptancePending));
    assert!(lock(&source.picker.saved).is_empty());
    // Nothing was rolled back, and `append` wrote through the hold: the
    // retained frames agree with the live model. The row is gone, the
    // contact is there.
    let saved = journal
        .saved()
        .await
        .model
        .expect("the acceptance was appended");
    assert!(saved.requests.is_empty());
    let retained = Model::from_snapshot(saved).unwrap();
    let contact = retained.contacts_of(address).next().unwrap();
    assert_eq!(contact.keys().current(), key);
    assert_eq!(contact.trust(), TrustState::Accepted);
    assert!(
        retained
            .address(address)
            .unwrap()
            .requests()
            .first(key)
            .is_none()
    );
    within(source.app.handle.shutdown()).await;
    // A restart over the same keys replays the retained frames and agrees
    // with the live model again.
    let recovered = Installation::over(keys, Arc::clone(&journal)).await;
    let requests = recovered.app.handle.requests();
    let view = requests.apply(address, Read).await.unwrap();
    assert!(!view.accepting);
    assert!(view.rows.is_empty());
    let model = recovered.model().await;
    let contact = model.contacts_of(address).next().unwrap();
    assert_eq!(contact.keys().current(), key);
    assert_eq!(contact.trust(), TrustState::Accepted);
    assert!(
        model
            .address(address)
            .unwrap()
            .requests()
            .first(key)
            .is_none()
    );
    within(recovered.app.handle.shutdown()).await;
}

#[tokio::test(start_paused = true)]
async fn pending_acceptances_are_tracked_per_address_and_export_waits_for_all() {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(
        &keys,
        &[
            (1, "Home", RunState::Running),
            (2, "Away", RunState::Running),
        ],
    )
    .await;
    let (first, second) = (state::AddressId::new(1), state::AddressId::new(2));
    let hosts: Vec<_> = [first, second]
        .into_iter()
        .map(|address| model.address(address).unwrap().key())
        .collect();
    for (address, case) in [(first, 191), (second, 192)] {
        model
            .apply(Command::ObserveRequest {
                address,
                key: crate::runtime::tests::key(case, 1),
                first: 23,
            })
            .unwrap();
    }
    save(&journal, &model);
    journal.release();
    let source = Installation::over(keys, journal.clone()).await;
    journal.held.store(true, SeqCst);
    let requests = source.app.handle.requests();
    let one = requests.clone();
    let accept_one = tokio::spawn(async move {
        one.apply(
            first,
            Accept(crate::runtime::tests::key(191, 1), named("First")),
        )
        .await
    });
    within(async {
        while !requests.apply(first, Read).await.unwrap().accepting {
            assert!(!accept_one.is_finished());
            settle().await;
        }
    })
    .await;
    assert_eq!(source.export("pw").await, Err(KeysError::AcceptancePending));
    // The first acceptance's frame is in the journal even though the hold
    // keeps it from becoming durable; capture its revision while everything
    // is still held.
    let first_revision = journal.revision();
    // A second acceptance may be under way at the same time, on its own
    // address, while the first is still pending: start it and observe it
    // before anything becomes durable.
    let two = requests.clone();
    let accept_two = tokio::spawn(async move {
        two.apply(
            second,
            Accept(crate::runtime::tests::key(192, 1), named("Second")),
        )
        .await
    });
    within(async {
        while !requests.apply(second, Read).await.unwrap().accepting {
            assert!(!accept_two.is_finished());
            settle().await;
        }
    })
    .await;
    assert!(!accept_two.is_finished());
    assert_eq!(source.export("pw").await, Err(KeysError::AcceptancePending));
    // Only the first acceptance becomes durable; its reply waits for exactly
    // that, while the second is still under way.
    journal.release_to(first_revision);
    let one_view = within(accept_one).await.unwrap().unwrap();
    assert!(!one_view.accepting && one_view.rows.is_empty());
    // The export still waits: the second acceptance is not durable yet.
    assert_eq!(source.export("pw").await, Err(KeysError::AcceptancePending));
    assert!(lock(&source.picker.saved).is_empty());
    assert!(!accept_two.is_finished());
    journal.release();
    let two_view = within(accept_two).await.unwrap().unwrap();
    assert!(!two_view.accepting && two_view.rows.is_empty());
    // The export waits for every pending acceptance, then goes through once.
    assert_eq!(source.export("pw").await, Ok(()));
    for (host, case) in hosts.iter().zip([191u8, 192u8]) {
        assert!(
            source
                .net
                .allowed(*host)
                .contains(&crate::runtime::tests::key(case, 1))
        );
    }
    let saved = journal.saved().await.model.unwrap();
    assert!(saved.requests.is_empty());
    assert_eq!(saved.contacts.len(), 2);
    let file = lock(&source.picker.saved)[0].clone();
    let target = Installation::empty().await;
    let report = target.import(&file, "pw").await.unwrap();
    assert_eq!((report.addresses, report.contacts), (2, 2));
    within(source.app.handle.shutdown()).await;
    within(target.app.handle.shutdown()).await;
}

#[tokio::test(start_paused = true)]
async fn a_contact_added_by_hand_holds_the_export_until_it_is_saved() {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let model = saved_addresses(&keys, &[(1, "Home", RunState::Running)]).await;
    save(&journal, &model);
    journal.release();
    let mut source = Installation::over(keys, Arc::clone(&journal)).await;
    journal.held.store(true, SeqCst);
    let friend = crate::runtime::tests::key(193, 1);
    source.app.send(Action::ContactAdd {
        address_id: page_id("1"),
        code: ShareCodeText::new(&friend.to_share_code()).expect("the code is valid"),
        name: named("New"),
    });
    source.app.quiet().await;
    assert_eq!(source.export("pw").await, Err(KeysError::AcceptancePending));
    assert!(lock(&source.picker.saved).is_empty());
    journal.release();
    source.app.quiet().await;
    assert_eq!(source.export("pw").await, Ok(()));
    within(source.app.handle.shutdown()).await;
}
