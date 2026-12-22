//! The rotation preview: the groups and warnings of each grouping, the refusals, and that
//! nothing changes.

use super::super::scripted::ScriptNet;
use super::{accept, add, app_with, page_address, page_contact, peer, preview_of, refused};
use crate::bridge::{
    Action, ErrorCode, Event, EventBody, Grouping, RequestId, RotationGroupView,
    RotationPreviewView, RotationTargetCode, RotationWarning,
};

/// Contacts by group.
type Groups<'a> = &'a [&'a [u64]];

fn partition(groups: Groups<'_>) -> Grouping {
    let group = |members: &&[u64]| members.iter().copied().map(page_contact).collect();
    Grouping::Partition(groups.iter().map(group).collect())
}

fn previewed(request: RequestId, groups: Groups<'_>, shared: bool) -> Event {
    let mut warnings = Vec::new();
    if shared {
        warnings.push(RotationWarning::SharedKey);
    }
    warnings.extend([
        RotationWarning::OldKeyStaysValid,
        RotationWarning::OfflineWindowSevenDays,
    ]);
    let groups = groups
        .iter()
        .map(|members| RotationGroupView {
            target: RotationTargetCode::Fresh,
            contacts: members.iter().copied().map(page_contact).collect(),
        })
        .collect();
    let view = RotationPreviewView {
        address_id: page_address(1),
        groups,
        warnings,
    };
    Event::answer(request, EventBody::RotationPreview(view))
}

#[tokio::test(start_paused = true)]
async fn a_preview_follows_the_grouping_and_changes_nothing() {
    let (mut app, _) = app_with(ScriptNet::default(), 1).await;
    for index in 1..=4 {
        app.ask(add(1, peer(index), "Bob")).await;
    }
    for contact in 1..=3 {
        app.ask(accept(1, contact)).await;
    }
    let revision = app.journal.revision();
    let (_, before) = app.ask(Action::PageReady).await;

    let cases: [(&[u64], Grouping, Groups<'_>, bool); 4] = [
        (&[3, 1], Grouping::OneNewKey, &[&[3, 1]], true),
        (&[3, 1], Grouping::PerContact, &[&[3], &[1]], false),
        (&[2], Grouping::OneNewKey, &[&[2]], false),
        // Groups keep their order; inside one, the order of the choice.
        (
            &[3, 1, 2],
            partition(&[&[2], &[1, 3]]),
            &[&[2], &[3, 1]],
            true,
        ),
    ];
    for (chosen, grouping, groups, shared) in cases {
        let (request, events) = app.ask(preview_of(chosen, grouping)).await;
        assert_eq!(events, [previewed(request, groups, shared)]);
    }

    let elsewhere = Action::RotationPreview {
        address_id: page_address(9),
        chosen: vec![page_contact(1)],
        grouping: Grouping::OneNewKey,
    };
    for (action, failure) in [
        (
            preview_of(&[4], Grouping::OneNewKey),
            ErrorCode::RotationRefused,
        ),
        (
            preview_of(&[1, 1], Grouping::PerContact),
            ErrorCode::RotationRefused,
        ),
        (
            preview_of(&[9], Grouping::OneNewKey),
            ErrorCode::UnknownContact,
        ),
        (
            preview_of(&[1, 2], partition(&[&[1]])),
            ErrorCode::RotationRefused,
        ),
        (
            preview_of(&[1], partition(&[&[1], &[4]])),
            ErrorCode::RotationRefused,
        ),
        (
            preview_of(&[1], partition(&[&[1], &[9]])),
            ErrorCode::UnknownContact,
        ),
        (elsewhere, ErrorCode::UnknownAddress),
    ] {
        let (request, events) = app.ask(action).await;
        assert_eq!(events, [refused(request, failure)]);
    }

    assert_eq!(app.journal.revision(), revision, "nothing changed");
    let (_, after) = app.ask(Action::PageReady).await;
    assert_eq!(after[1..], before[1..]);
}
