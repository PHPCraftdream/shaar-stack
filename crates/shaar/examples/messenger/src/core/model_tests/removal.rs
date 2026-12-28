//! Removing one contact, and the contact requests (#963): defaults, bounds, the gate,
//! acceptance and removal.

use super::errors::{
    ADDRESS_A, accept, add_address, add_contact, cid, contact_key, conv, label, name, refuse, step,
};
use crate::core::contacts::MAX_REQUESTS_PER_ADDRESS;
use crate::core::contacts::TrustState;
use crate::core::state::{
    AddressId, Bundle, BundleAddress, BundleContact, Change, Command, Model, ModelError, NextIds,
    Offered, merge,
};
use shaar::PeerKey;
use std::collections::BTreeMap;

fn remove(model: &mut Model, index: u16) -> Result<Vec<Change>, ModelError> {
    model.apply(Command::RemoveContact {
        contact: cid(index),
    })
}

#[test]
fn a_removed_contact_frees_its_ids_and_keys_and_leaves_the_others() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    add_contact(&mut model, ADDRESS_A, 2, 2);
    accept(&mut model, cid(1));
    step(
        &mut model,
        Command::AddKey {
            contact: cid(1),
            key: contact_key(3),
        },
    );
    let other = model.contact(cid(2)).cloned();

    let removed = Change::ContactRemoved { contact: cid(1) };
    assert_eq!(remove(&mut model, 1), Ok(vec![removed]));
    assert_eq!(model.check(), Ok(()));
    assert_eq!(model.contact(cid(1)), None);
    assert_eq!(model.contact(cid(2)).cloned(), other);

    // One key becomes an own address key, the other one returns with the old ids.
    step(
        &mut model,
        Command::AddAddress {
            id: AddressId::new(2),
            label: name("Address"),
            key: contact_key(3),
            key_label: label("store-2"),
        },
    );
    add_contact(&mut model, ADDRESS_A, 1, 1);
}

#[test]
fn pending_and_blocked_contacts_can_be_removed() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    add_contact(&mut model, ADDRESS_A, 2, 2);
    step(
        &mut model,
        Command::SetTrust {
            contact: cid(2),
            trust: TrustState::Blocked,
        },
    );
    for index in [1, 2] {
        assert!(remove(&mut model, index).is_ok());
        assert_eq!(model.check(), Ok(()));
    }
    assert_eq!(model.contacts_of(ADDRESS_A).count(), 0);
}

#[test]
fn removal_is_refused_for_a_redirecting_or_unknown_contact() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    accept(&mut model, cid(1));
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    let command = Command::RemoveContact { contact: cid(1) };
    assert_eq!(
        refuse(&mut model, command.clone()),
        ModelError::PhaseConflict(cid(1))
    );
    step(&mut model, Command::CancelRedirect { contact: cid(1) });
    step(&mut model, command.clone());
    assert_eq!(
        refuse(&mut model, command),
        ModelError::UnknownContact(cid(1))
    );
}

// The contact requests (#963): defaults, bounds, the gate, acceptance and removal.

fn knock(model: &mut Model, key_index: u16, first: u64) -> Result<Vec<Change>, ModelError> {
    model.apply(Command::ObserveRequest {
        address: ADDRESS_A,
        key: contact_key(key_index),
        first,
    })
}

fn logged(address: AddressId, key_index: u16) -> Change {
    Change::RequestLogged {
        address,
        key: contact_key(key_index),
    }
}

#[test]
fn requests_are_on_by_default_and_a_knock_is_recorded_once() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    assert_eq!(model.requests_on(ADDRESS_A), Ok(true));
    assert_eq!(knock(&mut model, 20, 111), Ok(vec![logged(ADDRESS_A, 20)]));
    // The same key again: the first local time wins, nothing is written.
    assert_eq!(knock(&mut model, 20, 999), Ok(Vec::new()));
    let rows: Vec<_> = model.requests_of(ADDRESS_A).unwrap().collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].first, 111);
    assert_eq!(rows[0].key, contact_key(20));
}

#[test]
fn switching_off_retains_the_rows_and_a_late_knock_is_refused() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    step(
        &mut model,
        Command::ObserveRequest {
            address: ADDRESS_A,
            key: contact_key(20),
            first: 5,
        },
    );
    assert_eq!(
        model.apply(Command::SetRequests {
            address: ADDRESS_A,
            on: false,
        }),
        Ok(vec![Change::RequestsSwitch {
            address: ADDRESS_A,
            on: false,
        }])
    );
    assert_eq!(model.requests_on(ADDRESS_A), Ok(false));
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 1);
    assert_eq!(knock(&mut model, 21, 6), Err(ModelError::RequestsOff));
    step(
        &mut model,
        Command::SetRequests {
            address: ADDRESS_A,
            on: true,
        },
    );
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 1);
}

#[test]
fn the_gate_refuses_keys_the_model_knows_and_ambiguous_ones() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, AddressId::new(2), 2);
    add_contact(&mut model, ADDRESS_A, 1, 10);
    add_contact(&mut model, AddressId::new(2), 2, 11);
    step(
        &mut model,
        Command::SetTrust {
            contact: cid(2),
            trust: TrustState::Blocked,
        },
    );
    let refused = |model: &mut Model, key: PeerKey, expected| {
        assert_eq!(
            model.apply(Command::ObserveRequest {
                address: ADDRESS_A,
                key,
                first: 1,
            }),
            Err(expected)
        );
    };
    let own = |model: &Model, id: AddressId| model.address(id).unwrap().key();
    // The own key of another address is an own key all the same. Computed before the
    // mutable borrow of the refusal call.
    let other_own_key = own(&model, AddressId::new(2));
    refused(&mut model, other_own_key, ModelError::RequestKnown);
    // A local contact of this address, pending or blocked.
    refused(&mut model, contact_key(10), ModelError::RequestKnown);
    // A cut key.
    step(
        &mut model,
        Command::CutKey {
            address: ADDRESS_A,
            key: contact_key(12),
        },
    );
    refused(&mut model, contact_key(12), ModelError::RequestKnown);
    // A spent key of a local contact.
    step(
        &mut model,
        Command::AddKey {
            contact: cid(1),
            key: contact_key(13),
        },
    );
    step(&mut model, Command::SpendKeys { contact: cid(1) });
    refused(&mut model, contact_key(13), ModelError::RequestKnown);
    // A key a local contact offers.
    step(
        &mut model,
        Command::SetOffered {
            contact: cid(1),
            offered: Some(Offered {
                target: contact_key(14),
                asker: AddressId::new(2),
            }),
        },
    );
    refused(&mut model, contact_key(14), ModelError::RequestKnown);
    // A contact of another address is an ordinary request here: the rotation facts the
    // model holds decide, so the key passes with no journal begun.
    assert_eq!(knock(&mut model, 11, 3), Ok(vec![logged(ADDRESS_A, 11)]));
    // A key nothing knows passes too.
    assert_eq!(knock(&mut model, 15, 2), Ok(vec![logged(ADDRESS_A, 15)]));
}

#[test]
fn the_rows_stop_at_32_and_never_evict() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    for index in 0..MAX_REQUESTS_PER_ADDRESS as u16 {
        assert_eq!(
            knock(&mut model, 100 + index, u64::from(index)),
            Ok(vec![logged(ADDRESS_A, 100 + index)])
        );
    }
    assert_eq!(knock(&mut model, 200, 0), Err(ModelError::TooManyRequests));
    // The first local time of every key survives: no eviction, no refresh. The rows
    // ascend by key, so the expectations are matched by key, not by position.
    let rows: Vec<_> = model.requests_of(ADDRESS_A).unwrap().collect();
    assert_eq!(rows.len(), MAX_REQUESTS_PER_ADDRESS);
    let expected: BTreeMap<_, _> = (0..MAX_REQUESTS_PER_ADDRESS as u64)
        .map(|index| (contact_key(u16::try_from(100 + index).unwrap()), index))
        .collect();
    let seen: BTreeMap<_, _> = rows.iter().map(|row| (row.key, row.first)).collect();
    assert_eq!(seen, expected);
    // A late knock of an existing key still writes nothing.
    assert_eq!(knock(&mut model, 100, 999), Ok(Vec::new()));
    let seen: BTreeMap<_, _> = model
        .requests_of(ADDRESS_A)
        .unwrap()
        .map(|row| (row.key, row.first))
        .collect();
    assert_eq!(seen, expected);
}

#[test]
fn an_acceptance_takes_the_contact_and_the_row_in_one_step() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    step(
        &mut model,
        Command::ObserveRequest {
            address: ADDRESS_A,
            key: contact_key(20),
            first: 7,
        },
    );
    add_contact(&mut model, ADDRESS_A, 1, 10);
    // A refusal of the contact half leaves the request: staged whole or not at all.
    assert_eq!(
        model.apply(Command::AcceptRequest {
            contact: cid(1),
            conversation: conv(50),
            address: ADDRESS_A,
            name: name("Ada"),
            key: contact_key(20),
        }),
        Err(ModelError::DuplicateContactId(cid(1)))
    );
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 1);
    let added = model.apply(Command::AcceptRequest {
        contact: cid(9),
        conversation: conv(50),
        address: ADDRESS_A,
        name: name("Ada"),
        key: contact_key(20),
    });
    assert_eq!(
        added,
        Ok(vec![
            Change::ContactAdded { contact: cid(9) },
            Change::RequestRemoved {
                address: ADDRESS_A,
                key: contact_key(20),
            },
        ])
    );
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 0);
    let held = model.contact(cid(9)).unwrap();
    assert_eq!(held.keys().current(), contact_key(20));
    assert_eq!(held.trust(), TrustState::Pending);
    // Without a row there is nothing to accept.
    assert_eq!(
        model.apply(Command::AcceptRequest {
            contact: cid(10),
            conversation: conv(51),
            address: ADDRESS_A,
            name: name("Ada"),
            key: contact_key(21),
        }),
        Err(ModelError::RequestUnknown)
    );
}

#[test]
fn the_rows_go_with_their_address_and_the_snapshot_round_trips() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    step(
        &mut model,
        Command::ObserveRequest {
            address: ADDRESS_A,
            key: contact_key(20),
            first: 3,
        },
    );
    step(
        &mut model,
        Command::SetRequests {
            address: ADDRESS_A,
            on: false,
        },
    );
    let snapshot = model.snapshot();
    assert_eq!(snapshot.requests.len(), 1);
    assert!(!snapshot.addresses[0].requests_on);
    assert_eq!(Model::from_snapshot(snapshot.clone()), Ok(model.clone()));
    // Reject duplicate rows before the per-address map can collapse them.
    let mut duplicate = snapshot;
    duplicate.requests.push(duplicate.requests[0]);
    assert_eq!(
        Model::from_snapshot(duplicate),
        Err(ModelError::Invariant("an address repeats a request key"))
    );
    // The rows leave with the address.
    step(&mut model, Command::RemoveAddress { address: ADDRESS_A });
    // The opaque iterator of `requests_of` compares only through its result.
    assert!(model.requests_of(ADDRESS_A).is_err());
    assert_eq!(model.check(), Ok(()));
}

/// The actual rotation facts decide: a key of a contact that is really on the move is
/// refused whatever the journal switch says, and the acceptance revalidates it while its
/// row exists.
#[test]
fn a_rotating_key_is_refused_and_the_acceptance_revalidates() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, AddressId::new(2), 2);
    add_contact(&mut model, ADDRESS_A, 1, 10);
    add_contact(&mut model, AddressId::new(2), 2, 11);
    accept(&mut model, cid(2));
    // An ordinary contact of another address: the knock passes with no journal begun.
    assert_eq!(knock(&mut model, 11, 4), Ok(vec![logged(ADDRESS_A, 11)]));
    step(&mut model, Command::BeginRedirect { contact: cid(2) });
    assert_eq!(knock(&mut model, 11, 5), Err(ModelError::RequestAmbiguous));
    assert_eq!(Model::from_snapshot(model.snapshot()), Ok(model.clone()));
    // The row stays, but the acceptance revalidates the facts and fails closed.
    let accept = Command::AcceptRequest {
        contact: cid(9),
        conversation: conv(60),
        address: ADDRESS_A,
        name: name("Ada"),
        key: contact_key(11),
    };
    assert_eq!(
        refuse(&mut model, accept.clone()),
        ModelError::RequestAmbiguous
    );
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 1);
    // The facts say ordinary again: the acceptance goes through, the row goes with it.
    step(&mut model, Command::CancelRedirect { contact: cid(2) });
    assert_eq!(
        model.apply(accept),
        Ok(vec![
            Change::ContactAdded { contact: cid(9) },
            Change::RequestRemoved {
                address: ADDRESS_A,
                key: contact_key(11),
            },
        ])
    );
    assert_eq!(model.check(), Ok(()));
}

/// A change that makes a row's key known locally takes the row away, the local record
/// winning over the knock; a cut takes it away too. The index follows every change.
#[test]
fn a_row_is_reconciled_when_a_change_makes_its_key_known() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    // A cut takes the row.
    step(
        &mut model,
        Command::ObserveRequest {
            address: ADDRESS_A,
            key: contact_key(20),
            first: 1,
        },
    );
    step(
        &mut model,
        Command::CutKey {
            address: ADDRESS_A,
            key: contact_key(20),
        },
    );
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 0);
    assert_eq!(knock(&mut model, 20, 2), Err(ModelError::RequestKnown));
    // A contact added with the key takes the row.
    step(
        &mut model,
        Command::ObserveRequest {
            address: ADDRESS_A,
            key: contact_key(21),
            first: 3,
        },
    );
    add_contact(&mut model, ADDRESS_A, 1, 21);
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 0);
    // An own key of a new address takes the row of another address.
    step(
        &mut model,
        Command::ObserveRequest {
            address: ADDRESS_A,
            key: contact_key(22),
            first: 4,
        },
    );
    step(
        &mut model,
        Command::AddAddress {
            id: AddressId::new(2),
            label: name("Address"),
            key: contact_key(22),
            key_label: label("store-2"),
        },
    );
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 0);
    assert_eq!(model.check(), Ok(()));
}

/// The index follows removals: a key that its contact has lost knocks like any unknown one.
#[test]
fn a_key_that_lost_its_contact_knocks_again() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 10);
    assert_eq!(knock(&mut model, 10, 1), Err(ModelError::RequestKnown));
    step(&mut model, Command::RemoveContact { contact: cid(1) });
    assert_eq!(knock(&mut model, 10, 1), Ok(vec![logged(ADDRESS_A, 10)]));
    assert_eq!(model.check(), Ok(()));
}

#[test]
fn an_imported_address_serves_requests_by_default() {
    let model = Model::empty();
    let bundle = Bundle {
        addresses: vec![BundleAddress {
            name: name("Home"),
            identity: shaar::identity::Identity::from_seed([9; 32]),
            contacts: Vec::new(),
            cuts: Vec::new(),
        }],
    };
    let labels = [Some(label("store-9"))];
    let next = NextIds {
        address: 1,
        contact: 1,
        conversation: 1,
    };
    let merged = merge(&model, &bundle, &labels, next, |_, _| false).unwrap();
    let imported = merged.addresses[0];
    assert_eq!(merged.model.requests_on(imported), Ok(true));
}

/// The rotation facts decide on their own: a key on the move is refused with the journal
/// begun or not, and beginning the journal changes nothing for a live row.
#[test]
fn the_journal_switch_alone_never_decides_a_knock() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, AddressId::new(2), 2);
    add_contact(&mut model, AddressId::new(2), 2, 11);
    accept(&mut model, cid(2));
    // On the move before the journal: refused.
    step(&mut model, Command::BeginRedirect { contact: cid(2) });
    assert_eq!(knock(&mut model, 11, 1), Err(ModelError::RequestAmbiguous));
    step(&mut model, Command::ExpectRotations);
    // Still refused: only the facts refuse, only the facts admit.
    assert_eq!(knock(&mut model, 11, 1), Err(ModelError::RequestAmbiguous));
    step(&mut model, Command::CancelRedirect { contact: cid(2) });
    // Ordinary again, journal begun or not.
    assert_eq!(knock(&mut model, 11, 2), Ok(vec![logged(ADDRESS_A, 11)]));
    assert_eq!(model.check(), Ok(()));
}

/// Several contacts may offer one target key: the knock stays refused until the last
/// offer is gone, and each offer is dropped by its own contact alone.
#[test]
fn one_key_may_be_offered_by_several_contacts() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 10);
    add_contact(&mut model, ADDRESS_A, 2, 11);
    let offer = |contact| Command::SetOffered {
        contact,
        offered: Some(Offered {
            target: contact_key(30),
            asker: ADDRESS_A,
        }),
    };
    step(&mut model, offer(cid(1)));
    step(&mut model, offer(cid(2)));
    assert_eq!(knock(&mut model, 30, 1), Err(ModelError::RequestKnown));
    // Dropping the first offer leaves the second one refusing.
    step(
        &mut model,
        Command::SetOffered {
            contact: cid(1),
            offered: None,
        },
    );
    assert_eq!(knock(&mut model, 30, 1), Err(ModelError::RequestKnown));
    // Removing the first contact takes only its own offer with it.
    step(&mut model, Command::RemoveContact { contact: cid(1) });
    assert_eq!(knock(&mut model, 30, 1), Err(ModelError::RequestKnown));
    // The last offer gone, the key knocks like any unknown one.
    step(&mut model, Command::RemoveContact { contact: cid(2) });
    assert_eq!(knock(&mut model, 30, 2), Ok(vec![logged(ADDRESS_A, 30)]));
    assert_eq!(model.check(), Ok(()));
}

/// Commands that cannot change which keys the model knows leave the rows alone, and the
/// reconciliation still runs after the commands that can.
#[test]
fn rows_survive_key_blind_commands_and_reconcile_on_key_changes() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    step(
        &mut model,
        Command::ObserveRequest {
            address: ADDRESS_A,
            key: contact_key(20),
            first: 1,
        },
    );
    // Key-blind commands: switch, language, a plain duplicate knock.
    step(
        &mut model,
        Command::SetLanguage {
            language: crate::core::Language::He,
        },
    );
    step(
        &mut model,
        Command::SetRequests {
            address: ADDRESS_A,
            on: false,
        },
    );
    step(
        &mut model,
        Command::SetRequests {
            address: ADDRESS_A,
            on: true,
        },
    );
    assert_eq!(knock(&mut model, 20, 999), Ok(Vec::new()));
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 1);
    // A key-changing command reconciles: a contact added with the key takes the row.
    add_contact(&mut model, ADDRESS_A, 3, 20);
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 0);
    assert_eq!(model.check(), Ok(()));
}

/// The switch off retains the rows, and the recipient command still works: the acceptance
/// of a retained row goes through and takes the row with it.
#[test]
fn an_acceptance_works_while_the_switch_is_off() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    step(
        &mut model,
        Command::ObserveRequest {
            address: ADDRESS_A,
            key: contact_key(21),
            first: 5,
        },
    );
    step(
        &mut model,
        Command::SetRequests {
            address: ADDRESS_A,
            on: false,
        },
    );
    assert_eq!(
        model.apply(Command::AcceptRequest {
            contact: cid(9),
            conversation: conv(70),
            address: ADDRESS_A,
            name: name("Ada"),
            key: contact_key(21),
        }),
        Ok(vec![
            Change::ContactAdded { contact: cid(9) },
            Change::RequestRemoved {
                address: ADDRESS_A,
                key: contact_key(21),
            },
        ])
    );
    assert_eq!(model.requests_of(ADDRESS_A).unwrap().count(), 0);
    assert_eq!(model.check(), Ok(()));
}

/// A confirmed rotation moves a contact onto the target address, and its keys become known
/// there: the rows of the target that hold them are taken with the move.
#[test]
fn a_confirmed_rotation_takes_the_target_rows() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, AddressId::new(2), 2);
    add_contact(&mut model, ADDRESS_A, 1, 10);
    accept(&mut model, cid(1));
    // The key is ordinary elsewhere: the knock on the target becomes a row.
    let other = AddressId::new(2);
    step(
        &mut model,
        Command::ObserveRequest {
            address: other,
            key: contact_key(10),
            first: 8,
        },
    );
    assert_eq!(model.requests_of(other).unwrap().count(), 1);
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    assert_eq!(model.requests_of(other).unwrap().next().unwrap().first, 8);
    step(
        &mut model,
        Command::ConfirmRotation {
            contact: cid(1),
            target: other,
        },
    );
    // The local record wins over the knock.
    assert_eq!(model.requests_of(other).unwrap().count(), 0);
    assert_eq!(model.check(), Ok(()));
}

/// An import whose contact holds a key that a knock had recorded takes the row away: the
/// local record wins over the knock, so the merge never trips the row invariant.
#[test]
fn an_import_takes_the_row_of_the_key_it_adds() {
    let mut model = Model::empty();
    let identity = shaar::identity::Identity::from_seed([8; 32]);
    step(
        &mut model,
        Command::AddAddress {
            id: ADDRESS_A,
            label: name("Home"),
            key: PeerKey::of(&identity),
            key_label: label("store-1"),
        },
    );
    assert_eq!(knock(&mut model, 22, 9), Ok(vec![logged(ADDRESS_A, 22)]));
    let bundle = Bundle {
        addresses: vec![BundleAddress {
            name: name("Imported"),
            identity,
            contacts: vec![BundleContact {
                name: name("Grace"),
                keys: vec![contact_key(22)],
                current: contact_key(22),
                spent: Vec::new(),
                trust: TrustState::Accepted,
                offered: None,
            }],
            cuts: Vec::new(),
        }],
    };
    let labels = [None];
    let next = NextIds {
        address: 2,
        contact: 1,
        conversation: 1,
    };
    let merged = merge(&model, &bundle, &labels, next, |_, _| false).unwrap();
    assert!(merged.addresses.is_empty());
    assert_eq!(merged.contacts, vec![cid(1)]);
    assert_eq!(merged.model.contact(cid(1)).unwrap().address(), ADDRESS_A);
    assert_eq!(merged.model.requests_of(ADDRESS_A).unwrap().count(), 0);
    assert_eq!(merged.model.check(), Ok(()));
}
