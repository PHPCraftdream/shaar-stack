use crate::core::DisplayName;
use crate::core::contacts::{
    ContactId, ContactPhase, ConversationId, KeyLabel, KeyLabelError, TrustState,
};
use crate::core::state::{
    AddressId, Change, Command, Model, ModelError, RunState, SNAPSHOT_VERSION,
};
use shaar::identity::Identity;
use shaar::{
    Contact as SdkContact, ContactState, Grouping, PeerKey, PlanError, RotationBounds,
    RotationRequest, RotationTarget, ServingState, plan_rotation,
};

fn key(space: u8, index: u8) -> PeerKey {
    let mut seed = [0u8; 32];
    seed[..5].copy_from_slice(&[b'M', b'O', b'D', space, index]);
    PeerKey::of(&Identity::from_seed(seed))
}
fn addr_key(index: u8) -> PeerKey {
    key(0x10, index)
}
fn contact_key(index: u16) -> PeerKey {
    let space = u8::try_from(index >> 8).unwrap();
    let low = u8::try_from(index & 0xFF).unwrap();
    key(0x20 + space, low)
}
fn name(text: &str) -> DisplayName {
    DisplayName::new(text).unwrap()
}
fn label(text: &str) -> KeyLabel {
    KeyLabel::new(text).unwrap()
}
fn cid(index: u16) -> ContactId {
    ContactId::new(u64::from(index))
}
fn conv(index: u16) -> ConversationId {
    ConversationId::new(u64::from(index))
}
const ADDRESS_A: AddressId = AddressId::new(1);
const ADDRESS_B: AddressId = AddressId::new(2);

fn step(model: &mut Model, command: Command) -> Vec<Change> {
    let changes = model.apply(command).expect("the command must apply");
    assert_eq!(model.check(), Ok(()));
    changes
}
fn refuse(model: &mut Model, command: Command) -> ModelError {
    let before = model.clone();
    let error = model
        .apply(command)
        .expect_err("the command must be refused");
    assert_eq!(
        *model, before,
        "a refused command leaves the model unchanged"
    );
    assert_eq!(model.check(), Ok(()));
    error
}
fn add_address(model: &mut Model, id: AddressId, key_index: u8) {
    let store = format!("store-{}", id.get());
    step(
        model,
        Command::AddAddress {
            id,
            label: name("Address"),
            key: addr_key(key_index),
            key_label: label(&store),
        },
    );
}
fn add_address_named(
    model: &mut Model,
    id: AddressId,
    key_index: u8,
    text: &str,
    store: &str,
) -> Vec<Change> {
    step(
        model,
        Command::AddAddress {
            id,
            label: name(text),
            key: addr_key(key_index),
            key_label: label(store),
        },
    )
}
fn add_contact(model: &mut Model, address: AddressId, index: u16, key_index: u16) {
    let text = format!("Contact {}", index);
    named_contact(model, index, address, index, &text, key_index);
}
fn named_contact(
    model: &mut Model,
    id: u16,
    address: AddressId,
    conversation: u16,
    text: &str,
    key_index: u16,
) -> Vec<Change> {
    step(
        model,
        Command::AddContact {
            id: cid(id),
            address,
            conversation: conv(conversation),
            name: name(text),
            key: contact_key(key_index),
        },
    )
}
fn accept(model: &mut Model, contact: ContactId) -> Vec<Change> {
    step(
        model,
        Command::SetTrust {
            contact,
            trust: TrustState::Accepted,
        },
    )
}
fn want(model: &mut Model, address: AddressId, wanted: RunState) -> Vec<Change> {
    step(model, Command::SetWanted { address, wanted })
}
fn observe(model: &mut Model, address: AddressId, serving: ServingState) -> Vec<Change> {
    step(model, Command::ObserveServing { address, serving })
}
fn rename_address(model: &mut Model, address: AddressId, text: &str) -> Vec<Change> {
    step(
        model,
        Command::RenameAddress {
            address,
            label: name(text),
        },
    )
}
fn rename_contact(model: &mut Model, contact: ContactId, text: &str) -> Vec<Change> {
    step(
        model,
        Command::RenameContact {
            contact,
            name: name(text),
        },
    )
}
fn add_key(model: &mut Model, contact: ContactId, key_index: u16) -> Vec<Change> {
    step(
        model,
        Command::AddKey {
            contact,
            key: contact_key(key_index),
        },
    )
}
fn current_key(model: &mut Model, contact: ContactId, key_index: u16) -> Vec<Change> {
    step(
        model,
        Command::SetCurrentKey {
            contact,
            key: contact_key(key_index),
        },
    )
}

#[test]
fn add_address_starts_stopped() {
    let mut model = Model::empty();
    assert_eq!(model.check(), Ok(()));
    let changes = add_address_named(&mut model, ADDRESS_A, 1, "Home", "store-a");
    assert_eq!(changes, vec![Change::AddressAdded { address: ADDRESS_A }]);
    let address = model.address(ADDRESS_A).unwrap();
    assert_eq!(address.id(), ADDRESS_A);
    assert_eq!(address.label(), &name("Home"));
    assert_eq!(address.key(), addr_key(1));
    assert_eq!(address.key_label(), &label("store-a"));
    assert_eq!(address.wanted(), RunState::Stopped);
    assert_eq!(address.serving(), ServingState::Stopped);
    assert_eq!(model.addresses().count(), 1);
}

#[test]
fn rename_address_reports_only_a_change() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    assert_eq!(
        rename_address(&mut model, ADDRESS_A, "Work"),
        vec![Change::AddressRenamed { address: ADDRESS_A }]
    );
    assert!(rename_address(&mut model, ADDRESS_A, "Work").is_empty());
    assert_eq!(
        refuse(
            &mut model,
            Command::RenameAddress {
                address: ADDRESS_B,
                label: name("Work")
            }
        ),
        ModelError::UnknownAddress(ADDRESS_B)
    );
}

#[test]
fn wanted_state_changes_and_repeats_are_silent() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    assert_eq!(
        want(&mut model, ADDRESS_A, RunState::Running),
        vec![Change::AddressWanted {
            address: ADDRESS_A,
            wanted: RunState::Running
        }]
    );
    assert_eq!(
        want(&mut model, ADDRESS_A, RunState::Paused),
        vec![Change::AddressWanted {
            address: ADDRESS_A,
            wanted: RunState::Paused
        }]
    );
    assert!(want(&mut model, ADDRESS_A, RunState::Paused).is_empty());
    assert_eq!(
        want(&mut model, ADDRESS_A, RunState::Stopped),
        vec![Change::AddressWanted {
            address: ADDRESS_A,
            wanted: RunState::Stopped
        }]
    );
    assert_eq!(
        model.address(ADDRESS_A).unwrap().wanted(),
        RunState::Stopped
    );
}

#[test]
fn observe_serving_records_the_sdk_state() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    assert_eq!(
        observe(&mut model, ADDRESS_A, ServingState::Serving),
        vec![Change::AddressServing {
            address: ADDRESS_A,
            serving: ServingState::Serving
        }]
    );
    assert!(observe(&mut model, ADDRESS_A, ServingState::Serving).is_empty());
    assert_eq!(
        observe(&mut model, ADDRESS_A, ServingState::Paused),
        vec![Change::AddressServing {
            address: ADDRESS_A,
            serving: ServingState::Paused
        }]
    );
    assert_eq!(
        model.address(ADDRESS_A).unwrap().serving(),
        ServingState::Paused
    );
}

#[test]
fn remove_address_emits_contacts_then_the_address() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, ADDRESS_B, 2);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    add_contact(&mut model, ADDRESS_A, 2, 2);
    add_contact(&mut model, ADDRESS_B, 3, 3);
    let changes = step(&mut model, Command::RemoveAddress { address: ADDRESS_A });
    assert_eq!(
        changes,
        vec![
            Change::ContactRemoved { contact: cid(1) },
            Change::ContactRemoved { contact: cid(2) },
            Change::AddressRemoved { address: ADDRESS_A },
        ]
    );
    assert!(model.address(ADDRESS_A).is_none());
    assert!(model.contact(cid(1)).is_none());
    assert!(model.contact(cid(3)).is_some());
    assert_eq!(model.contacts_of(ADDRESS_B).count(), 1);
}

#[test]
fn address_and_contact_labels_need_not_be_unique() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, ADDRESS_B, 2);
    rename_address(&mut model, ADDRESS_A, "Home");
    rename_address(&mut model, ADDRESS_B, "Home");
    add_contact(&mut model, ADDRESS_A, 1, 1);
    add_contact(&mut model, ADDRESS_B, 2, 2);
    rename_contact(&mut model, cid(1), "Ada");
    rename_contact(&mut model, cid(2), "Ada");
    assert_eq!(model.check(), Ok(()));
}

#[test]
fn add_contact_starts_pending_with_one_key() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    let changes = named_contact(&mut model, 1, ADDRESS_A, 1, "Ada", 1);
    assert_eq!(changes, vec![Change::ContactAdded { contact: cid(1) }]);
    let contact = model.contact(cid(1)).unwrap();
    assert_eq!(contact.id(), cid(1));
    assert_eq!(contact.conversation(), conv(1));
    assert_eq!(contact.address(), ADDRESS_A);
    assert_eq!(contact.name(), &name("Ada"));
    assert_eq!(contact.keys().key_count(), 1);
    assert_eq!(contact.keys().keys(), &[contact_key(1)]);
    assert_eq!(contact.keys().current(), contact_key(1));
    assert_eq!(contact.trust(), TrustState::Pending);
    assert_eq!(contact.phase(), ContactPhase::Active);
    assert_eq!(
        contact.sdk_contact(),
        SdkContact {
            key: contact_key(1),
            state: ContactState::Active
        }
    );
}

#[test]
fn rename_contact_reports_only_a_change() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    assert_eq!(
        rename_contact(&mut model, cid(1), "Ada"),
        vec![Change::ContactRenamed { contact: cid(1) }]
    );
    assert!(rename_contact(&mut model, cid(1), "Ada").is_empty());
    assert_eq!(
        refuse(
            &mut model,
            Command::RenameContact {
                contact: cid(99),
                name: name("Ada")
            }
        ),
        ModelError::UnknownContact(cid(99))
    );
}

#[test]
fn trust_moves_pending_accepted_blocked() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    assert_eq!(model.contact(cid(1)).unwrap().trust(), TrustState::Pending);
    let accepted = Change::ContactTrust {
        contact: cid(1),
        trust: TrustState::Accepted,
    };
    let blocked = Change::ContactTrust {
        contact: cid(1),
        trust: TrustState::Blocked,
    };
    assert_eq!(accept(&mut model, cid(1)), vec![accepted.clone()]);
    assert!(accept(&mut model, cid(1)).is_empty());
    let trust = |model: &mut Model, t| {
        step(
            model,
            Command::SetTrust {
                contact: cid(1),
                trust: t,
            },
        )
    };
    assert_eq!(trust(&mut model, TrustState::Blocked), vec![blocked]);
    assert_eq!(trust(&mut model, TrustState::Accepted), vec![accepted]);
    assert_eq!(model.contact(cid(1)).unwrap().trust(), TrustState::Accepted);
    assert_eq!(TrustState::Pending.to_string(), "pending");
    assert_eq!(TrustState::Accepted.to_string(), "accepted");
    assert_eq!(TrustState::Blocked.to_string(), "blocked");
}

#[test]
fn contact_keys_add_and_select_current() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    assert_eq!(
        add_key(&mut model, cid(1), 2),
        vec![Change::ContactKeyAdded {
            contact: cid(1),
            key: contact_key(2)
        }]
    );
    let keys = &model.contact(cid(1)).unwrap().keys();
    assert_eq!(keys.keys(), &[contact_key(1), contact_key(2)]);
    assert_eq!(keys.current(), contact_key(1));
    assert_eq!(keys.key_count(), 2);
    assert!(keys.contains(contact_key(2)));
    assert_eq!(
        current_key(&mut model, cid(1), 2),
        vec![Change::ContactCurrentKey {
            contact: cid(1),
            key: contact_key(2)
        }]
    );
    assert_eq!(
        model.contact(cid(1)).unwrap().keys().current(),
        contact_key(2)
    );
    assert!(current_key(&mut model, cid(1), 2).is_empty());
}

#[test]
fn the_same_key_on_two_addresses_is_two_contacts() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, ADDRESS_B, 2);
    named_contact(&mut model, 1, ADDRESS_A, 1, "Ada", 1);
    named_contact(&mut model, 2, ADDRESS_B, 2, "Ada", 1);
    assert_eq!(model.check(), Ok(()));
    assert_eq!(model.contacts_of(ADDRESS_A).count(), 1);
    assert_eq!(model.contacts_of(ADDRESS_B).count(), 1);
}

#[test]
fn begin_and_cancel_redirect() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_contact(&mut model, ADDRESS_A, 1, 1);
    accept(&mut model, cid(1));
    let redirecting = Change::ContactPhase {
        contact: cid(1),
        phase: ContactPhase::Redirecting,
    };
    let active = Change::ContactPhase {
        contact: cid(1),
        phase: ContactPhase::Active,
    };
    assert_eq!(
        step(&mut model, Command::BeginRedirect { contact: cid(1) }),
        vec![redirecting]
    );
    let contact = model.contact(cid(1)).unwrap();
    assert_eq!(contact.phase(), ContactPhase::Redirecting);
    assert_eq!(contact.sdk_contact().state, ContactState::Redirecting);
    assert_eq!(
        rename_contact(&mut model, cid(1), "Renamed"),
        vec![Change::ContactRenamed { contact: cid(1) }]
    );
    assert_eq!(
        step(&mut model, Command::CancelRedirect { contact: cid(1) }),
        vec![active]
    );
    assert_eq!(model.contact(cid(1)).unwrap().phase(), ContactPhase::Active);
}

#[test]
fn confirm_rotation_moves_the_contact_and_keeps_its_conversation() {
    let mut model = Model::empty();
    add_address(&mut model, ADDRESS_A, 1);
    add_address(&mut model, ADDRESS_B, 2);
    named_contact(&mut model, 1, ADDRESS_A, 1, "Ada", 1);
    accept(&mut model, cid(1));
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    let changes = step(
        &mut model,
        Command::ConfirmRotation {
            contact: cid(1),
            target: ADDRESS_B,
        },
    );
    assert_eq!(
        changes,
        vec![Change::ContactMoved {
            contact: cid(1),
            from: ADDRESS_A,
            to: ADDRESS_B
        }]
    );
    let contact = model.contact(cid(1)).unwrap();
    assert_eq!(contact.address(), ADDRESS_B);
    assert_eq!(contact.phase(), ContactPhase::Active);
    assert_eq!(contact.trust(), TrustState::Accepted);
    assert_eq!(contact.conversation(), conv(1));
    assert_eq!(contact.name(), &name("Ada"));
    assert_eq!(contact.keys().current(), contact_key(1));
    assert_eq!(model.contacts_of(ADDRESS_A).count(), 0);
    assert_eq!(model.contacts_of(ADDRESS_B).count(), 1);
}

#[test]
fn key_label_validation() {
    let ok = KeyLabel::new("store-a").unwrap();
    assert_eq!(ok.as_str(), "store-a");
    assert_eq!(KeyLabel::new(""), Err(KeyLabelError::Empty));
    assert_eq!(KeyLabel::new(&"a".repeat(65)), Err(KeyLabelError::TooLong));
    assert!(KeyLabel::new(&"a".repeat(64)).is_ok());
    assert_eq!(KeyLabel::new("bad label"), Err(KeyLabelError::InvalidChar));
    assert_eq!(KeyLabel::new("bad/label"), Err(KeyLabelError::InvalidChar));
    assert_eq!(KeyLabel::new("ключ"), Err(KeyLabelError::InvalidChar));
    assert_eq!(KeyLabelError::Empty.to_string(), "key-store label is empty");
    assert_eq!(
        KeyLabelError::TooLong.to_string(),
        "key-store label exceeds the 64-character limit"
    );
    assert_eq!(
        KeyLabelError::InvalidChar.to_string(),
        "key-store label holds a disallowed character"
    );
}

#[test]
fn snapshot_round_trip_is_versioned_and_secret_free() {
    let mut model = Model::empty();
    add_address_named(&mut model, ADDRESS_A, 1, "Address", "store-a");
    want(&mut model, ADDRESS_A, RunState::Running);
    observe(&mut model, ADDRESS_A, ServingState::Serving);
    named_contact(&mut model, 1, ADDRESS_A, 1, "Ada", 1);
    accept(&mut model, cid(1));
    add_key(&mut model, cid(1), 2);
    current_key(&mut model, cid(1), 2);
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    add_address_named(&mut model, ADDRESS_B, 2, "Address", "store-b");
    add_contact(&mut model, ADDRESS_B, 2, 3);
    let snapshot = model.snapshot();
    assert_eq!(snapshot.version, SNAPSHOT_VERSION);
    assert_eq!(snapshot.addresses.len(), 2);
    assert_eq!(snapshot.contacts.len(), 2);
    let first = &snapshot.addresses[0];
    assert_eq!(first.id, ADDRESS_A);
    assert_eq!(first.key, addr_key(1));
    assert_eq!(first.key_label.as_str(), "store-a");
    assert_eq!(first.wanted, RunState::Running);
    assert_eq!(first.label.as_str(), "Address");
    let saved = &snapshot.contacts[0];
    assert_eq!(saved.id, cid(1));
    assert_eq!(saved.conversation, conv(1));
    assert_eq!(saved.address, ADDRESS_A);
    assert_eq!(saved.name.as_str(), "Ada");
    assert_eq!(saved.keys, vec![contact_key(1), contact_key(2)]);
    assert_eq!(saved.current, contact_key(2));
    assert_eq!(saved.trust, TrustState::Accepted);
    assert_eq!(saved.phase, ContactPhase::Redirecting);
    let loaded = Model::from_snapshot(snapshot.clone()).unwrap();
    assert_eq!(loaded.check(), Ok(()));
    assert_eq!(loaded.snapshot(), snapshot);
    let address = loaded.address(ADDRESS_A).unwrap();
    assert_eq!(address.serving(), ServingState::Stopped);
    assert_eq!(address.wanted(), RunState::Running);
    let contact = loaded.contact(cid(1)).unwrap();
    assert_eq!(contact.trust(), TrustState::Accepted);
    assert_eq!(contact.phase(), ContactPhase::Redirecting);
    assert_eq!(contact.keys().current(), contact_key(2));
    assert_eq!(contact.conversation(), conv(1));
}

#[test]
fn two_of_four_contacts_rotate_to_a_new_address() {
    const SOURCE: AddressId = AddressId::new(1);
    const TARGET: AddressId = AddressId::new(2);
    let mut model = Model::empty();
    add_address(&mut model, SOURCE, 1);
    add_address(&mut model, TARGET, 2);
    for index in 1..=4u16 {
        let text = format!("C{}", index);
        named_contact(&mut model, index, SOURCE, index + 10, &text, index);
        accept(&mut model, cid(index));
    }
    let input = model.rotation_input(SOURCE, &[cid(1), cid(2)]).unwrap();
    let active = |key_index: u16| SdkContact {
        key: contact_key(key_index),
        state: ContactState::Active,
    };
    assert_eq!(
        input.contacts(),
        &[active(1), active(2), active(3), active(4)]
    );
    assert_eq!(input.chosen(), &[contact_key(1), contact_key(2)]);
    let source = model.address(SOURCE).unwrap().key();
    let targets = [RotationTarget::Key(addr_key(2))];
    let request = RotationRequest {
        source,
        contacts: input.contacts(),
        chosen: input.chosen(),
        grouping: Grouping::OneNewKey,
        targets: &targets,
        bounds: RotationBounds::DEFAULT,
    };
    let plan = plan_rotation(&request).unwrap();
    assert_eq!(plan.source(), addr_key(1));
    assert_eq!(plan.groups().len(), 1);
    assert_eq!(plan.groups()[0].target(), RotationTarget::Key(addr_key(2)));
    assert_eq!(
        plan.groups()[0].contacts(),
        &[contact_key(1), contact_key(2)]
    );
    assert_eq!(
        plan.target_of(&contact_key(1)),
        Some(RotationTarget::Key(addr_key(2)))
    );
    assert_eq!(plan.target_of(&contact_key(3)), None);
    step(&mut model, Command::BeginRedirect { contact: cid(1) });
    step(&mut model, Command::BeginRedirect { contact: cid(2) });
    let busy = model.rotation_input(SOURCE, &[cid(1)]).unwrap();
    assert_eq!(busy.contacts().len(), 4);
    assert_eq!(busy.contacts()[0].state, ContactState::Redirecting);
    assert_eq!(busy.contacts()[1].state, ContactState::Redirecting);
    assert_eq!(busy.contacts()[2].state, ContactState::Active);
    assert_eq!(busy.contacts()[3].state, ContactState::Active);
    assert_eq!(busy.chosen(), &[contact_key(1)]);
    let fresh = [RotationTarget::Fresh];
    let busy_request = RotationRequest {
        source,
        contacts: busy.contacts(),
        chosen: busy.chosen(),
        grouping: Grouping::OneNewKey,
        targets: &fresh,
        bounds: RotationBounds::DEFAULT,
    };
    assert_eq!(plan_rotation(&busy_request), Err(PlanError::ContactBusy(0)));
    let changes = step(
        &mut model,
        Command::ConfirmRotation {
            contact: cid(1),
            target: TARGET,
        },
    );
    assert_eq!(
        changes,
        vec![Change::ContactMoved {
            contact: cid(1),
            from: SOURCE,
            to: TARGET
        }]
    );
    step(
        &mut model,
        Command::ConfirmRotation {
            contact: cid(2),
            target: TARGET,
        },
    );
    let remaining: Vec<ContactId> = model.contacts_of(SOURCE).map(|c| c.id()).collect();
    assert_eq!(remaining, vec![cid(3), cid(4)]);
    for contact in model.contacts_of(SOURCE) {
        assert_eq!(contact.trust(), TrustState::Accepted);
        assert_eq!(contact.phase(), ContactPhase::Active);
    }
    let moved: Vec<ContactId> = model.contacts_of(TARGET).map(|c| c.id()).collect();
    assert_eq!(moved, vec![cid(1), cid(2)]);
    let first = model.contact(cid(1)).unwrap();
    assert_eq!(first.trust(), TrustState::Accepted);
    assert_eq!(first.phase(), ContactPhase::Active);
    assert_eq!(first.conversation(), conv(11));
    assert_eq!(first.name(), &name("C1"));
    assert_eq!(first.keys().current(), contact_key(1));
    let second = model.contact(cid(2)).unwrap();
    assert_eq!(second.trust(), TrustState::Accepted);
    assert_eq!(second.phase(), ContactPhase::Active);
    assert_eq!(second.conversation(), conv(12));
    assert_eq!(second.name(), &name("C2"));
    assert_eq!(second.keys().current(), contact_key(2));
    let rest = model.rotation_input(SOURCE, &[cid(3)]).unwrap();
    assert_eq!(rest.contacts(), &[active(3), active(4)]);
    assert_eq!(rest.chosen(), &[contact_key(3)]);
    let rest_request = RotationRequest {
        source,
        contacts: rest.contacts(),
        chosen: rest.chosen(),
        grouping: Grouping::OneNewKey,
        targets: &fresh,
        bounds: RotationBounds::DEFAULT,
    };
    let plan = plan_rotation(&rest_request).unwrap();
    assert_eq!(plan.groups().len(), 1);
    assert_eq!(plan.groups()[0].contacts(), &[contact_key(3)]);
    assert_eq!(model.check(), Ok(()));
}
