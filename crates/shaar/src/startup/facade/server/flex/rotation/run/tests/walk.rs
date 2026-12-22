//! A seeded random walk over the events: the invariants hold after every step.

use std::collections::HashSet;

use super::super::Status;
use super::super::record::Rotation;
use super::MemberState::{Cancelled, Cut, Moved, MovedCut, Offered, Planned};
use super::*;

const SEEDS: u64 = 16;
const STEPS: usize = 300;

/// xorshift64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u16) -> u16 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        u16::try_from(self.0 % u64::from(bound)).expect("below a u16 bound")
    }

    fn chance(&mut self, of_eight: u16) -> bool {
        self.below(8) < of_eight
    }
}

struct World {
    sources: [PeerKey; 2],
    contacts: [PeerKey; 4],
    targets: [PeerKey; 6],
}

impl World {
    fn source(&self, rng: &mut Rng) -> PeerKey {
        self.sources[usize::from(rng.below(2))]
    }

    fn contact(&self, rng: &mut Rng) -> PeerKey {
        self.contacts[usize::from(rng.below(4))]
    }

    /// Half of the time a contact of `held` in the state `wanted`, when there is one.
    fn aimed(&self, held: Option<&Rotation>, wanted: MemberState, rng: &mut Rng) -> PeerKey {
        let is_wanted = |contact: &&PeerKey| {
            let member = held.and_then(|rotation| rotation.member(contact));
            member.is_some_and(|(_, state)| state == wanted)
        };
        if rng.chance(4)
            && let Some(&contact) = self.contacts.iter().find(is_wanted)
        {
            return contact;
        }
        self.contact(rng)
    }

    fn subset(&self, rng: &mut Rng) -> Vec<PeerKey> {
        let mask = 1 + rng.below(15);
        (0..4_usize)
            .filter(|&bit| mask & (1_u16 << bit) != 0)
            .map(|bit| self.contacts[bit])
            .collect()
    }

    /// One random event; mostly well aimed, so that the deep states are reached.
    fn step(&self, journal: &Journal, rng: &mut Rng, now: u64) -> Result<Journal, JournalError> {
        let id: RotationId = [u8::try_from(1 + rng.below(5)).expect("small id"); 16];
        let held = journal.rotations.get(&id);
        match rng.below(9) {
            0 | 1 => {
                let source = self.source(rng);
                let chosen = self.subset(rng);
                let grouping = match rng.below(3) {
                    0 => Grouping::OneNewKey,
                    1 => Grouping::PerContact,
                    _ if chosen.len() > 1 => {
                        Grouping::Partition(vec![chosen[..1].to_vec(), chosen[1..].to_vec()])
                    }
                    _ => Grouping::OneNewKey,
                };
                let not_after = now + u64::from(rng.below(60));
                journal.begin(&plan(source, &chosen, grouping), id, not_after, now)
            }
            2 => {
                let groups = held.map_or(1, |rotation| rotation.groups.len());
                let base = usize::from(rng.below(6));
                let targets: Vec<Option<PeerKey>> = (0..groups)
                    .map(|index| {
                        if rng.chance(6) {
                            Some(self.targets[(base + index) % 6])
                        } else if rng.chance(4) {
                            Some(self.contact(rng))
                        } else {
                            None
                        }
                    })
                    .collect();
                journal.offer_all(id, &targets, now)
            }
            3 | 4 => {
                let contact = self.aimed(held, Offered, rng);
                let member = held.and_then(|rotation| {
                    let (group, _) = rotation.member(&contact)?;
                    Some((rotation.source, rotation.groups[group].target?))
                });
                let (source, target) = match member {
                    Some(found) if rng.chance(7) => found,
                    _ => (self.source(rng), self.targets[usize::from(rng.below(6))]),
                };
                journal.accept(source, contact, id, target, now)
            }
            5 => journal
                .cancel(id, &self.subset(rng)[..1])
                .map(|(next, _)| next),
            6 => journal.cut(id, self.aimed(held, Moved, rng)),
            7 => journal.lift_cut(id, self.aimed(held, Cut, rng)),
            _ => journal.forget(id, now),
        }
    }
}

fn allowed(old: MemberState, new: MemberState) -> bool {
    old == new
        || matches!(
            (old, new),
            (Planned, Offered)
                | (Planned, Cancelled)
                | (Offered, Moved)
                | (Offered, Cancelled)
                | (Offered, Cut)
                | (Cut, Cancelled)
                | (Moved, MovedCut)
        )
}

fn check(world: &World, before: &Journal, after: &Journal, now: u64) {
    // The reader refuses every broken invariant of one record.
    round_trip(after);
    for (id, rotation) in &after.rotations {
        for (_, contact, state) in rotation.members() {
            if before.rotations.contains_key(id) {
                let old = state_of(before, *id, contact).expect("no entry is added");
                assert!(allowed(old, state), "{old:?} became {state:?}");
            } else {
                assert_eq!(state, Planned);
            }
        }
        let open = after
            .statuses(*id, now)
            .any(|(_, _, status)| matches!(status, Status::Planned | Status::Offered));
        assert_eq!(after.is_finished(*id, now), Some(!open));
    }
    for (id, rotation) in &before.rotations {
        match after.rotations.get(id) {
            Some(next) => assert_eq!(next.entries(), rotation.entries()),
            None => assert_eq!(before.is_finished(*id, now), Some(true)),
        }
    }
    for source in world.sources {
        let restored = after.restore(source);
        let contacts: HashSet<PeerKey> = restored.iter().map(|(contact, ..)| *contact).collect();
        assert_eq!(contacts.len(), restored.len());
    }
}

#[test]
fn a_random_walk_keeps_the_invariants() {
    let world = World {
        sources: [key(1), key(2)],
        contacts: [contact(0), contact(1), contact(2), contact(3)],
        targets: [0_u16, 1, 2, 3, 4, 5].map(target),
    };
    let mut seen = Vec::new();
    let mut forgotten = 0;
    let mut lifted = 0;
    for seed in 1..=SEEDS {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut journal = Journal::default();
        let mut now = NOW;
        for _ in 0..STEPS {
            now += u64::from(rng.below(3));
            let Ok(next) = world.step(&journal, &mut rng, now) else {
                continue;
            };
            if next == journal {
                continue;
            }
            check(&world, &journal, &next, now);
            let cuts = |journal: &Journal| {
                let each = world.sources.map(|source| journal.cuts(source).len());
                each.iter().sum::<usize>()
            };
            if next.rotations.len() < journal.rotations.len() {
                forgotten += 1;
            } else {
                lifted += usize::from(cuts(&next) < cuts(&journal));
            }
            for rotation in next.rotations.values() {
                for (_, _, state) in rotation.members() {
                    if !seen.contains(&state) {
                        seen.push(state);
                    }
                }
            }
            journal = next;
        }
    }
    assert_eq!(seen.len(), 6, "{seen:?}");
    assert!(forgotten > 0);
    assert!(lifted > 0);
}
