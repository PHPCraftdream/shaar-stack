//! A seeded walk over the history: ranks, bounds, pending texts and replay.

use std::collections::HashMap;

use super::*;

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D) % bound
    }

    fn index(&mut self, length: usize) -> usize {
        self.below(length as u64) as usize
    }
}

/// Checks the bounds of one conversation and that no state went down; answers its bytes and
/// pending bytes.
fn check(
    history: &History,
    conversation: ConversationId,
    states: &mut HashMap<(ConversationId, u64), DeliveryState>,
) -> (usize, usize) {
    let (mut count, mut bytes, mut pending, mut pending_bytes) = (0, 0, 0, 0);
    for entry in history.entries(conversation) {
        count += 1;
        bytes += entry.text.len();
        if entry.state == DeliveryState::Queued {
            pending += 1;
            pending_bytes += entry.text.len();
        }
        if let Some(before) = states.insert((conversation, entry.time), entry.state) {
            assert!(entry.state >= before, "a state moved backwards");
        }
    }
    assert!(count <= MAX_CONVERSATION_MESSAGES);
    assert!(bytes <= MAX_CONVERSATION_BYTES);
    assert!(pending <= MAX_PENDING_MESSAGES);
    assert!(pending_bytes <= MAX_PENDING_BYTES);
    (bytes, pending_bytes)
}

/// Every message id of a conversation, read through its pages from the newest back.
fn paged(history: &History, conversation: ConversationId) -> Vec<bridge::MessageId> {
    let mut all: Vec<bridge::MessageId> = Vec::new();
    loop {
        let page = page(history, conversation, all.first()).unwrap();
        assert!(page.messages.len() <= bridge::MAX_PAGE_MESSAGES);
        let more = page.has_more;
        all.splice(0..0, page.messages.into_iter().map(|message| message.id));
        if !more {
            return all;
        }
    }
}

#[test]
fn a_seeded_sequence_keeps_ranks_bounds_pending_texts_and_replay() {
    const STEPS: u64 = 12_000;
    const CONVERSATIONS: u64 = 12;
    const SWEEP: u64 = 500;
    const STATES: [DeliveryState; 4] = [
        DeliveryState::Queued,
        DeliveryState::Failed,
        DeliveryState::Delivered,
        DeliveryState::Read,
    ];
    let bodies = [text("hi"), text(&"b".repeat(TEXT_MAX_BYTES - 1)), full()];
    let mut rng = Rng(0x5EED_0736);
    let mut history = History::default();
    let mut replay = History::default();
    // Every message that was ever inserted, to collide with and to advance.
    let mut known: Vec<(ConversationId, u64)> = Vec::new();
    // The pending numbers that must be held, in order.
    let mut waiting: HashMap<ConversationId, Vec<u64>> = HashMap::new();
    let mut states = HashMap::new();
    let mut fresh = 0;
    let (mut refused, mut app_full, mut conversation_full) = (0, false, false);
    for step in 1..=STEPS {
        // Half of the traffic goes to one conversation, so its own bounds are reached.
        let mut conversation = conv(if rng.below(2) == 0 {
            1
        } else {
            2 + rng.below(CONVERSATIONS - 1)
        });
        let roll = rng.below(100);
        let record = if rng.below(3000) == 0 {
            waiting.remove(&conversation);
            history.remove(conversation)
        } else if roll < 80 {
            // Mostly a fresh id; sometimes one still held, to collide with it.
            fresh += 1;
            let mut number = fresh;
            if rng.below(10) == 0 && !known.is_empty() {
                let (held_in, held) = known[rng.index(known.len())];
                if history.entry(held_in, id(held)).is_some() {
                    (conversation, number) = (held_in, held);
                }
            }
            let body = bodies[match rng.below(16) {
                0 => 0,
                1..=7 => 1,
                _ => 2,
            }]
            .clone();
            if roll < 45 {
                match send(&mut history, conversation, number, body) {
                    Ok(record) => {
                        if record.is_some() {
                            waiting.entry(conversation).or_default().push(number);
                        }
                        record
                    }
                    Err(HistoryError::PendingFull) => {
                        refused += 1;
                        None
                    }
                    Err(HistoryError::IdTaken) => None,
                }
            } else {
                receive(&mut history, conversation, number, body)
            }
        } else if known.is_empty() {
            None
        } else {
            let (held_in, held) = known[rng.index(known.len())];
            conversation = held_in;
            let record = history.advance(held_in, id(held), STATES[rng.index(STATES.len())]);
            if record.is_some()
                && let Some(numbers) = waiting.get_mut(&held_in)
            {
                numbers.retain(|&number| number != held);
            }
            record
        };
        if let Some(Record::Appended(_, entry)) = &record {
            known.push((conversation, entry.time));
        }
        if let Some(record) = record {
            assert_eq!(replay.apply(record), Ok(()));
        }

        assert!(history.charged_bytes() <= MAX_HISTORY_BYTES);
        assert!(history.pending_charged_bytes() <= MAX_HISTORY_PENDING_BYTES);
        let largest = TEXT_MAX_BYTES + MESSAGE_OVERHEAD_BYTES;
        app_full |= history.charged_bytes() + largest > MAX_HISTORY_BYTES;
        for other in (1..=CONVERSATIONS).map(conv) {
            let expected = waiting.get(&other).map_or(&[][..], Vec::as_slice);
            assert_eq!(pending(&history, other), expected, "step {step}");
        }
        let (bytes, _) = check(&history, conversation, &mut states);
        conversation_full |= bytes + TEXT_MAX_BYTES > MAX_CONVERSATION_BYTES;

        if step % SWEEP == 0 || step == STEPS {
            let (mut bytes, mut pending_bytes, mut messages) = (0, 0, 0);
            for other in (1..=CONVERSATIONS).map(conv) {
                let held = check(&history, other, &mut states);
                bytes += held.0;
                pending_bytes += held.1;
                messages += history.entries(other).count();
            }
            assert_eq!(bytes, history.bytes(), "step {step}");
            assert_eq!(pending_bytes, history.pending_bytes(), "step {step}");
            let charged = bytes + messages * MESSAGE_OVERHEAD_BYTES;
            assert_eq!(charged, history.charged_bytes(), "step {step}");
            assert!(replay == history, "step {step}");
            let held: Vec<bridge::MessageId> = history.entries(CONV).map(|e| e.id.into()).collect();
            assert_eq!(paged(&history, CONV), held, "step {step}");
        }
    }
    assert!(refused > 0, "the pending bounds were never reached");
    assert!(conversation_full, "no conversation reached its bound");
    assert!(app_full, "the app bound was never reached");
}
