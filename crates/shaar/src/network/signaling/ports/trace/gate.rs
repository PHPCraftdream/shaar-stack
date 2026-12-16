//! The process-wide admission gate for trace walks (leaf TRACE-1, gate half).
//!
//! The whole process may keep at most [`PROCESS_TRACE_CAP`] traces, and each trace generation
//! may be walked at most once. The gate is plain data behind one [`std::sync::Mutex`]; the walk
//! takes a [`TracePermit`] out of the gate before it starts and the permit clears the in-flight
//! flag when it is dropped, so the lock is never held across any probe.

use std::sync::{Arc, Mutex, OnceLock};

/// The most traces the whole process may run.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
pub(crate) const PROCESS_TRACE_CAP: u8 = 4;

/// Why the gate refused to begin a trace.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateRefusal {
    /// This exact generation was already traced.
    AlreadyTraced,
    /// Another trace of this process is still in flight.
    InFlight,
    /// The process already holds the full [`PROCESS_TRACE_CAP`] of started generations.
    CapReached,
}

/// The plain data the gate protects.
#[derive(Default)]
struct State {
    /// Whether one trace is running right now.
    in_flight: bool,
    /// The generations this process already started, in start order. `try_begin` bounds its
    /// length at [`PROCESS_TRACE_CAP`], so it never grows without bound.
    started_generations: Vec<u64>,
}

/// The handle every holder keeps to the one gate state.
type SharedState = Arc<Mutex<State>>;

/// A started trace. Dropping it releases the in-flight flag of its gate.
// Caller wiring is a later leaf; unused until then.
// No Debug: the guarded `State` is plain data the holder never inspects.
#[allow(dead_code)]
pub(crate) struct TracePermit {
    state: SharedState,
}

impl TracePermit {
    /// Takes a permit out of `state`, which the caller has already admitted.
    fn take(state: SharedState) -> Self {
        Self { state }
    }
}

impl Drop for TracePermit {
    fn drop(&mut self) {
        // Recover a poisoned mutex too: the in-flight flag must clear even if
        // a panicking walk left the gate poisoned.
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.in_flight = false;
    }
}

/// The process-wide trace gate. Plain data behind one mutex; clone nothing of it but its
/// admission decisions.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Clone, Default)]
pub(crate) struct TraceGate {
    state: SharedState,
}

/// The process-wide trace gate, created on first use.
// No product caller yet; the caller wiring is a later leaf.
// Tests use their own gate instances.
#[allow(dead_code)]
pub(crate) fn process_gate() -> &'static TraceGate {
    static GATE: OnceLock<TraceGate> = OnceLock::new();
    GATE.get_or_init(TraceGate::default)
}

impl TraceGate {
    /// Asks to begin the trace of `generation`.
    ///
    /// The refusal precedence is deterministic: an in-flight trace refuses as
    /// [`GateRefusal::InFlight`] first, then an already-started generation refuses as
    /// [`GateRefusal::AlreadyTraced`], then a full process cap refuses as [`GateRefusal::CapReached`].
    /// On admission the generation is recorded — it counts against the cap even if the trace
    /// later ends Silent — and the in-flight flag is set; the returned [`TracePermit`] clears
    /// the flag again when it is dropped, recovering a poisoned mutex if it must. A refusal
    /// never consumes cap. The lock is held only for the few plain-data operations here, never
    /// across any probe.
    // Caller wiring is a later leaf; unused until then.
    #[allow(dead_code)]
    pub(crate) fn try_begin(&self, generation: u64) -> Result<TracePermit, GateRefusal> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.in_flight {
            return Err(GateRefusal::InFlight);
        }
        if state.started_generations.contains(&generation) {
            return Err(GateRefusal::AlreadyTraced);
        }
        if state.started_generations.len() >= usize::from(PROCESS_TRACE_CAP) {
            return Err(GateRefusal::CapReached);
        }
        state.started_generations.push(generation);
        state.in_flight = true;
        Ok(TracePermit::take(Arc::clone(&self.state)))
    }
}
