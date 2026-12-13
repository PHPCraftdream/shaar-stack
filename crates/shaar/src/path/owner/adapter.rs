// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The adapter seam: the internal, object-safe backup-bearer surface between
//! the owner and future backup carriers, plus its tests.

use std::future::Future;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

use super::super::model::{BackupId, BackupRegistry, RegistryBuilder, RegistryError};
use crate::identity::PeerKey;
use crate::network::{FailureKind, Session};

/// Why an adapter registration, dial, acceptance or close failed. Carrier
/// causes are carried only as the Sha'ar-owned [`FailureKind`]; addresses,
/// credentials and peer prose are never stored or exposed.
///
/// Production consumes the enum (registry, dispatch and the server close), but
/// several variants stay reserved for the carrier leaves and are never built
/// anywhere in this scope; those carry their own scoped expectations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdapterError {
    /// The bearer or its handshake failed; the cause is classified.
    #[expect(
        dead_code,
        reason = "reserved for carrier implementations; never built in this scope"
    )]
    Unavailable(FailureKind),
    /// The deadline of the dial, the acceptance or the close passed.
    Deadline,
    /// The adapter, or the consumed capability, is closed.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "constructed by carrier adapters and by tests only"
        )
    )]
    Closed,
    /// The adapter has no free slot for another bearer.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "constructed by carrier adapters and by tests only"
        )
    )]
    Capacity,
    /// The adapter cannot take this bearer kind.
    #[expect(
        dead_code,
        reason = "reserved for carrier implementations; never built in this scope"
    )]
    Unsupported,
    /// The remote identity does not match the expected peer.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "built and matched only by the path adapter tests")
    )]
    PeerMismatch,
    /// The peer was denied by the adapter's own admission.
    #[expect(
        dead_code,
        reason = "reserved for carrier implementations; never built in this scope"
    )]
    AccessDenied,
    /// The handshake bytes or the negotiated protocol were invalid.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "built and matched only by the path adapter tests")
    )]
    Protocol,
    /// The adapter's circuit or retry budget is spent.
    #[expect(
        dead_code,
        reason = "reserved for carrier implementations; never built in this scope"
    )]
    CircuitLimit,
    /// Registration: the same backup id was already registered.
    Duplicate(BackupId),
    /// Registration: the role's adapter registry was already consumed by the
    /// start transfer (or the role already closed), so the registry is closed
    /// to late registration. Distinct from [`AdapterError::InvalidConfig`]:
    /// the id and the configuration are fine, the lifecycle is not.
    ClosedRegistry,
    /// Registration: the id or the configuration was invalid before any I/O.
    InvalidConfig(&'static str),
    /// Admission: the backup id is not in the enabled registry.
    NotEnabled(BackupId),
}

/// A generic byte bearer. It is exactly Tokio's stream supertraits, and it is
/// explicitly not a `ServiceStream` and not an admitted lease.
pub(crate) trait ByteStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> ByteStream for T {}

/// What one adapter dial or inbound acceptance returns. It is a raw capability
/// that is consumed by exactly one bounded handshake; consuming it still goes
/// through the carrier's own admission. Nothing here routes payload directly.
pub(crate) enum Bearer {
    /// A generic byte stream over the future backup bearer.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "constructed by carrier adapters and by tests only"
        )
    )]
    Bytes(Box<dyn ByteStream>),
    /// One private owned capability to run the bounded QUIC handshake that
    /// yields the actual admitted [`Session`]. It is not an address and carries
    /// no credential; it can be consumed exactly once.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "constructed by carrier adapters and by tests only"
        )
    )]
    Quic(QuicPath),
}

/// The carrier-supplied bounded handshake; only an admitted carrier can build
/// one, and the path code never constructs a `Session` itself.
pub(crate) type QuicHandshakeFuture =
    Pin<Box<dyn Future<Output = Result<Session, AdapterError>> + Send + 'static>>;
/// The exact admission-pool capability the Server hands to every adapter
/// acceptance and carrier handshake (ADAPTER-B4): the encapsulated shared
/// handle of its native endpoint's admission pool, so carrier session
/// construction shares the one pool and the one final admission slot with
/// the native path. The newtype lives where the pool is built
/// (`network::admission::AdmissionSlots`); it wraps the raw `Arc<Semaphore>`
/// exactly once, keeps pointer identity across clones, and never hands the
/// raw semaphore back — a carrier can clone the handle, compare its
/// `pool_token`, read its permits via `available_permits`, and acquire a slot
/// through its non-queued `try_admit`, but never gets the raw `Arc` itself.
pub(crate) use crate::network::AdmissionSlots;
pub(crate) type QuicHandshake =
    Box<dyn FnOnce(Instant, AdmissionSlots) -> QuicHandshakeFuture + Send + 'static>;

/// Private owned capability of one future backup carrier.
pub(crate) struct QuicPath {
    handshake: QuicHandshake,
}

impl QuicPath {
    /// Wraps the carrier's own bounded admission handshake.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "constructed by carrier adapters and by tests only"
        )
    )]
    pub(crate) fn new(handshake: QuicHandshake) -> Self {
        Self { handshake }
    }

    /// Consumes the capability into a bounded handshake ending at `deadline`;
    /// `slots` is the Server's exact admission pool for session construction.
    pub(crate) fn handshake(self, deadline: Instant, slots: AdmissionSlots) -> QuicHandshakeFuture {
        let handshake = (self.handshake)(deadline, slots);
        Box::pin(async move {
            tokio::time::timeout_at(deadline, handshake)
                .await
                .unwrap_or(Err(AdapterError::Deadline))
        })
    }
}

/// The internal, object-safe adapter seam for backup bearers.
///
/// An adapter is registered by its stable [`BackupId`]; the raw id is the rank,
/// so neither registration order nor completion order can change priority. The
/// seam exposes a deadline-bound dial of the expected peer, an inbound
/// acceptance and a joined, idempotent, resumable close. The real Yggdrasil
/// carrier keeps its own `Dialer` and does not implement this trait today; no
/// carrier routes bytes through it yet. Production drives `id`, `accept` and
/// `close`; `dial` stays test-only until a carrier dials through the seam.
/// Every implementor is `Send` and every returned future is `Send`, so the
/// live role can move one boxed adapter into its own tracked acceptor task.
pub(crate) trait OverlayAdapter: Send {
    /// The stable backup id this adapter is registered under.
    fn id(&self) -> BackupId;

    /// Consumes one deadline-bound dial of the `expected` peer. A bearer
    /// completed for a different peer answers `PeerMismatch` and is dropped, not
    /// returned. cancel-safe: yes — a cancelled dial is abandoned inside the
    /// adapter.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller dials through the seam yet; the tests do"
        )
    )]
    fn dial(
        &mut self,
        expected: PeerKey,
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + Send + '_>>;

    /// Waits for one inbound bearer and returns it newly owned; the answer is
    /// deadline-bound. `slots` is the Server's exact admission pool, handed
    /// through this boundary so the carrier's own admission shares the one
    /// pool and the one final admission slot with the native path. Acceptance
    /// still goes through the adapter's own admission, so an unadmitted
    /// payload stream is never exposed.
    /// cancel-safe: yes — a cancelled acceptance leaves no partial bearer.
    fn accept(
        &mut self,
        deadline: Instant,
        slots: AdmissionSlots,
    ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + Send + '_>>;

    /// Releases everything the adapter owns, joined. Must tolerate repeated
    /// calls and an interrupted close must remain resumable by another call.
    fn close(&mut self) -> Pin<Box<dyn Future<Output = Result<(), AdapterError>> + Send + '_>>;
}

/// Registers `adapter` in `builder`, rejecting invalid ids, duplicates and sets
/// above the cap before any I/O. Registration enables the id; it does not admit
/// payload.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "exercised by the path adapter tests; carriers wire it in later leaves"
    )
)]
pub(crate) fn register_adapter(
    builder: &mut RegistryBuilder,
    adapter: &dyn OverlayAdapter,
) -> Result<(), AdapterError> {
    builder
        .register(adapter.id().raw())
        .map_err(|error| match error {
            RegistryError::Duplicate(id) => AdapterError::Duplicate(id),
            RegistryError::InvalidId => AdapterError::InvalidConfig("backup id must be nonzero"),
            RegistryError::OverCap => AdapterError::InvalidConfig("backup registry is full"),
        })?;
    Ok(())
}

/// Whether `id` is enabled in `registry`; the gate every owner checks before it
/// dials a backup bearer through the seam.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "exercised by the path adapter tests; carriers wire it in later leaves"
    )
)]
pub(crate) fn check_enabled(registry: &BackupRegistry, id: BackupId) -> Result<(), AdapterError> {
    if registry.contains(id) {
        Ok(())
    } else {
        Err(AdapterError::NotEnabled(id))
    }
}

#[cfg(test)]
mod adapter_tests {
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::super::adapter_registry::AdapterRegistryBuilder;
    use super::{
        AdapterError, BackupId, Bearer, OverlayAdapter, QuicHandshake, RegistryBuilder,
        RegistryError, check_enabled, register_adapter,
    };
    use crate::identity::{Identity, PeerKey};
    use crate::network::Session;
    use tokio::io::AsyncReadExt;
    use tokio::time::{Instant, sleep_until};

    /// A scripted adapter. Its dial answers from flags instead of real I/O, and
    /// its close models the documented idempotence: cleanup runs only on the
    /// first call, repeated calls are no-ops; nothing here routes payload.
    struct FakeAdapter {
        id: BackupId,
        enabled: bool,
        mismatch: bool,
        ready_in: Duration,
        closed: bool,
        closes: Arc<Mutex<usize>>,
        /// Absolute time before which a close stays pending; shared so a test can set it
        /// after the adapter is borrowed as a trait object.
        close_ready_at: Arc<Mutex<Option<Instant>>>,
    }

    impl FakeAdapter {
        fn new(raw: u8, enabled: bool) -> (Self, Arc<Mutex<usize>>) {
            let closes = Arc::new(Mutex::new(0));
            let adapter = Self {
                id: BackupId::new(raw).expect("valid test id"),
                enabled,
                mismatch: false,
                ready_in: Duration::from_millis(5),
                closed: false,
                closes: Arc::clone(&closes),
                close_ready_at: Arc::new(Mutex::new(None)),
            };
            (adapter, closes)
        }

        fn close_gate(&self) -> Arc<Mutex<Option<Instant>>> {
            Arc::clone(&self.close_ready_at)
        }

        fn mismatching(mut self) -> Self {
            self.mismatch = true;
            self
        }
    }

    /// One free-slot pool for the fixture handshakes.
    fn test_slots() -> super::AdmissionSlots {
        super::AdmissionSlots::of(1)
    }

    fn expected_peer() -> PeerKey {
        PeerKey::of(&Identity::from_seed([0x11; 32]))
    }

    impl OverlayAdapter for FakeAdapter {
        fn id(&self) -> BackupId {
            self.id
        }

        fn dial(
            &mut self,
            expected: PeerKey,
            deadline: Instant,
        ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + Send + '_>> {
            Box::pin(async move {
                if !self.enabled {
                    return Err(AdapterError::NotEnabled(self.id));
                }
                if self.mismatch || expected != expected_peer() {
                    return Err(AdapterError::PeerMismatch);
                }
                sleep_until(deadline.min(Instant::now() + self.ready_in)).await;
                if Instant::now() >= deadline {
                    return Err(AdapterError::Deadline);
                }
                Ok(Bearer::Bytes(Box::new(std::io::Cursor::new(
                    b"adapter-payload".to_vec(),
                ))))
            })
        }

        fn accept(
            &mut self,
            deadline: Instant,
            _slots: super::AdmissionSlots,
        ) -> Pin<Box<dyn Future<Output = Result<Bearer, AdapterError>> + Send + '_>> {
            Box::pin(async move {
                if !self.enabled {
                    return Err(AdapterError::NotEnabled(self.id));
                }
                if Instant::now() >= deadline {
                    return Err(AdapterError::Deadline);
                }
                Ok(Bearer::Bytes(Box::new(std::io::Cursor::new(
                    b"adapter-payload".to_vec(),
                ))))
            })
        }

        fn close(&mut self) -> Pin<Box<dyn Future<Output = Result<(), AdapterError>> + Send + '_>> {
            Box::pin(async move {
                if self.closed {
                    return Ok(());
                }
                let gate = *self.close_ready_at.lock().expect("close gate");
                if let Some(target) = gate {
                    sleep_until(target).await;
                }
                self.closed = true;
                *self.closes.lock().expect("close log") += 1;
                Ok(())
            })
        }
    }

    /// Turns red if the seam accepts the same id twice.
    #[test]
    fn a_duplicate_adapter_id_is_rejected_before_any_io() {
        let mut builder = RegistryBuilder::new();
        let (first, _) = FakeAdapter::new(1, true);
        let (second, _) = FakeAdapter::new(1, true);
        assert!(register_adapter(&mut builder, &first).is_ok());
        assert_eq!(
            register_adapter(&mut builder, &second),
            Err(AdapterError::Duplicate(BackupId::YGGDRASIL))
        );
        let registry = builder.build();
        assert_eq!(registry.enabled(), [BackupId::YGGDRASIL]);
    }

    /// Turns red if the seam admits more adapters than the fixed capacity, or
    /// if rank depended on registration order instead of the id.
    #[test]
    fn the_cap_is_enforced_and_rank_is_independent_of_registration_order() {
        let mut builder = RegistryBuilder::new();
        for raw in [5u8, 3, 9, 2, 7, 6, 4, 8] {
            let (item, _) = FakeAdapter::new(raw, true);
            assert!(register_adapter(&mut builder, &item).is_ok(), "id {raw}");
        }
        let (late, _) = FakeAdapter::new(10, true);
        assert_eq!(
            register_adapter(&mut builder, &late),
            Err(AdapterError::InvalidConfig("backup registry is full"))
        );
        let registry = builder.build();
        let ids: Vec<u8> = registry.enabled().iter().map(|id| id.raw()).collect();
        assert_eq!(ids, [2, 3, 4, 5, 6, 7, 8, 9]);
    }

    /// Turns red if a raw id zero or an unknown id could reach a carrier.
    #[test]
    fn invalid_and_unknown_ids_never_reach_a_registry() {
        let mut builder = RegistryBuilder::new();
        assert_eq!(builder.register(0), Err(RegistryError::InvalidId));
        let registry = builder.build();
        let unknown = BackupId::new(4).expect("valid test id");
        assert_eq!(
            check_enabled(&registry, unknown),
            Err(AdapterError::NotEnabled(unknown))
        );
        assert_eq!(
            check_enabled(&registry, BackupId::YGGDRASIL),
            Err(AdapterError::NotEnabled(BackupId::YGGDRASIL))
        );
        let mut positive = RegistryBuilder::new();
        positive
            .register(BackupId::YGGDRASIL.raw())
            .expect("register Yggdrasil");
        assert_eq!(
            check_enabled(&positive.build(), BackupId::YGGDRASIL),
            Ok(())
        );
    }

    /// Turns red if the seam is not object safe, if a disabled adapter dials,
    /// if a wrong peer is not caught, or if close is not idempotent.
    #[tokio::test(start_paused = true)]
    async fn object_safe_dial_accept_and_close_follow_the_contract() {
        let (mut first, first_closes) = FakeAdapter::new(1, true);
        let (mut second, _) = FakeAdapter::new(2, false);
        let (third, _) = FakeAdapter::new(3, true);
        let mut third = third.mismatching();
        let close_gate = first.close_gate();
        let adapters: [&mut dyn OverlayAdapter; 3] = [&mut first, &mut second, &mut third];
        let mut registry = RegistryBuilder::new();
        assert!(register_adapter(&mut registry, &*adapters[0]).is_ok());
        let registry = registry.build();
        let deadline = Instant::now() + Duration::from_millis(50);
        assert_eq!(check_enabled(&registry, BackupId::YGGDRASIL), Ok(()));
        assert_eq!(
            check_enabled(&registry, BackupId::RELAY),
            Err(AdapterError::NotEnabled(BackupId::RELAY))
        );
        let mut bearer = adapters[0]
            .dial(expected_peer(), deadline)
            .await
            .expect("dial");
        let Bearer::Bytes(ref mut stream) = bearer else {
            panic!("expected byte bearer");
        };
        let mut payload = Vec::new();
        stream
            .read_to_end(&mut payload)
            .await
            .expect("read payload");
        assert_eq!(payload, b"adapter-payload");
        assert!(matches!(
            adapters[1].dial(expected_peer(), deadline).await,
            Err(AdapterError::NotEnabled(BackupId::RELAY))
        ));
        assert!(matches!(
            adapters[2].dial(expected_peer(), deadline).await,
            Err(AdapterError::PeerMismatch)
        ));
        let mut offer = adapters[0]
            .accept(deadline, test_slots())
            .await
            .expect("accept");
        let Bearer::Bytes(ref mut stream) = offer else {
            panic!("expected byte bearer");
        };
        let mut accepted_payload = Vec::new();
        stream
            .read_to_end(&mut accepted_payload)
            .await
            .expect("read payload");
        assert_eq!(accepted_payload, b"adapter-payload");
        assert!(matches!(
            adapters[1].accept(deadline, test_slots()).await,
            Err(AdapterError::NotEnabled(BackupId::RELAY))
        ));
        let target = Instant::now() + Duration::from_millis(10);
        *close_gate.lock().expect("close gate") = Some(target);
        assert!(
            tokio::time::timeout(Duration::from_millis(3), adapters[0].close())
                .await
                .is_err()
        );
        assert!(Instant::now() < target);
        assert_eq!(*first_closes.lock().expect("close log"), 0);
        assert_eq!(adapters[0].close().await, Ok(()));
        assert_eq!(Instant::now(), target);
        assert_eq!(*first_closes.lock().expect("close log"), 1);
        assert_eq!(adapters[0].close().await, Ok(()));
        assert_eq!(*first_closes.lock().expect("close log"), 1);
    }

    /// Turns red if an expired dial deadline is not reported, or if the bounded
    /// `QuicPath` handshake fails without admission-grade typed causes.
    #[tokio::test(start_paused = true)]
    async fn a_late_dial_answers_deadline_and_a_quic_path_yields_typed_causes() {
        let (mut adapter, _) = FakeAdapter::new(1, true);
        let expired = Instant::now();
        assert!(matches!(
            adapter.dial(expected_peer(), expired).await,
            Err(AdapterError::Deadline)
        ));
        let deadline = Instant::now() + Duration::from_millis(3);
        adapter.ready_in = Duration::from_millis(10);
        assert!(matches!(
            adapter.dial(expected_peer(), deadline).await,
            Err(AdapterError::Deadline)
        ));
        assert_eq!(Instant::now(), deadline);

        let pending: QuicHandshake =
            Box::new(move |_deadline: Instant, _slots: super::AdmissionSlots| {
                Box::pin(std::future::pending::<Result<Session, AdapterError>>())
            });
        let path = super::QuicPath::new(pending);
        let deadline = Instant::now() + Duration::from_millis(7);
        assert!(matches!(
            path.handshake(deadline, test_slots()).await,
            Err(AdapterError::Deadline)
        ));
        assert_eq!(Instant::now(), deadline);

        let handshake: QuicHandshake =
            Box::new(move |_deadline: Instant, _slots: super::AdmissionSlots| {
                Box::pin(std::future::ready(Err(AdapterError::Protocol)))
            });
        let capability = Bearer::Quic(super::QuicPath::new(handshake));
        let Bearer::Quic(path) = capability else {
            unreachable!("constructed a quic bearer");
        };
        let outcome = path
            .handshake(Instant::now() + Duration::from_millis(10), test_slots())
            .await;
        assert!(matches!(outcome, Err(AdapterError::Protocol)));
    }

    /// Turns red if the adapter registry does not retain the very object that
    /// was registered: the close counter of the original `FakeAdapter` must
    /// move only when the object fetched back out of the frozen registry is
    /// closed, proving actual object retention instead of an id record.
    #[tokio::test(start_paused = true)]
    async fn the_adapter_registry_retains_the_registered_objects() {
        let (adapter, closes) = FakeAdapter::new(1, true);
        let mut builder = AdapterRegistryBuilder::new();
        builder.register(Box::new(adapter)).expect("first adapter");
        let mut registry = builder.build();
        assert_eq!(registry.len(), 1);
        assert!(!registry.is_empty());
        assert!(registry.contains(BackupId::YGGDRASIL));
        let retained = registry.get_mut(BackupId::YGGDRASIL).expect("retained");
        let deadline = Instant::now() + Duration::from_millis(50);
        let mut bearer = retained
            .dial(expected_peer(), deadline)
            .await
            .expect("dial");
        let Bearer::Bytes(ref mut stream) = bearer else {
            panic!("expected byte bearer");
        };
        let mut payload = Vec::new();
        stream
            .read_to_end(&mut payload)
            .await
            .expect("read payload");
        assert_eq!(payload, b"adapter-payload");
        assert_eq!(*closes.lock().expect("close log"), 0);
        retained.close().await.expect("close");
        assert_eq!(*closes.lock().expect("close log"), 1);
        assert!(registry.get_mut(BackupId::RELAY).is_none());
    }

    /// Turns red if `iter_mut` cannot hand out the retained objects for dialing
    /// in rank order: every enabled adapter is dialed through the iterator, and
    /// the enabled, matching one must actually produce a bearer, proving the
    /// stored object is usable, not an id record. No borrow is held across an
    /// await beyond the dial future's own `&mut` guard.
    #[tokio::test(start_paused = true)]
    async fn the_adapter_registry_iterates_mutably_and_dials_each_adapter() {
        let (disabled, _) = FakeAdapter::new(2, false);
        let (enabled, _) = FakeAdapter::new(1, true);
        let mut builder = AdapterRegistryBuilder::new();
        builder.register(Box::new(disabled)).expect("disabled");
        builder.register(Box::new(enabled)).expect("enabled");
        let mut registry = builder.build();
        let deadline = Instant::now() + Duration::from_millis(50);
        let mut bearers = 0;
        let mut visited = Vec::new();
        for adapter in registry.iter_mut() {
            visited.push(adapter.id().raw());
            if adapter.dial(expected_peer(), deadline).await.is_ok() {
                bearers += 1;
            }
        }
        assert_eq!(visited, [1, 2]);
        assert_eq!(bearers, 1);
    }

    /// Turns red if the adapter registry accepts the same id twice or more
    /// adapters than the fixed capacity.
    #[test]
    fn the_adapter_registry_rejects_duplicates_and_the_cap() {
        let mut builder = AdapterRegistryBuilder::new();
        let (first, _) = FakeAdapter::new(1, true);
        builder.register(Box::new(first)).expect("first");
        let (second, _) = FakeAdapter::new(1, true);
        assert_eq!(
            builder.register(Box::new(second)),
            Err(AdapterError::Duplicate(BackupId::YGGDRASIL))
        );
        let mut full = AdapterRegistryBuilder::new();
        for raw in [1u8, 2, 3, 4, 5, 6, 7, 8] {
            let (item, _) = FakeAdapter::new(raw, true);
            full.register(Box::new(item)).expect("within cap");
        }
        let (late, _) = FakeAdapter::new(9, true);
        assert_eq!(
            full.register(Box::new(late)),
            Err(AdapterError::InvalidConfig("backup registry is full"))
        );
        let registry = full.build();
        assert_eq!(registry.len(), 8);
    }

    /// Turns red if the frozen adapter registry stores its objects in
    /// registration order instead of rank order by the stable id.
    #[test]
    fn the_adapter_registry_freezes_in_rank_order_regardless_of_registration_order() {
        let mut builder = AdapterRegistryBuilder::new();
        for raw in [5u8, 2, 9, 3] {
            let (item, _) = FakeAdapter::new(raw, true);
            builder.register(Box::new(item)).expect("valid id");
        }
        let mut registry = builder.build();
        let ids: Vec<u8> = registry
            .iter_mut()
            .map(|adapter| adapter.id().raw())
            .collect();
        assert_eq!(ids, [2, 3, 5, 9]);
        assert_eq!(registry.len(), 4);
        assert!(!registry.is_empty());
        assert!(registry.contains(BackupId::RELAY));
    }
}
