// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The operator trace of one owned GET: where it waited and how it ended, as counts only.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};

use crate::resource::{OwnedQueryCompletion, ResourceError};

static GET_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// One owned GET for the operator trace: where it waited and how it ended, as counts only. It
/// reports even when the caller drops the future, which is how a caller-side timeout shows up.
/// Stages: 1 reserving the actor channel, 2 awaiting admission, 3 awaiting the result.
pub(super) struct GetTrace {
    op: u64,
    entry: tokio::time::Instant,
    pub(super) stage: u8,
    finished: bool,
    dispatch: Option<tracing::Dispatch>,
}

impl GetTrace {
    pub(super) fn start_scoped(dispatch: Option<tracing::Dispatch>) -> Self {
        Self {
            op: GET_SEQUENCE.fetch_add(1, Ordering::Relaxed),
            entry: tokio::time::Instant::now(),
            stage: 0,
            finished: false,
            dispatch,
        }
    }

    fn total_ms(&self) -> u64 {
        u64::try_from(self.entry.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(super) fn finish(&mut self, result: &Result<OwnedQueryCompletion, ResourceError>) {
        self.finished = true;
        match result {
            Ok(done) => tracing::debug!(
                op = self.op,
                total_ms = self.total_ms(),
                items = done.items().len(),
                completed = u8::from(done.network_completed()),
                partial = u8::from(done.is_partial()),
                "Owned GET finished"
            ),
            Err(error) => tracing::debug!(
                op = self.op,
                stage = self.stage,
                total_ms = self.total_ms(),
                error = ?error,
                "Owned GET failed"
            ),
        }
    }
}

impl Drop for GetTrace {
    fn drop(&mut self) {
        if !self.finished {
            let emit = || {
                tracing::debug!(
                    op = self.op,
                    stage = self.stage,
                    total_ms = self.total_ms(),
                    "Owned GET dropped"
                )
            };
            if let Some(dispatch) = &self.dispatch {
                tracing::dispatcher::with_default(dispatch, emit);
            } else {
                emit();
            }
        }
    }
}

#[cfg(test)]
mod get_trace_tests {
    use super::*;
    use crate::OwnedDht;
    use std::net::SocketAddrV4;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    #[derive(Default)]
    struct Line {
        message: String,
        fields: String,
    }

    impl Visit for Line {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.message = format!("{value:?}");
            } else {
                self.fields
                    .push_str(&format!(" {}={value:?}", field.name()));
            }
        }
    }

    struct Capture(Arc<Mutex<Vec<String>>>);

    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut line = Line::default();
            event.record(&mut line);
            self.0
                .lock()
                .unwrap()
                .push(format!("{}{}", line.message, line.fields));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    fn captured(run: impl FnOnce()) -> Vec<String> {
        let lines = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Capture(Arc::clone(&lines)), run);
        let guard = lines.lock().unwrap();
        guard.clone()
    }

    #[test]
    fn an_unfinished_get_reports_the_stage_it_was_dropped_in() {
        let lines = captured(|| {
            let mut trace = GetTrace::start_scoped(None);
            trace.stage = 3;
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("Owned GET dropped"), "{lines:?}");
        assert!(lines[0].contains(" stage=3"), "{lines:?}");
    }

    #[test]
    fn a_failed_get_reports_once_with_its_stage_and_is_not_reported_again_on_drop() {
        let lines = captured(|| {
            let mut trace = GetTrace::start_scoped(None);
            trace.stage = 2;
            trace.finish(&Err(ResourceError::DeadlineExceeded));
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("Owned GET failed"), "{lines:?}");
        assert!(lines[0].contains(" stage=2"), "{lines:?}");
        assert!(lines[0].contains(" error=DeadlineExceeded"), "{lines:?}");
    }

    #[test]
    fn a_finished_get_reports_how_many_records_it_found() {
        let lines = captured(|| {
            let mut trace = GetTrace::start_scoped(None);
            let done = OwnedQueryCompletion {
                items: Arc::from(Vec::<crate::MutableItem>::new()),
                network_completed: true,
                partial: false,
                walk_vote: None,
                result_lease: None,
            };
            trace.finish(&Ok(done));
        });
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("Owned GET finished"), "{lines:?}");
        assert!(lines[0].contains(" items=0"), "{lines:?}");
        assert!(lines[0].contains(" completed=1"), "{lines:?}");
    }

    #[test]
    fn every_get_gets_its_own_operation_number() {
        let first = GetTrace::start_scoped(None);
        let second = GetTrace::start_scoped(None);
        assert_ne!(first.op, second.op);
    }

    /// The traced owner must run the actor task and the GET lifecycle trace under the dispatch
    /// passed at construction, so neither label reaches the host's ambient global subscriber.
    #[tokio::test]
    async fn a_traced_owner_scopes_actor_and_caller_get_events_to_the_passed_dispatch() {
        let passed = Arc::new(Mutex::new(Vec::new()));
        let ambient = Arc::new(Mutex::new(Vec::new()));
        let bootstrap =
            tokio::net::UdpSocket::bind(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("loopback bootstrap socket");
        let bootstrap_addr = match bootstrap.local_addr().expect("bootstrap socket address") {
            std::net::SocketAddr::V4(addr) => addr,
            _ => unreachable!("loopback bootstrap socket is IPv4"),
        };
        let dispatch = tracing::Dispatch::new(Capture(Arc::clone(&passed)));
        let mut owner = OwnedDht::new_traced(
            &dispatch,
            SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0),
            &[bootstrap_addr],
        )
        .expect("traced owned DHT");
        let handle = owner.handle();
        let target = crate::Id::random();
        let query = async {
            let mut packet = [0_u8; 2048];
            loop {
                let (length, source) = bootstrap.recv_from(&mut packet).await.expect("GET packet");
                let message =
                    crate::common::Message::from_bytes(&packet[..length]).expect("decode GET");
                if matches!(
                    message.message_type,
                    crate::common::MessageType::Request(crate::common::RequestSpecific {
                        request_type: crate::common::RequestTypeSpecific::GetValue(_),
                        ..
                    })
                ) {
                    let response = crate::common::Message {
                        transaction_id: message.transaction_id,
                        version: Some([82, 83, 0, 6]),
                        requester_ip: None,
                        message_type: crate::common::MessageType::Response(
                            crate::common::ResponseSpecific::NoValues(
                                crate::common::NoValuesResponseArguments {
                                    responder_id: crate::Id::from([0xA8; 20]),
                                    token: vec![0x44].into_boxed_slice(),
                                    nodes: None,
                                },
                            ),
                        ),
                        read_only: false,
                    };
                    bootstrap
                        .send_to(&response.to_bytes().expect("encode GET response"), source)
                        .await
                        .expect("reply loopback GET");
                    break;
                }
            }
        };
        let resolution = handle.resolve_mutable_until(
            target,
            tokio::time::Instant::now() + Duration::from_secs(10),
        );
        let (result, query_done) = tokio::join!(
            resolution,
            tokio::time::timeout(Duration::from_secs(10), query)
        );
        query_done.expect("the GET reached the loopback peer");
        let completion = result.expect("completed loopback GET");
        assert!(completion.network_completed());
        let mut pending = Box::pin(handle.resolve_mutable_until(
            crate::Id::random(),
            tokio::time::Instant::now() + Duration::from_secs(10),
        ));
        use std::future::Future;
        use std::task::Poll;
        std::future::poll_fn(|cx| match pending.as_mut().poll(cx) {
            Poll::Pending => Poll::Ready(()),
            Poll::Ready(_) => unreachable!("silent peer cannot complete second GET"),
        })
        .await;
        tracing::subscriber::with_default(Capture(Arc::clone(&ambient)), || drop(pending));
        owner.close().await.expect("actor joined");
        let passed = passed.lock().unwrap().clone();
        let ambient = ambient.lock().unwrap().clone();
        assert!(
            passed.iter().any(|line| line.starts_with("Done query")),
            "actor completion missed passed dispatch: {passed:?}"
        );
        assert_eq!(
            passed
                .iter()
                .filter(|line| line.starts_with("Owned GET dropped"))
                .count(),
            1,
            "cancelled GET drop missed passed dispatch: {passed:?}"
        );
        assert!(
            ambient
                .iter()
                .all(|line| !line.starts_with("Done query")
                    && !line.starts_with("Owned GET dropped")),
            "event leaked to ambient subscriber: {ambient:?}"
        );
    }
}
