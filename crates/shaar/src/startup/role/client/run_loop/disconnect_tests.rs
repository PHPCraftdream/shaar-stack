//! Real forwarding leases, with dial and route withdrawal controlled by the test.

use super::*;
use crate::network::{Allowlist, Endpoint};
use crate::path::{DialError, Dialer, PolicyConfig};
use crate::startup::facade::tests::Flake959Guard;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Duration, Instant, timeout};

struct Side {
    ready: mpsc::Receiver<Session>,
    withdraw: oneshot::Receiver<()>,
}

impl Dialer for Side {
    type Link = Session;

    async fn dial(&mut self, _: Instant) -> Result<Session, DialError> {
        self.ready.recv().await.ok_or(DialError)
    }

    async fn lost(&mut self, _: &Session) {
        // Withdraw the route without closing the transport held by the worker.
        (&mut self.withdraw).await.unwrap();
    }

    async fn close(&mut self) -> Result<(), DialError> {
        Ok(())
    }
}

fn side() -> (Side, mpsc::Sender<Session>, oneshot::Sender<()>) {
    let (send, ready) = mpsc::channel(1);
    let (lose, withdraw) = oneshot::channel();
    (Side { ready, withdraw }, send, lose)
}

async fn pair(client: &Endpoint, server: &mut Endpoint) -> (Session, Session) {
    let dial = client.connect(server.id(), server.local_addr());
    let (local, remote) = tokio::join!(dial, server.accept());
    (local.unwrap(), remote.unwrap())
}

#[tokio::test]
async fn disconnect_reaches_the_superseded_standby_worker_and_the_native_lease() {
    const REASON: &str = "leaving both routes";
    let mut flake = Flake959Guard::new("bind", || "composed client worker close".into());
    timeout(Duration::from_secs(30), async {
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let client = Endpoint::bind(
            &Identity::from_seed([21; 32]),
            address,
            Allowlist::default(),
            Limits::default(),
        )
        .await
        .unwrap();
        let mut server = Endpoint::bind(
            &Identity::from_seed([22; 32]),
            address,
            Allowlist::new(&[client.id()]).unwrap(),
            Limits::default(),
        )
        .await
        .unwrap();
        flake.mark("sessions");
        let (backup, old) = pair(&client, &mut server).await;
        let (primary, current) = pair(&client, &mut server).await;
        let (native, install, _retain) = side();
        let (fallback, initial, withdraw) = side();
        initial.try_send(backup).unwrap();
        let owner =
            StandbyOwner::new(native, fallback, Mode::Standby, PolicyConfig::default()).unwrap();
        let (mut live, _pending_open, opens) = shutdown_denial_tests::parts(None);
        live.owner = Some(Box::new(owner));
        let (send, rx) = mpsc::channel(1);
        live.actions = Some(rx.into());
        let (path, mut observed) = watch::channel(None);
        live.path_observer = Some(Box::new(move |kind| {
            path.send_replace(kind);
        }));
        let (listening, _) = watch::channel(None);
        let (stop, ended) = oneshot::channel();
        let mut shutdown = std::pin::pin!(async { ended.await.unwrap() });
        let drive = run_parts(&mut live, None, &listening, None, None, None, &mut shutdown);
        let control = async {
            flake.mark("standby_worker");
            // Leave the tracked OPEN unanswered so only its worker keeps the old session.
            let _stream = old.close_handle().accept_bi().await.unwrap();
            assert_eq!(*observed.borrow_and_update(), Some(PathKind::Yggdrasil));
            withdraw.send(()).unwrap();
            drop(observed.wait_for(Option::is_none).await.unwrap());
            flake.mark("native");
            install.try_send(primary).unwrap();
            drop(
                observed
                    .wait_for(|kind| *kind == Some(PathKind::Native))
                    .await
                    .unwrap(),
            );
            let (open, _pending_native) = oneshot::channel();
            opens.try_send(open).unwrap();
            let _native_stream = current.close_handle().accept_bi().await.unwrap();
            flake.mark("disconnect");
            let (reply, answer) = oneshot::channel();
            send.try_send(ClientAction::Disconnect(
                REASON.into(),
                watch::channel(()).0,
                reply,
            ))
            .unwrap();
            answer.await.unwrap().unwrap();
            stop.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(drive, control);
        result.unwrap();
        assert!(live.workers.is_empty());
        flake.mark("remote_frames");
        for remote in [old, current] {
            let error = remote.close_handle().closed().await;
            let iroh::endpoint::ConnectionError::ApplicationClosed(close) = error else {
                panic!("expected an application close: {error:?}");
            };
            assert_eq!(&close.reason[..], REASON.as_bytes());
        }
        live.owner.as_mut().unwrap().close().await.unwrap();
        tokio::join!(client.close(), server.close());
    })
    .await
    .unwrap();
}

/// Turns red if a Client that stops takes the socket of its punched session away before the
/// peer is told, or if its joined close does not wait for that.
#[tokio::test]
async fn a_stopped_client_tells_the_peer_of_its_punched_session() {
    let mut flake = Flake959Guard::new("hit", || "client stop over a punched session".into());
    timeout(Duration::from_secs(60), async {
        let (dialed, accepted) = crate::network::hit_pair(
            &Identity::from_seed([0xA4; 32]),
            &Identity::from_seed([0xA5; 32]),
        )
        .await;
        let (native, install, _retain) = side();
        let (fallback, _initial, _withdraw) = side();
        install.try_send(dialed).unwrap();
        let owner =
            StandbyOwner::new(native, fallback, Mode::Signal, PolicyConfig::default()).unwrap();
        let (mut live, _pending_open, _opens) = shutdown_denial_tests::parts(None);
        live.owner = Some(Box::new(owner));
        let (path, mut observed) = watch::channel(None);
        live.path_observer = Some(Box::new(move |kind| {
            path.send_replace(kind);
        }));
        let (listening, _) = watch::channel(None);
        flake.mark("native");
        let mut shutdown = std::pin::pin!(async {
            let up = observed.wait_for(|kind| *kind == Some(PathKind::Native));
            drop(up.await.unwrap());
        });
        run_parts(&mut live, None, &listening, None, None, None, &mut shutdown)
            .await
            .unwrap();
        flake.mark("close");
        close_parts(ClientParts {
            start: SharedResources::detached_start_for_tests(),
            resources: SharedResources::detached_for_tests(),
            live,
            native: None,
            joined: false,
            mapping: None,
        })
        .await
        .unwrap();
        flake.mark("told");
        let closed = timeout(Duration::from_secs(3), accepted.close_handle().closed())
            .await
            .expect("the peer does not wait for its idle timeout");
        assert!(
            matches!(
                closed,
                iroh::endpoint::ConnectionError::ApplicationClosed(_)
            ),
            "{closed:?}"
        );
    })
    .await
    .unwrap();
}
