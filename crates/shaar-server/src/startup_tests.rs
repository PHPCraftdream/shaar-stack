#![forbid(unsafe_code)]

use shaar::config::{ServerOverrides, load_server};
use std::{
    cell::Cell,
    future::{Future, pending, poll_fn, ready},
    task::Poll,
    time::Duration,
};
use tokio::{
    runtime::{Handle, RuntimeFlavor},
    sync::oneshot,
};

struct WaiterDrop<'a>(&'a Cell<usize>);
impl Drop for WaiterDrop<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

#[tokio::test]
async fn ready_shutdown_is_polled_before_startup() {
    let polled = Cell::new(false);
    let startup = poll_fn(|_| {
        polled.set(true);
        Poll::Ready(7_u8)
    });
    assert_eq!(super::start_until_shutdown(startup, ready(())).await, None);
    assert!(!polled.get());
}

#[tokio::test]
async fn shutdown_drops_a_pending_startup_waiter_without_waiting_for_it() {
    let entered = Cell::new(false);
    let dropped = Cell::new(0);
    let startup = async {
        let _waiter = WaiterDrop(&dropped);
        entered.set(true);
        pending::<()>().await;
        7_u8
    };
    let (stop, stopped) = oneshot::channel();
    let shutdown = async { stopped.await.expect("stop sender retained") };
    let racing = super::start_until_shutdown(startup, shutdown);
    tokio::pin!(racing);
    assert!(poll_fn(|cx| Poll::Ready(racing.as_mut().poll(cx).is_pending())).await);
    assert!(entered.get());
    assert_eq!(dropped.get(), 0);
    stop.send(()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), &mut racing)
        .await
        .expect("shutdown must not wait for pending startup");
    assert_eq!(result, None);
    assert_eq!(dropped.get(), 1);
}

#[tokio::test]
async fn successful_startup_retains_the_registered_shutdown_waiter() {
    let registrations = Cell::new(0);
    let (stop, stopped) = oneshot::channel();
    let shutdown = async {
        registrations.set(registrations.get() + 1);
        stopped.await.expect("stop sender retained");
    };
    tokio::pin!(shutdown);
    assert_eq!(
        super::start_until_shutdown(ready(Ok::<(), &str>(())), &mut shutdown).await,
        Some(Ok(()))
    );
    assert_eq!(registrations.get(), 1);
    stop.send(()).unwrap();
    shutdown.await;
    assert_eq!(registrations.get(), 1);
}

#[tokio::test]
async fn startup_error_is_returned_without_replacing_its_cause() {
    assert_eq!(
        super::start_until_shutdown(ready(Err::<(), _>("bind failure")), pending::<()>()).await,
        Some(Err("bind failure"))
    );
}

/// Loads a composed configuration with `extra` lines and returns the runtime
/// flavor and worker count that serving would see.
async fn composed_runtime(name: &str, extra: &str) -> (RuntimeFlavor, usize) {
    let path = std::env::temp_dir().join(format!(
        "shaar-server-threads-{}-{name}.ktav",
        std::process::id()
    ));
    let text = format!(
        "target: 127.0.0.1:9\n{extra}network: {{\n    \
         mainline: {{\n        bootstrap: [\n            192.0.2.10:6881\n        ]\n    }}\n    \
         signaling: {{}}\n    ygg: {{\n        peers: [\n            tcp://127.0.0.1:9001\n        ]\n    }}\n}}\n"
    );
    std::fs::write(&path, text).unwrap();
    let loaded = load_server(&path, &ServerOverrides::default()).await;
    std::fs::remove_file(&path).unwrap();
    let config = loaded.expect("composed test configuration");
    assert!(config.network().is_some());
    let (seen, receiver) = std::sync::mpsc::channel();
    shaar::startup::run_with_thread_total(super::serving_total(&config), move || async move {
        let handle = Handle::current();
        seen.send((handle.runtime_flavor(), handle.metrics().num_workers()))
            .map_err(|error| error.to_string())
    })
    .await
    .unwrap();
    receiver.recv().unwrap()
}

#[tokio::test]
async fn composed_serving_uses_the_configured_thread_total() {
    // Four threads leave exactly one worker on any machine.
    assert_eq!(
        composed_runtime("four", "program_threads: 4\n").await,
        (RuntimeFlavor::MultiThread, 1)
    );
    // Six threads leave two workers, or one on a single-core machine.
    let parallelism = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    assert_eq!(
        composed_runtime("six", "program_threads: 6\n").await,
        (RuntimeFlavor::MultiThread, parallelism.min(2))
    );
}

#[tokio::test]
async fn composed_serving_without_a_usable_total_stays_on_the_callers_runtime() {
    let caller = (RuntimeFlavor::CurrentThread, 1);
    assert_eq!(composed_runtime("unset", "").await, caller);
    // Below the minimum the composed role itself refuses, with its own line.
    assert_eq!(
        composed_runtime("low", "program_threads: 3\n").await,
        caller
    );
}

/// A role that never finds its bootstrap names.
struct Unnamed(u32);

impl shaar::startup::RepeatableStart for Unnamed {
    async fn attempt_start(&mut self) -> Result<(), shaar::startup::StartupError> {
        self.0 += 1;
        Err(shaar::startup::StartupError::BootstrapUnresolved)
    }
}

#[tokio::test]
async fn shutdown_ends_a_repeated_start_during_its_pause() {
    let mut role = Unnamed(0);
    let (stop, stopped) = oneshot::channel();
    let shutdown = async { stopped.await.expect("stop sender retained") };
    {
        let start = shaar::startup::start_repeating(&mut role, true, |_| {});
        let racing = super::start_until_shutdown(start, shutdown);
        tokio::pin!(racing);
        assert!(poll_fn(|cx| Poll::Ready(racing.as_mut().poll(cx).is_pending())).await);
        stop.send(()).unwrap();
        assert_eq!(racing.await, None);
    }
    assert_eq!(role.0, 1);
}
