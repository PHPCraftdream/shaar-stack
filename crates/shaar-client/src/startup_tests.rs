#![forbid(unsafe_code)]

use std::{
    cell::Cell,
    future::{Future, pending, poll_fn, ready},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    task::Poll,
    time::Duration,
};
use tokio::sync::oneshot;

use super::cli::Invocation;

struct StartupFixture(PathBuf);

impl StartupFixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "shaar-client-startup-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).expect("fresh startup fixture directory");
        Self(path)
    }

    fn config_path(&self) -> PathBuf {
        self.0.join("client.ktav")
    }

    async fn write_direct_config(&self, server_address: SocketAddr, listen: SocketAddr) -> PathBuf {
        let key_path = self.0.join("identity.key");
        let identity = shaar::Identity::create_new(&key_path)
            .await
            .expect("fixture identity is created");
        let key_path_text = key_path.to_string_lossy().replace('\\', "/");
        let config_path = self.config_path();
        std::fs::write(
            &config_path,
            format!(
                "server:: {}\nserver_address:: {server_address}\nlisten:: {listen}\nkey_file:: {key_path_text}\n",
                shaar::PeerKey::of(&identity)
            ),
        )
        .expect("fixture config is written");
        config_path
    }
}

impl Drop for StartupFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn dispatch_config(path: &Path) -> std::process::ExitCode {
    let args = vec![
        "shaar-client".to_owned(),
        "--config".to_owned(),
        path.to_string_lossy().into_owned(),
    ];
    Box::pin(super::run_as("shaar-client", args)).await
}

#[tokio::test]
async fn missing_config_load_is_redacted_and_reaches_the_entry_dispatcher() {
    let fixture = StartupFixture::new();
    let path = fixture.config_path();
    let error = Box::pin(super::run_from_config(path.clone(), false, "shaar-client"))
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "configuration: configuration file loading failed (Io)"
    );
    assert_eq!(
        dispatch_config(&path).await,
        std::process::ExitCode::FAILURE
    );
}

#[tokio::test]
async fn utf16_config_load_is_redacted_and_reaches_the_entry_dispatcher() {
    let fixture = StartupFixture::new();
    let path = fixture.config_path();
    std::fs::write(&path, [0xff, 0xfe, b'a', 0]).expect("UTF-16 fixture bytes are written");
    let error = Box::pin(super::run_from_config(path.clone(), false, "shaar-client"))
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "configuration: configuration file loading failed (InvalidUtf8)"
    );
    assert_eq!(
        dispatch_config(&path).await,
        std::process::ExitCode::FAILURE
    );
}

#[tokio::test]
async fn an_oversized_config_and_one_that_cannot_be_looked_up_are_named_alike() {
    let fixture = StartupFixture::new();
    let path = fixture.config_path();
    let file = std::fs::File::create(&path).expect("the fixture file");
    file.set_len(shaar::config::MAX_CONFIG_BYTES as u64 + 1)
        .expect("the fixture file grows");
    // No system looks up a name with a zero byte in it.
    for (config, kind) in [(path, "TooLarge"), (PathBuf::from("a\0b"), "InvalidInput")] {
        let place = super::cli::Place {
            config: Some(config),
            dir: None,
        };
        let error = Box::pin(super::connect(&place, false, "shaar-client"))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("configuration: configuration file loading failed ({kind})")
        );
    }
}

#[tokio::test]
async fn occupied_loopback_port_is_labeled_and_reaches_the_entry_dispatcher() {
    let occupied = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("occupied loopback port is bound");
    let address = occupied
        .local_addr()
        .expect("occupied address is available");
    let fixture = StartupFixture::new();
    let config_path = fixture.write_direct_config(address, address).await;
    let error = Box::pin(super::run_from_config(
        config_path.clone(),
        false,
        "shaar-client",
    ))
    .await
    .unwrap_err();
    let io_error = error
        .downcast_ref::<std::io::Error>()
        .expect("listen bind error remains an I/O error");
    assert_eq!(io_error.kind(), std::io::ErrorKind::AddrInUse);
    assert_eq!(error.to_string(), "listen bind failed (AddrInUse)");
    assert!(!error.to_string().contains(&address.to_string()));
    assert_eq!(
        dispatch_config(&config_path).await,
        std::process::ExitCode::FAILURE
    );
}

#[tokio::test]
async fn direct_client_cli_requires_a_listen_address_before_serving() {
    let peer = shaar::PeerKey::of(&shaar::Identity::generate());
    let client = shaar::Client::builder(shaar::Identity::generate(), peer)
        .server_address("127.0.0.1:9".parse().unwrap())
        .build()
        .unwrap();
    let config = client.config().clone();
    assert!(config.network().is_none());
    assert_eq!(config.listen(), None);

    let startup = super::run_configured(
        config,
        shaar::Identity::generate(),
        None,
        false,
        "shaar-client",
    );
    let error = tokio::time::timeout(Duration::from_secs(5), startup)
        .await
        .expect("a missing listener must stop startup before serving")
        .unwrap_err();
    assert_eq!(error.to_string(), "missing listen address");
}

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

/// A role that never finds its bootstrap names.
struct Unnamed(u32);

impl shaar::startup::RepeatableStart for Unnamed {
    async fn attempt_start(&mut self) -> Result<(), shaar::startup::StartupError> {
        self.0 += 1;
        Err(shaar::startup::StartupError::BootstrapUnresolved)
    }
}

impl super::RetryWrap for Unnamed {
    fn retrying_after_exhaustion(self) -> Self {
        self
    }
}

async fn check_real_role(exit_without_path: bool, expected: bool) {
    let config = shaar::config::ClientConfig::from_text(
        "server: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a\n\
         server_address: 127.0.0.1:9\nlisten: 127.0.0.1:0\n",
        &shaar::config::ClientOverrides::default(),
    )
    .expect("the real client configuration must parse");
    let seed = std::array::from_fn(|index| {
        if index < 16 {
            0xDA
        } else if exit_without_path {
            2
        } else {
            1
        }
    });
    let identity = shaar::identity::Identity::from_seed(seed);
    let real_role = shaar::startup::ClientRole::new(
        config,
        &identity,
        shaar::network::Limits::default(),
        shaar::startup::RoleOptions::default(),
    )
    .expect("the real client role must build");
    let (role, started) =
        super::retrying_start_until_shutdown(real_role, exit_without_path, ready(()), |_| {}).await;
    assert_eq!(started, None);
    assert_eq!(role.retries_after_exhaustion(), expected);
}

#[tokio::test]
async fn parsed_default_wraps_the_role_and_repeats_the_start() {
    let Ok(Invocation::Connect {
        exit_without_path, ..
    }) = super::cli::parse(["shaar-client", "connect"].into_iter().map(String::from))
    else {
        panic!("connect must parse as a Connect invocation");
    };
    check_real_role(exit_without_path, true).await;
    let reported = Cell::new(false);
    let racing = super::retrying_start_until_shutdown(
        Unnamed(0),
        exit_without_path,
        pending::<()>(),
        |_| reported.set(true),
    );
    tokio::pin!(racing);
    assert!(poll_fn(|cx| Poll::Ready(racing.as_mut().poll(cx).is_pending())).await);
    assert!(reported.get());
}

#[tokio::test]
async fn exit_without_path_keeps_the_role_unwrapped_and_returns_the_first_failure() {
    let Ok(Invocation::Connect {
        exit_without_path, ..
    }) = super::cli::parse(
        ["shaar-client", "connect", "--exit-without-path"]
            .into_iter()
            .map(String::from),
    )
    else {
        panic!("connect with --exit-without-path must parse as a Connect invocation");
    };
    assert!(exit_without_path);
    check_real_role(exit_without_path, false).await;
    let (role, started) = tokio::time::timeout(
        Duration::from_secs(1),
        super::retrying_start_until_shutdown(
            Unnamed(0),
            exit_without_path,
            pending::<()>(),
            |_| {},
        ),
    )
    .await
    .expect("the unwrapped start must return without waiting for shutdown");
    assert_eq!(
        started,
        Some(Err(shaar::startup::StartupError::BootstrapUnresolved))
    );
    assert_eq!(role.0, 1);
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

#[tokio::test]
async fn a_start_without_the_repetition_returns_its_first_failure() {
    let mut role = Unnamed(0);
    let start = shaar::startup::start_repeating(&mut role, false, |_| {});
    assert_eq!(
        super::start_until_shutdown(start, pending::<()>()).await,
        Some(Err(shaar::startup::StartupError::BootstrapUnresolved))
    );
    assert_eq!(role.0, 1);
}
