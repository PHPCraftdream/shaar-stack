//! The slowdown band of the program budget (`soft_streams`, `slow_bytes_per_second`): the typed
//! `slow` option and the ktav fields agree, and each case runs in its own child process.
//! Seed cohort: slowdown cases 0x56-0x58, unique across the test binary.

use std::num::{NonZeroU32, NonZeroU64};

use tokio::time::timeout;

use super::super::FixtureDir;
use super::install::{CHILD_ENV, builder, from_config, run_child};
use super::{WAIT, client_of, echo_target, exchange, key, loopback};
use crate::identity::Identity;
use crate::startup::facade::{
    AllowList, BudgetError, ProgramBudget, ProgramTotals, RunningServer, SdkError, Server,
};

const SLOW_REFUSED_CHILD: &str =
    "startup::facade::tests::direct::slow::slow_fields_without_a_budget_are_refused_child";
const SLOW_EQUIV_CHILD: &str =
    "startup::facade::tests::direct::slow::slow_policy_ktav_and_builder_gates_agree_child";

#[test]
fn slow_fields_without_a_budget_are_refused() {
    run_child(SLOW_REFUSED_CHILD, "slow-refused");
}

#[test]
fn slow_policy_ktav_and_builder_gates_agree() {
    run_child(SLOW_EQUIV_CHILD, "slow-equiv");
}

/// One soft/hard-share pacing oracle against a started Server: holds one stream
/// running below the soft share, then exchanges `payload` on a second stream at
/// the hard share and returns that exchange's elapsed time. The 8192-byte initial
/// burst means a paced 64 KiB exchange at 20 KiB/s cannot finish under `MIN_PACED`.
async fn paced_second_stream_exchange(
    server: &RunningServer,
    payload: &[u8],
) -> std::time::Duration {
    let client = timeout(WAIT, client_of(2, server))
        .await
        .expect("client starts in time")
        .expect("client starts");
    let held = timeout(WAIT, client.connect())
        .await
        .expect("held open resolves in time")
        .expect("the stream below the soft share is admitted");
    // The held stream stays open untouched — neither side written to or shut down — so the
    // echo service cannot finish and release its server charge before the second exchange.
    let started = tokio::time::Instant::now();
    let reply = timeout(WAIT, exchange(&client, payload))
        .await
        .expect("second-stream exchange finishes in time");
    let elapsed = started.elapsed();
    assert_eq!(reply, payload, "the second stream echoes exact bytes");
    drop(held);
    timeout(WAIT, client.shutdown())
        .await
        .expect("client closes in time")
        .expect("client closes cleanly");
    elapsed
}

/// Exact pacing lower bound of [`paced_second_stream_exchange`]: 55_808 bytes (64_000
/// minus the 8192-byte initial burst) at 20_000 bytes per second.
const MIN_PACED: std::time::Duration = std::time::Duration::from_secs(2);

#[test]
#[ignore = "runs only as a spawned child process"]
fn slow_fields_without_a_budget_are_refused_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("slow-refused"));
    // Seed 0x56, unused elsewhere: with no installed budget the slowdown fields have no
    // account to pace against, so both paths refuse naming the field — side-effect-free.
    let error = from_config(0x56, "soft_streams: 1\nslow_bytes_per_second: 20000\n").unwrap_err();
    assert!(
        matches!(&error, SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)),
        "{error}"
    );
    assert!(
        error.to_string().contains("slow_bytes_per_second"),
        "{error}"
    );
    let slow = (
        NonZeroU32::new(1).unwrap(),
        NonZeroU64::new(20_000).unwrap(),
    );
    let slow_err = builder().slow(slow.0, slow.1).build().unwrap_err();
    assert!(
        matches!(
            slow_err,
            SdkError::Budget(BudgetError::SlowPolicyNeedsBudget)
        ),
        "{slow_err}"
    );
    ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(1))).expect("refusals never mark");
}

#[tokio::test]
#[ignore = "runs only as a spawned child process"]
async fn slow_policy_ktav_and_builder_gates_agree_child() {
    assert_eq!(std::env::var(CHILD_ENV).as_deref(), Ok("slow-equiv"));
    ProgramBudget::install(ProgramTotals::new(NonZeroU32::new(4))).expect("install four streams");
    let (target, _accepted) = echo_target().await;
    // The builder path: the typed `slow` option over the installed budget.
    let builder_server = builder()
        .allow(AllowList::new([key(2)]).expect("allowlist"))
        .forward_to(target)
        .bind(loopback())
        .slow(
            NonZeroU32::new(1).expect("positive soft_streams"),
            NonZeroU64::new(20_000).expect("positive slow_bytes_per_second"),
        )
        .build()
        .expect("a slow-configured builder Server builds");
    assert!(
        builder_server.has_stream_budget(),
        "builder path joined the installed budget"
    );
    let builder_server = timeout(WAIT, builder_server.start())
        .await
        .expect("builder Server starts in time")
        .expect("builder Server starts");
    // The ktav path: the same pair as fields in a real on-disk server.ktav.
    let dir = FixtureDir::new();
    Identity::create_new(dir.0.join("server.key"))
        .await
        .unwrap();
    std::fs::write(
        dir.0.join("allowed.txt"),
        format!("# clients\n{}\n", key(2)),
    )
    .unwrap();
    std::fs::write(
        dir.0.join("server.ktav"),
        format!(
            concat!(
                "target:: {}\nbind:: 127.0.0.1:0\nkey_file:: {}\n",
                "allowlist_path:: {}\nsoft_streams: 1\n",
                "slow_bytes_per_second: 20000\n"
            ),
            target,
            dir.0.join("server.key").display(),
            dir.0.join("allowed.txt").display()
        ),
    )
    .unwrap();
    let config_server = timeout(WAIT, Server::from_config_file(dir.0.join("server.ktav")))
        .await
        .expect("file Server loads in time")
        .expect("file Server loads");
    assert!(
        config_server.has_stream_budget(),
        "file path joined the installed budget"
    );
    let config_server = timeout(WAIT, config_server.start())
        .await
        .expect("file Server starts in time")
        .expect("file Server starts");
    let payload = vec![0xa5; 64_000];
    let builder_elapsed = paced_second_stream_exchange(&builder_server, &payload).await;
    assert!(
        builder_elapsed >= MIN_PACED,
        "the builder-configured band is paced, took {builder_elapsed:?}"
    );
    let config_elapsed = paced_second_stream_exchange(&config_server, &payload).await;
    assert!(
        config_elapsed >= MIN_PACED,
        "the ktav-configured band is paced, took {config_elapsed:?}"
    );
    timeout(WAIT, builder_server.shutdown())
        .await
        .expect("builder Server closes in time")
        .expect("builder Server closes cleanly");
    timeout(WAIT, config_server.shutdown())
        .await
        .expect("file Server closes in time")
        .expect("file Server closes cleanly");
}
