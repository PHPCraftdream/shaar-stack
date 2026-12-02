use super::*;

#[tokio::test]
async fn terminal_join_failure_is_cached_and_never_repolled() {
    let mut maintenance = Maintenance::spawn_failing_for_tests();
    maintenance.signal_stop();
    assert!(maintenance.wait_watcher_stopped().await);
    assert!(matches!(
        maintenance.join_task().await,
        Some(MaintenanceJoin::Failed(MaintenanceJoinFailure::Panicked))
    ));
    // A second observation replays the cached failure; re-polling the
    // consumed handle would panic and fail this test.
    assert!(matches!(
        maintenance.join_task().await,
        Some(MaintenanceJoin::Failed(MaintenanceJoinFailure::Panicked))
    ));
}

#[test]
fn publication_retry_pauses_grow_and_end_at_a_minute() {
    assert!(RETRIES.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(RETRIES[RETRIES.len() - 1], Duration::from_secs(60));
}
