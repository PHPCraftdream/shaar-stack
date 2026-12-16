//! The worker/blocking sizing of the shared runtime (see the parent module
//! documentation): the private test layout seam, the typed too-small
//! failure, the checked wide-math split of a configured thread total, and
//! the effective sizing of the CURRENT configuration.

/// The private test layout: supervisor=1, host=1, one worker, two blocking
/// slots — the whole SDK topology then fits a five-live-thread ceiling.
fn test_layout() -> Option<(usize, usize)> {
    super::work::test_layout()
}

/// The typed failure of a configured thread total: below the minimum four
/// (supervisor + host, one worker, one blocking slot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::startup::facade::runtime) struct TotalTooSmall;

/// The effective worker/blocking sizing for one shared runtime.
pub(super) fn sizing() -> Result<(usize, usize), TotalTooSmall> {
    test_layout().map_or_else(
        || {
            let parallelism = std::thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(1);
            let configured = super::work::configured_total();
            match configured {
                Some(total) => sized_to_total(total, parallelism),
                None => Ok((parallelism, parallelism.min(4))),
            }
        },
        Ok,
    )
}

/// Checked wide-math split of a configured total `T`; totals below the
/// minimum four are rejected with [`TotalTooSmall`].
pub(in crate::startup::facade::runtime) fn sized_to_total(
    total: usize,
    parallelism: usize,
) -> Result<(usize, usize), TotalTooSmall> {
    let wide = total as u128;
    let reserved = 2u128;
    if wide < reserved + 2 {
        return Err(TotalTooSmall);
    }
    let share = (wide - reserved).div_ceil(2);
    let workers = (parallelism as u128).min(share);
    let blocking = (wide - reserved - workers).min(512);
    Ok((workers as usize, blocking as usize))
}

/// Shared checked split of the configured total: supervisor and host are
/// reserved, then the remaining worker/blocking budget is sized once.
pub(crate) fn layout_for_total(total: u32) -> Result<(usize, usize), TotalTooSmall> {
    let parallelism = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    sized_to_total(total as usize, parallelism)
}
