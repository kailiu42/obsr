//! Filesystem pressure and sparse root disk accounting.

use std::path::Path;

use rustix::{fs::statvfs, io};

pub(crate) struct DiskPressure {
    low: u8,
    high: u8,
    paused: bool,
}

impl DiskPressure {
    pub(crate) const fn new(low: u8, high: u8) -> Self {
        Self {
            low,
            high,
            paused: false,
        }
    }

    pub(crate) const fn paused(&self) -> bool {
        self.paused
    }

    /// Sample the build filesystem, returning whether admission changed.
    pub(crate) fn sample(&mut self, path: &Path) -> bool {
        self.sample_with(path, |path| {
            let stats = statvfs(path)?;
            Ok((stats.f_blocks, stats.f_bavail, stats.f_frsize))
        })
    }

    /// The reader returns (total blocks, available blocks, fragment size).
    pub(crate) fn sample_with(
        &mut self,
        path: &Path,
        read: impl FnOnce(&Path) -> io::Result<(u64, u64, u64)>,
    ) -> bool {
        let was_paused = self.paused;
        match read(path) {
            Ok((blocks, available, fragment_size))
                if blocks > 0 && available <= blocks && fragment_size > 0 =>
            {
                let available_bytes = u128::from(available) * u128::from(fragment_size);
                metrics::gauge!("obsr_worker_disk_available_bytes").set(available_bytes as f64);

                let used = u128::from(blocks - available) * 100;
                let blocks = u128::from(blocks);
                self.paused = if was_paused {
                    used > blocks * u128::from(self.low)
                } else {
                    used >= blocks * u128::from(self.high)
                };
                if !was_paused && self.paused {
                    tracing::warn!(
                        path = %path.display(),
                        available_bytes,
                        high_percent = self.high,
                        "pausing build admission at the disk high watermark"
                    );
                } else if was_paused && !self.paused {
                    tracing::info!(
                        path = %path.display(),
                        available_bytes,
                        low_percent = self.low,
                        "resuming build admission at or below the disk low watermark"
                    );
                }
            }
            Ok((blocks, available, fragment_size)) => {
                self.paused = true;
                metrics::counter!("obsr_worker_disk_sample_errors_total").increment(1);
                if !was_paused {
                    tracing::warn!(
                        path = %path.display(),
                        blocks,
                        available,
                        fragment_size,
                        "pausing build admission after an invalid disk sample"
                    );
                }
            }
            Err(error) => {
                self.paused = true;
                metrics::counter!("obsr_worker_disk_sample_errors_total").increment(1);
                if !was_paused {
                    tracing::warn!(
                        path = %path.display(),
                        %error,
                        "pausing build admission after disk sampling failed"
                    );
                }
            }
        }
        metrics::gauge!("obsr_worker_disk_pressure_paused").set(if self.paused {
            1.0
        } else {
            0.0
        });
        self.paused != was_paused
    }
}

/// Discount only the sparse root portion of the full disk charge.
pub(super) fn disk_cost(full: u64, root: u64, ratio: u8) -> Option<u64> {
    if ratio == 0 {
        return None;
    }
    full.checked_sub(root)?
        .checked_add(root.div_ceil(u64::from(ratio)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_pressure_uses_inclusive_watermarks_without_rounding() {
        let mut pressure = DiskPressure::new(75, 85);
        let path = Path::new("/builds");
        assert!(!pressure.paused());
        // Large counters exercise the widened percentage and byte arithmetic.
        let unit = u64::MAX / 1_000;
        for (available, changed, paused) in [
            (151, false, false),
            (150, true, true),
            (200, false, true),
            (249, false, true),
            (250, true, false),
        ] {
            assert_eq!(
                pressure.sample_with(path, |_| Ok((1_000 * unit, available * unit, 4096))),
                changed
            );
            assert_eq!(pressure.paused(), paused);
        }
    }

    #[test]
    fn invalid_and_failed_samples_pause_until_a_valid_low_sample() {
        let path = Path::new("/builds");
        for invalid in [
            Ok((0, 0, 4096)),
            Ok((100, 101, 4096)),
            Ok((100, 100, 0)),
            Err(io::Errno::IO),
        ] {
            let mut pressure = DiskPressure::new(75, 85);
            assert!(pressure.sample_with(path, |_| invalid));
            assert!(pressure.paused());
            assert!(!pressure.sample_with(path, |_| invalid));
            assert!(!pressure.sample_with(path, |_| Ok((100, 20, 4096))));
            assert!(pressure.paused());
            assert!(pressure.sample_with(path, |_| Ok((100, 25, 4096))));
            assert!(!pressure.paused());
        }
    }

    #[test]
    fn disk_cost_discounts_only_the_root_and_rounds_up_without_overflow() {
        assert_eq!(disk_cost(109, 101, 1), Some(109));
        assert_eq!(disk_cost(109, 101, 4), Some(34));
        assert_eq!(disk_cost(109, 0, 4), Some(109));
        assert_eq!(disk_cost(109, 110, 1), None);
        assert_eq!(disk_cost(109, 101, 0), None);
        assert_eq!(disk_cost(u64::MAX, u64::MAX, 1), Some(u64::MAX));
        assert_eq!(disk_cost(u64::MAX, u64::MAX, 4), Some(1 << 62));
    }
}
