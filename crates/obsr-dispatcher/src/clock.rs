//! Dispatcher wall clock. PostgreSQL remains authoritative for lease deadlines.

use time::OffsetDateTime;

/// Time used for token issuance, renewal scheduling and heartbeat freshness.
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

pub(super) struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

#[cfg(feature = "testing")]
mod manual {
    use std::{sync::Mutex, time::Duration};

    use super::{Clock, OffsetDateTime};

    /// Controllable clock for deterministic dispatch traces.
    #[derive(Debug)]
    pub struct ManualClock(Mutex<OffsetDateTime>);

    impl ManualClock {
        #[must_use]
        pub fn new(now: OffsetDateTime) -> Self {
            Self(Mutex::new(now))
        }

        pub fn advance(&self, by: Duration) {
            *self.0.lock().expect("test clock poisoned") += by;
        }
    }

    impl Clock for ManualClock {
        fn now(&self) -> OffsetDateTime {
            *self.0.lock().expect("test clock poisoned")
        }
    }
}

#[cfg(feature = "testing")]
pub use manual::ManualClock;
