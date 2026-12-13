use std::time::Duration;

use tokio::time::Instant;

use super::CONCURRENCY;

const MAX_DELAY: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
pub(crate) enum Observation {
    Unavailable(&'static str),
    Responded,
    Inconclusive,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Transition {
    Opened { code: &'static str, delay: Duration },
    Recovered { downtime: Duration },
    Unchanged,
}

struct Outage {
    since: Instant,
    delay: Duration,
    // None while half-open: only a single probe may be in flight.
    probe_at: Option<Instant>,
}

pub(super) struct SignerBreaker {
    first_probe: Duration,
    outage: Option<Outage>,
}

impl SignerBreaker {
    pub(super) fn new(first_probe: Duration) -> Self {
        Self {
            first_probe,
            outage: None,
        }
    }

    pub(super) fn capacity(&self) -> u32 {
        match &self.outage {
            None => CONCURRENCY,
            Some(outage) if outage.probe_at.is_some() => 0,
            Some(_) => 1,
        }
    }

    // Drain the original batch before probing: a late success from a peer
    // of the failing claim is not evidence of recovery.
    pub(super) async fn wait_for_probe(&self) {
        match self.outage.as_ref().and_then(|outage| outage.probe_at) {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    }

    pub(super) fn half_open(&mut self) {
        if let Some(outage) = &mut self.outage {
            outage.probe_at = None;
        }
    }

    pub(super) fn observe(&mut self, observation: Observation) -> Transition {
        let now = Instant::now();
        match (observation, &mut self.outage) {
            (Observation::Unavailable(code), None) => {
                let delay = self.first_probe;
                self.outage = Some(Outage {
                    since: now,
                    delay,
                    probe_at: Some(now + delay),
                });
                Transition::Opened { code, delay }
            }
            (Observation::Unavailable(_), Some(outage)) if outage.probe_at.is_none() => {
                outage.delay = (outage.delay * 2).min(MAX_DELAY);
                outage.probe_at = Some(now + outage.delay);
                Transition::Unchanged
            }
            (Observation::Responded, Some(outage)) if outage.probe_at.is_none() => {
                let downtime = now - outage.since;
                self.outage = None;
                Transition::Recovered { downtime }
            }
            _ => Transition::Unchanged,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn probes_back_off_until_a_real_response() {
        let mut breaker = SignerBreaker::new(Duration::from_secs(5));
        assert_eq!(breaker.capacity(), CONCURRENCY);
        for seconds in [5, 10, 20, 40, 60, 60] {
            let start = Instant::now();
            breaker.observe(Observation::Unavailable("unavailable"));
            assert_eq!(
                breaker.observe(Observation::Responded),
                Transition::Unchanged
            );
            assert_eq!(
                breaker.observe(Observation::Unavailable("cancelled")),
                Transition::Unchanged
            );
            assert_eq!(breaker.capacity(), 0);
            breaker.wait_for_probe().await;
            assert_eq!(start.elapsed(), Duration::from_secs(seconds));
            breaker.half_open();
            breaker.observe(Observation::Inconclusive);
            assert_eq!(breaker.capacity(), 1);
        }
        assert_eq!(
            breaker.observe(Observation::Responded),
            Transition::Recovered {
                downtime: Duration::from_secs(195)
            }
        );
        assert_eq!(breaker.capacity(), CONCURRENCY);
        let start = Instant::now();
        breaker.observe(Observation::Unavailable("unavailable"));
        breaker.wait_for_probe().await;
        assert_eq!(start.elapsed(), Duration::from_secs(5));
    }
}
