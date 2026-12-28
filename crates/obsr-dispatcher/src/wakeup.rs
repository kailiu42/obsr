//! Shared PostgreSQL notifications for claim, cancellation, and SysRq routing.

use obsr_db::build::jobs::SysrqHint;
use obsr_db::wakeup::{Subscription, Topic, Wakeup, WakeupBus};
use obsr_model::types::{Arch, JobId};
use uuid::Uuid;

use crate::Gateway;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Hint {
    Job(Arch),
    Exhausted(Arch),
    Cancel(JobId),
    Sysrq(SysrqHint),
    BadhostCleared(String),
    Resync,
}

enum Notice<'hint> {
    Dispatch(Hint),
    Registered { worker: &'hint str, session: Uuid },
}

fn parse(payload: &str) -> Option<Notice<'_>> {
    let (kind, value) = payload.split_once(':')?;
    let hint = match kind {
        "job" => Hint::Job(value.parse().ok()?),
        "exhausted" => Hint::Exhausted(value.parse().ok()?),
        "cancel" => {
            let id = value.parse().ok().filter(|id| *id > 0)?;
            Hint::Cancel(JobId::new(id))
        }
        "sysrq" => Hint::Sysrq(payload.parse().ok()?),
        "badhost-cleared" if !value.is_empty() => Hint::BadhostCleared(value.to_owned()),
        "worker" => {
            let (worker, session) = value.rsplit_once(':')?;
            if worker.is_empty() {
                return None;
            }
            return Some(Notice::Registered {
                worker,
                session: session.parse().ok()?,
            });
        }
        _ => return None,
    };
    Some(Notice::Dispatch(hint))
}

pub(crate) fn registration(worker: &str, session: Uuid) -> String {
    format!("worker:{worker}:{session}")
}

pub(crate) async fn start(g: &Gateway) -> anyhow::Result<()> {
    let mut subscription = g.0.bus.subscribe(&[Topic::Dispatch]).await?;
    let registry = g.0.registry.clone();
    let shutdown = g.0.shutdown.clone();
    let claims = g.0.claims.clone();
    tokio::spawn(async move {
        loop {
            let wakeup = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                wakeup = subscription.recv() => wakeup,
            };
            let Some(wakeup) = wakeup else { break };
            match wakeup {
                Wakeup::Resync => registry.publish(Hint::Resync),
                Wakeup::Hint { hint, .. } => match parse(&hint) {
                    Some(Notice::Registered { worker, session }) => {
                        registry.observe_registration(worker, session);
                    }
                    Some(Notice::Dispatch(Hint::Cancel(_))) if claims.cancel_hints_suppressed() => {
                    }
                    Some(Notice::Dispatch(hint)) => registry.publish(hint),
                    None => {}
                },
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_payloads_do_not_accept_invalid_job_ids() {
        assert!(matches!(
            parse("cancel:42"),
            Some(Notice::Dispatch(Hint::Cancel(id))) if id.get() == 42
        ));
        for payload in [
            "cancel:0",
            "cancel:-1",
            "cancel:9223372036854775808",
            "cancel:7:1",
        ] {
            assert!(parse(payload).is_none(), "{payload}");
        }
    }

    #[test]
    fn malformed_sysrq_notifications_are_ignored() {
        for payload in [
            "sysrq:42:3",
            "sysrq:0:3:t",
            "sysrq:42:0:t",
            "sysrq:42:3:",
            "sysrq:42:3:  ",
            "sysrq:42:3:t ",
            "sysrq:42:3:t:extra",
        ] {
            assert!(parse(payload).is_none(), "{payload:?}");
        }
    }

    #[test]
    fn registration_preserves_worker_id_and_generation() {
        let session = Uuid::new_v4();
        let payload = registration("pool:worker", session);
        assert!(matches!(
            parse(&payload),
            Some(Notice::Registered { worker: "pool:worker", session: found }) if found == session
        ));
    }
}
