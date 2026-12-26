use std::{collections::BTreeMap, env, str::FromStr, time::Duration};

use anyhow::{Context as _, Result, ensure};
use obsr_yocto::plan::PlanLimits;

pub(crate) fn required(name: &str) -> Result<String> {
    let key = format!("OBSR_PLANNER_{name}");
    let value = env::var(&key).with_context(|| format!("read {key}"))?;
    ensure!(!value.is_empty(), "{key} is empty");
    Ok(value)
}

pub(crate) fn number<T: FromStr>(name: &str, default: T) -> Result<T> {
    let key = format!("OBSR_PLANNER_{name}");
    match env::var(&key) {
        Ok(value) => value.parse().ok().with_context(|| format!("invalid {key}")),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(error).with_context(|| format!("read {key}")),
    }
}

pub(crate) struct Settings {
    pub slots: usize,
    pub lease: Duration,
    pub renewal: Duration,
    pub jobs: u32,
    pub plan_bytes: usize,
    pub parse_cache_bytes: u64,
    pub executors: BTreeMap<String, String>,
}

impl Settings {
    pub fn load() -> Result<Self> {
        let slots = number("SLOTS", 4)?;
        let lease = Duration::from_secs(number("LEASE_SECONDS", 60)?);
        let jobs = required("CPU")?
            .parse()
            .context("planner CPU must be a whole number")?;
        let cap = PlanLimits::default().max_bytes;
        let plan_bytes = number("PLAN_LIMIT", cap)?;
        let parse_cache_bytes = number("PARSE_CACHE_MAX_BYTES", 8_u64 << 30)?;
        let executors: BTreeMap<String, String> =
            serde_json::from_str(&required("EXECUTORS")?).context("parse planner executor map")?;
        ensure!(
            (1..=64).contains(&slots),
            "planner SLOTS must be between 1 and 64"
        );
        ensure!(
            (15..=300).contains(&lease.as_secs()),
            "planner LEASE_SECONDS must be between 15 and 300"
        );
        ensure!(jobs > 0, "planner CPU must be positive");
        ensure!(
            (1..=cap).contains(&plan_bytes),
            "planner PLAN_LIMIT exceeds the scheduler limit or is zero"
        );
        ensure!(
            parse_cache_bytes > 0,
            "planner PARSE_CACHE_MAX_BYTES must be positive"
        );
        ensure!(
            !executors.is_empty()
                && executors.iter().all(|(digest, image)| {
                    digest.strip_prefix("sha256:").is_some_and(|hash| {
                        hash.len() == 64
                            && hash
                                .bytes()
                                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                    }) && image
                        .rsplit_once('@')
                        .is_some_and(|(repo, pin)| !repo.is_empty() && pin == digest)
                }),
            "planner executor references must be pinned to their exact allowlisted digest"
        );
        Ok(Self {
            slots,
            lease,
            renewal: lease / 3,
            jobs,
            plan_bytes,
            parse_cache_bytes,
            executors,
        })
    }
}
