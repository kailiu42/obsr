use ::redis::{ErrorKind, RedisResult};

#[derive(Debug)]
pub(super) struct Keys(pub(super) String);

impl Keys {
    /// ZSET: `kind:arch:instance` (empty arch outside scheduler) → expiry in server ms.
    pub(super) fn daemon_live(&self) -> String {
        format!("{}daemon:live", self.0)
    }

    /// HASH: same members as `daemon:live` → heartbeat JSON.
    pub(super) fn daemon_docs(&self) -> String {
        format!("{}daemon:hb", self.0)
    }

    /// ZSET: `kind` or `scheduler:arch` → last seen in server ms.
    pub(super) fn daemon_registry(&self) -> String {
        format!("{}daemon:registry", self.0)
    }

    pub(super) fn heartbeat(&self, worker: &str) -> String {
        format!("{}worker:{worker}:hb", self.0)
    }

    pub(super) fn worker_build(&self, worker: &str) -> String {
        format!("{}worker:{worker}:component", self.0)
    }

    pub(super) fn route(&self, worker: &str) -> String {
        format!("{}worker:{worker}:route", self.0)
    }

    pub(super) fn log(&self, job: &str, attempt: u32) -> String {
        format!("{}log:{job}:{attempt}", self.0)
    }

    pub(super) fn channel(&self, topic: &str) -> String {
        format!("{}pub:{topic}", self.0)
    }

    pub(super) fn cache(&self, namespace: &str, version: u32, key: &str) -> RedisResult<String> {
        if namespace.is_empty() || namespace.contains(':') {
            return Err((
                ErrorKind::Client,
                "cache namespace must be nonempty and cannot contain ':'",
            )
                .into());
        }
        Ok(format!("{}cache:{namespace}:v{version}:{key}", self.0))
    }
}
