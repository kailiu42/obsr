use ::redis::{ErrorKind, RedisResult};

#[derive(Debug)]
pub(super) struct Keys(pub(super) String);

impl Keys {
    pub(super) fn heartbeat(&self, worker: &str) -> String {
        format!("{}worker:{worker}:hb", self.0)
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
