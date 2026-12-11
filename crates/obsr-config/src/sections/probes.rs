use std::net::{Ipv4Addr, SocketAddr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Bind address for health, readiness, and metrics probes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ProbesConfig {
    /// Address for the probe listener.
    #[serde(default = "listen")]
    pub listen: SocketAddr,
}

impl Default for ProbesConfig {
    fn default() -> Self {
        Self { listen: listen() }
    }
}

fn listen() -> SocketAddr {
    (Ipv4Addr::UNSPECIFIED, 9464).into()
}
