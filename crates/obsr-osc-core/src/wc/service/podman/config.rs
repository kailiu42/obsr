use std::{net::Ipv4Addr, path::Path};

use serde::Deserialize;
use tokio::process::Command;
use url::{Host as UrlHost, Url};

use super::{WcError, bind_argument, inspect, invalid};

const IMAGE_ENV: &str = "OBSR_OSC_SOURCE_SERVICES_IMAGE";
const IMAGE_NAME: &str = "obsr-source-services";
const EGRESS_POLICY: &str = "/etc/obsr/osc-source-services.json";
const EGRESS_CA: &str = "/etc/obsr/osc-source-services-proxy-ca.crt";
const CA_FILE: &str = "proxy-ca.crt";
const PROXY_ERROR: &str =
    "local download requires a verified administrator-configured proxy network";

pub(super) struct Image {
    reference: String,
    bare_name: bool,
}

impl Image {
    pub(super) fn configured() -> Result<Self, WcError> {
        std::env::var(IMAGE_ENV)
            .ok()
            .and_then(Self::parse)
            .ok_or_else(|| {
                invalid(
                    "set OBSR_OSC_SOURCE_SERVICES_IMAGE to a local obsr-source-services image pinned by SHA-256",
                )
            })
    }

    fn parse(reference: String) -> Option<Self> {
        let (name, digest) = reference.split_once("@sha256:")?;
        let bare_name = name == IMAGE_NAME;
        if !hash(digest) || (!bare_name && !qualified_image_name(name)) {
            return None;
        }
        Some(Self {
            reference,
            bare_name,
        })
    }

    pub(super) async fn local_id(&self) -> Result<String, WcError> {
        const REASON: &str = "the pinned obsr-source-services image is not available locally";
        let images: Vec<LocalImage> =
            inspect(&["image", "inspect", &self.reference], REASON).await?;
        let [image] = images.as_slice() else {
            return Err(invalid(REASON));
        };
        let id = image.id.strip_prefix("sha256:").unwrap_or(&image.id);
        if image.os == "linux"
            && hash(id)
            && image.repo_digests.iter().any(|digest| self.matches(digest))
        {
            return Ok(id.to_owned());
        }
        Err(invalid(REASON))
    }

    fn matches(&self, digest: &str) -> bool {
        digest == self.reference
            || (self.bare_name
                && digest
                    .rsplit_once('/')
                    .is_some_and(|(_, leaf)| leaf == self.reference))
    }
}

fn qualified_image_name(name: &str) -> bool {
    let Some((registry, repository)) = name.split_once('/') else {
        return false;
    };
    let (host, port) = registry
        .split_once(':')
        .map_or((registry, None), |(host, port)| (host, Some(port)));
    let valid_host = (host == "localhost" || host.contains('.'))
        && host.split('.').all(|label| {
            valid_component(label)
                && !label.contains('_')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    valid_host
        && port.is_none_or(|port| {
            port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 0)
        })
        && repository.rsplit('/').next() == Some(IMAGE_NAME)
        && repository.split('/').all(valid_repository_part)
}

fn valid_repository_part(value: &str) -> bool {
    let word = |byte: char| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let mut rest = value.trim_start_matches(word);
    if rest.len() == value.len() {
        return false;
    }
    while !rest.is_empty() {
        let suffix = match rest.as_bytes()[0] {
            b'-' => rest.trim_start_matches('-'),
            b'.' => &rest[1..],
            b'_' => rest.strip_prefix("__").unwrap_or(&rest[1..]),
            _ => return false,
        };
        rest = suffix.trim_start_matches(word);
        if rest.len() == suffix.len() {
            return false;
        }
    }
    true
}

fn valid_component(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
        })
}

fn hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LocalImage {
    id: String,
    os: String,
    repo_digests: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Host {
    os: String,
    service_is_remote: bool,
    cgroup_version: String,
    network_backend: String,
    security: Security,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Security {
    rootless: bool,
    seccomp_enabled: bool,
    seccomp_profile_path: String,
}

impl Host {
    pub(super) fn check(self, network: bool) -> Result<String, WcError> {
        let seccomp = &self.security.seccomp_profile_path;
        if self.os == "linux"
            && !self.service_is_remote
            && self.cgroup_version == "v2"
            && self.security.rootless
            && self.security.seccomp_enabled
            && Path::new(seccomp).is_absolute()
            && Path::new(seccomp).is_file()
            && (!network || self.network_backend == "netavark")
        {
            return Ok(self.security.seccomp_profile_path);
        }
        Err(invalid(
            "local source services need local rootless Podman with seccomp and delegated cgroups v2 (Netavark for downloads)",
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DownloadPolicy {
    network_id: String,
    proxy_url: String,
    proxy_ip: Ipv4Addr,
    proxy_only: bool,
}

pub(super) struct Download {
    policy: DownloadPolicy,
    host: String,
    ca_mount: String,
}

impl Download {
    pub(super) async fn prepare(state: &Path) -> Result<Self, WcError> {
        let policy: DownloadPolicy = serde_json::from_slice(&administrator_file(EGRESS_POLICY)?)
            .map_err(|_| invalid(PROXY_ERROR))?;
        let host = policy.check()?;
        let ca = administrator_file(EGRESS_CA)?;
        if !public_certificates(&ca) {
            return Err(invalid(PROXY_ERROR));
        }
        let path = state.join(CA_FILE);
        tokio::fs::write(&path, ca).await?;
        let download = Self {
            policy,
            host,
            ca_mount: bind_argument(&path, "/trust/ca.crt")?,
        };
        download.check_network().await?;
        Ok(download)
    }

    pub(super) async fn check_network(&self) -> Result<(), WcError> {
        let networks: Vec<Network> = inspect(
            &["network", "inspect", &self.policy.network_id],
            PROXY_ERROR,
        )
        .await?;
        if let [network] = networks.as_slice()
            && network.check(&self.policy)
        {
            return Ok(());
        }
        Err(invalid(PROXY_ERROR))
    }

    pub(super) fn apply(&self, cmd: &mut Command) {
        // The trusted administrator attests that packet filtering also blocks local
        // bridge peers and host services, permitting TCP only to this proxy's IP:port.
        // Neither proxy variables nor Podman's `internal` flag can attest to that.
        cmd.arg(format!("--network={}", self.policy.network_id))
            .arg("--hosts-file=none")
            .arg("--dns=none")
            .arg("--sysctl=net.ipv6.conf.all.disable_ipv6=1")
            .arg("--sysctl=net.ipv6.conf.default.disable_ipv6=1")
            .arg(format!("--env=HTTPS_PROXY={}", self.policy.proxy_url))
            .arg(format!("--env=OBSR_PROXY_IP={}", self.policy.proxy_ip))
            .arg(&self.ca_mount);
        if self.host.parse::<Ipv4Addr>().is_err() {
            cmd.arg(format!("--add-host={}:{}", self.host, self.policy.proxy_ip));
        }
    }
}

impl DownloadPolicy {
    fn check(&self) -> Result<String, WcError> {
        let Some(authority) = self.proxy_url.strip_prefix("https://") else {
            return Err(invalid(PROXY_ERROR));
        };
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        if !self.proxy_only
            || !hash(&self.network_id)
            || !self.proxy_ip.is_private()
            || authority.ends_with(':')
            || authority.contains(['@', '/', '\\', '?', '#', '%'])
            || authority.chars().any(char::is_whitespace)
        {
            return Err(invalid(PROXY_ERROR));
        }
        let url = Url::parse(&self.proxy_url).map_err(|_| invalid(PROXY_ERROR))?;
        if url.port() == Some(0) || authority.chars().any(char::is_control) {
            return Err(invalid(PROXY_ERROR));
        }
        match url.host() {
            Some(UrlHost::Domain(host))
                if host.contains('.')
                    && host
                        .split('.')
                        .all(|label| !label.contains('_') && valid_component(label)) =>
            {
                Ok(host.to_owned())
            }
            Some(UrlHost::Ipv4(ip))
                if ip == self.proxy_ip
                    && authority.split(':').next() == Some(ip.to_string().as_str()) =>
            {
                Ok(ip.to_string())
            }
            _ => Err(invalid(PROXY_ERROR)),
        }
    }
}

#[derive(Deserialize)]
struct Network {
    id: String,
    driver: String,
    internal: bool,
    dns_enabled: bool,
    ipv6_enabled: bool,
    subnets: Vec<Subnet>,
    routes: Option<Vec<serde_json::Value>>,
}

#[derive(Deserialize)]
struct Subnet {
    subnet: String,
    gateway: Ipv4Addr,
}

impl Network {
    fn check(&self, policy: &DownloadPolicy) -> bool {
        let [subnet] = self.subnets.as_slice() else {
            return false;
        };
        self.id == policy.network_id
            && self.driver == "bridge"
            && self.internal
            && !self.dns_enabled
            && !self.ipv6_enabled
            && self.routes.as_ref().is_none_or(Vec::is_empty)
            && subnet.contains_peer(policy.proxy_ip)
    }
}

impl Subnet {
    fn contains_peer(&self, ip: Ipv4Addr) -> bool {
        let Some((network, prefix)) = self.subnet.split_once('/') else {
            return false;
        };
        let (Ok(network), Ok(prefix)) = (network.parse::<Ipv4Addr>(), prefix.parse::<u32>()) else {
            return false;
        };
        if !(1..=30).contains(&prefix) || ip == self.gateway {
            return false;
        }
        let mask = u32::MAX << (32 - prefix);
        let network = u32::from(network) & mask;
        let ip = u32::from(ip);
        ip & mask == network && ip != network && ip != (network | !mask)
    }
}

#[cfg(target_os = "linux")]
fn administrator_file(path: &str) -> Result<Vec<u8>, WcError> {
    use std::{fs, io::Read, os::unix::fs::MetadataExt};

    fn owned(metadata: &fs::Metadata) -> bool {
        metadata.uid() == 0 && metadata.mode() & 0o022 == 0
    }

    let path = Path::new(path);
    for directory in path.ancestors().skip(1) {
        if !fs::symlink_metadata(directory)
            .is_ok_and(|metadata| metadata.is_dir() && owned(&metadata))
        {
            return Err(invalid(PROXY_ERROR));
        }
    }
    if !fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file() && owned(&metadata)) {
        return Err(invalid(PROXY_ERROR));
    }
    let file = fs::File::open(path).map_err(|_| invalid(PROXY_ERROR))?;
    const LIMIT: u64 = 256 * 1024;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid(PROXY_ERROR))?;
    if bytes.len() as u64 > LIMIT {
        return Err(invalid(PROXY_ERROR));
    }
    Ok(bytes)
}

#[cfg(not(target_os = "linux"))]
fn administrator_file(_: &str) -> Result<Vec<u8>, WcError> {
    Err(invalid(PROXY_ERROR))
}

fn public_certificates(pem: &[u8]) -> bool {
    let Ok(pem) = std::str::from_utf8(pem) else {
        return false;
    };
    let mut seen = false;
    let mut payload = false;
    let mut certificate = false;
    for line in pem.lines().map(str::trim).filter(|line| !line.is_empty()) {
        match line {
            "-----BEGIN CERTIFICATE-----" if !certificate => {
                certificate = true;
                payload = false;
            }
            "-----END CERTIFICATE-----" if certificate && payload => {
                certificate = false;
                seen = true;
            }
            line if certificate
                && line
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte)) =>
            {
                payload = true;
            }
            _ => return false,
        }
    }
    seen && !certificate
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn image_must_use_the_fixed_name_and_an_exact_content_digest() {
        for image in [
            IMAGE_NAME,
            "ghcr.io/example/obsr-source-services",
            "localhost:5000/example/obsr-source-services",
        ] {
            let reference = format!("{image}@sha256:{DIGEST}");
            assert!(Image::parse(reference).is_some(), "{image}");
        }
        for image in [
            format!("{IMAGE_NAME}:latest@sha256:{DIGEST}"),
            format!("docker://ghcr.io/example/{IMAGE_NAME}@sha256:{DIGEST}"),
            format!("ghcr.io/example/{IMAGE_NAME}-other@sha256:{DIGEST}"),
            format!("ghcr.io/../{IMAGE_NAME}@sha256:{DIGEST}"),
            format!("example/{IMAGE_NAME}@sha256:{DIGEST}"),
            format!("ghcr.io/example/{IMAGE_NAME}@sha256:{}", &DIGEST[..63]),
            format!("{IMAGE_NAME}@sha256:{}", DIGEST.to_uppercase()),
            format!("{IMAGE_NAME}@sha256:{DIGEST}\n"),
        ] {
            assert!(Image::parse(image.clone()).is_none(), "{image}");
        }
    }

    #[test]
    fn download_policy_rejects_bypasses_and_unattested_networks() {
        let mut policy = DownloadPolicy {
            network_id: DIGEST.to_owned(),
            proxy_url: "https://proxy.example.test:8443".to_owned(),
            proxy_ip: Ipv4Addr::new(10, 77, 0, 10),
            proxy_only: true,
        };
        let mut network = Network {
            id: DIGEST.to_owned(),
            driver: "bridge".to_owned(),
            internal: true,
            dns_enabled: false,
            ipv6_enabled: false,
            subnets: vec![Subnet {
                subnet: "10.77.0.0/24".to_owned(),
                gateway: Ipv4Addr::new(10, 77, 0, 1),
            }],
            routes: None,
        };
        assert!(policy.check().is_ok());
        assert!(network.check(&policy));
        network.dns_enabled = true;
        assert!(!network.check(&policy));
        network.dns_enabled = false;
        network.internal = false;
        assert!(!network.check(&policy));
        network.internal = true;
        policy.proxy_ip = network.subnets[0].gateway;
        assert!(!network.check(&policy));
        policy.proxy_only = false;
        assert!(policy.check().is_err());
        policy.proxy_only = true;
        for url in [
            "http://proxy.example.test",
            "https://user@proxy.example.test",
            "https://@proxy.example.test",
            "https://proxy.example.test/tunnel",
            "https://other.test#proxy.example.test",
            "https://127.0.0.1",
        ] {
            policy.proxy_url = url.to_owned();
            assert!(policy.check().is_err(), "{url}");
        }
    }
}
