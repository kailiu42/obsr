pub(crate) mod gateway;
pub(crate) mod idp;
pub(crate) mod replay;
pub(crate) mod storage;
pub(crate) mod tls;

use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use md5::Md5;
use obsr_proto::worker::v1::AssignJob;
use sha2::{Digest as _, Sha256};
use tokio::time::timeout;

pub(crate) use self::gateway::{GatewayServer, ProjectServices, Published};
pub(crate) use self::storage::StoreServer;

pub(crate) const RECIPE_NAME: &str = "demo.spec";
pub(crate) const RECIPE: &[u8] = b"Name: demo\n";
pub(crate) const BINARY: &[u8] = b"fixture build dependency\n";
pub(crate) const BINARY_MD5: &str = "0123456789abcdef0123456789abcdef";

const DEADLINE: Duration = Duration::from_secs(10);

pub(crate) fn project_public_key_armor() -> &'static [u8] {
    // Valid, noncanonical wire bytes make accidental normalization observable.
    static ARMOR: LazyLock<String> =
        LazyLock::new(|| include_str!("../fixtures/project-public-key.asc").replace('\n', "\r\n"));
    ARMOR.as_bytes()
}

fn assignment(job: u64, lease: u64, lease_ttl: u64, buildinfo: String) -> AssignJob {
    AssignJob {
        job_id: job,
        attempt: 1,
        lease_id: lease,
        lease_expires_at: unix_after(lease_ttl),
        job_name: format!("fixture-{job}"),
        buildinfo: buildinfo.into_bytes(),
        capability_token: capability(job, lease),
        ..Default::default()
    }
}

fn source_revision(sources: &[(&str, &[u8])]) -> String {
    let mut sources = sources.to_vec();
    sources.sort_unstable_by_key(|(name, _)| *name);
    let mut listing = String::new();
    for (name, bytes) in sources {
        writeln!(&mut listing, "{}  {name}", hex_md5(bytes)).expect("write source revision");
    }
    hex_md5(listing.as_bytes())
}

pub(crate) fn capability(job: u64, lease: u64) -> String {
    format!("obsrcap.fixture-{job}-{lease}")
}

fn unix_after(seconds: u64) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Unix clock")
        .as_secs()
        + seconds
}

fn hex_md5(data: &[u8]) -> String {
    lower_hex(&Md5::digest(data))
}

fn hex_sha256(data: &[u8]) -> String {
    lower_hex(&Sha256::digest(data))
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut text, "{byte:02x}").expect("write hex into string");
    }
    text
}

pub(crate) fn write_private(path: &Path, value: &str) {
    OpenOptions::new()
        .mode(0o600)
        .create_new(true)
        .write(true)
        .open(path)
        .expect("create private fixture file")
        .write_all(value.as_bytes())
        .expect("write private fixture file");
}

pub(crate) async fn within<T>(description: &str, future: impl Future<Output = T>) -> T {
    timeout(DEADLINE, future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {description}"))
}
