use obsr_proto::worker::v1::ResultFile;

use super::{Published, StoreServer, hex_md5, hex_sha256};

pub(crate) fn verified_upload<'a>(
    store: &StoreServer,
    commit: &'a Published,
    name: &str,
) -> (Vec<u8>, &'a ResultFile) {
    let file = commit
        .request
        .files
        .iter()
        .find(|file| file.name == name)
        .unwrap_or_else(|| panic!("missing manifest entry for {name}"));
    let bytes = store.staged(commit.request.job_id, commit.request.attempt, name);
    assert_eq!(file.size, bytes.len() as u64, "{name} length");
    assert_eq!(file.sha256, hex_sha256(&bytes), "{name} SHA-256");
    assert_eq!(file.md5, hex_md5(&bytes), "{name} MD5");
    (bytes, file)
}
