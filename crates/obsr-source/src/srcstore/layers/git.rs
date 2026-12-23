//! Git object verification against a validated manifest and pinned blob files.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};

use obsr_model::scm::CommitSha;
use obsr_model::types::Sha256;
use obsr_storage_client::v1::layers::{LayerEntryKind, LayerManifest, LayerRejection, LayerUpload};
use sha1::Sha1;
use sha2::{Digest, Sha256 as Sha256Hasher};
use time::OffsetDateTime;

const MAX_COMMIT_BYTES: usize = 1024 * 1024;
// Git LFS only examines blobs smaller than this cutoff for pointer objects.
const LFS_POINTER_CUTOFF: usize = 1024;
const READ_CHUNK_BYTES: usize = 16 * 1024;

/// Parsed metadata from the verified commit object, not the client's claims.
#[derive(Debug)]
pub(super) struct Commit {
    pub(super) sha: CommitSha,
    pub(super) author: Option<String>,
    pub(super) subject: Option<String>,
    pub(super) authored_at: Option<OffsetDateTime>,
    tree: GitOid,
}

impl Commit {
    pub(super) fn format(&self) -> ObjectFormat {
        match self.tree {
            GitOid::Sha1(_) => ObjectFormat::Sha1,
            GitOid::Sha256(_) => ObjectFormat::Sha256,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum VerifyError {
    #[error(transparent)]
    Rejected(#[from] LayerRejection),
    #[error("reading pinned layer blob: {0}")]
    Storage(#[from] io::Error),
}

#[derive(Debug, Clone, Copy)]
pub(super) enum ObjectFormat {
    Sha1,
    Sha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GitOid {
    Sha1([u8; 20]),
    Sha256([u8; 32]),
}

impl GitOid {
    pub(super) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha1(bytes) => bytes,
            Self::Sha256(bytes) => bytes,
        }
    }
}

impl ObjectFormat {
    fn for_hex(hex: &[u8]) -> Option<Self> {
        match hex.len() {
            40 => Some(Self::Sha1),
            64 => Some(Self::Sha256),
            _ => None,
        }
    }

    fn parse_oid(self, hex: &[u8]) -> Option<GitOid> {
        match self {
            Self::Sha1 => decode_hex(hex).map(GitOid::Sha1),
            Self::Sha256 => decode_hex(hex).map(GitOid::Sha256),
        }
    }

    pub(super) fn hash(self, kind: &[u8], payload: &[u8]) -> GitOid {
        let mut hasher = ObjectHasher::new(self, kind, payload.len() as u64);
        hasher.update(payload);
        hasher.finish()
    }
}

enum ObjectHasher {
    Sha1(Sha1),
    Sha256(Sha256Hasher),
}

impl ObjectHasher {
    fn new(format: ObjectFormat, kind: &[u8], mut size: u64) -> Self {
        let mut hasher = match format {
            ObjectFormat::Sha1 => Self::Sha1(Sha1::new()),
            ObjectFormat::Sha256 => Self::Sha256(Sha256Hasher::new()),
        };
        // Git hashes "type size\0" followed by the uncompressed payload.
        let mut header_tail = [0; 21]; // At most 20 decimal digits, followed by NUL.
        let mut start = header_tail.len() - 1;
        loop {
            start -= 1;
            header_tail[start] = b'0' + (size % 10) as u8;
            size /= 10;
            if size == 0 {
                break;
            }
        }
        hasher.update(kind);
        hasher.update(b" ");
        hasher.update(&header_tail[start..]);
        hasher
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(hasher) => hasher.update(bytes),
            Self::Sha256(hasher) => hasher.update(bytes),
        }
    }

    fn finish(self) -> GitOid {
        match self {
            Self::Sha1(hasher) => GitOid::Sha1(hasher.finalize().into()),
            Self::Sha256(hasher) => GitOid::Sha256(hasher.finalize().into()),
        }
    }
}

fn decode_hex<const N: usize>(hex: &[u8]) -> Option<[u8; N]> {
    fn digit(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }

    if hex.len() != N * 2 {
        return None;
    }
    let mut oid = [0; N];
    for (byte, &[high, low]) in oid.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = (digit(high)? << 4) | digit(low)?;
    }
    Some(oid)
}

fn split_at_first(bytes: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let index = bytes.iter().position(|&byte| byte == delimiter)?;
    Some((&bytes[..index], &bytes[index + 1..]))
}

/// Verifies the requested commit ID and parses its tree and display metadata.
pub(super) fn parse_commit(upload: &LayerUpload) -> Result<Commit, LayerRejection> {
    if upload.commit.len() > MAX_COMMIT_BYTES {
        return Err(LayerRejection::LimitExceeded);
    }
    let invalid = LayerRejection::InvalidResult;
    let sha: CommitSha = upload.commit_sha.parse().map_err(|_| invalid)?;
    let sha_hex = sha.as_str().as_bytes();
    let format = ObjectFormat::for_hex(sha_hex).ok_or(invalid)?;
    if Some(format.hash(b"commit", &upload.commit)) != format.parse_oid(sha_hex) {
        return Err(invalid);
    }

    let (tree_line, mut rest) = split_at_first(&upload.commit, b'\n').ok_or(invalid)?;
    let tree = tree_line
        .strip_prefix(b"tree ")
        .and_then(|oid| format.parse_oid(oid))
        .ok_or(invalid)?;
    let mut author = None;
    let mut committer = false;
    let mut continuation = false;
    let message = loop {
        let (line, remaining) = split_at_first(rest, b'\n').ok_or(invalid)?;
        rest = remaining;
        if line.is_empty() {
            break rest;
        }
        if line.starts_with(b" ") {
            if !continuation {
                return Err(invalid);
            }
            // Signed commits and mergetags can have multiline auxiliary headers.
            continue;
        }
        let (name, value) = split_at_first(line, b' ').ok_or(invalid)?;
        if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
            return Err(invalid);
        }
        continuation = false;
        match name {
            b"tree" => return Err(invalid),
            b"parent" if format.parse_oid(value).is_none() => return Err(invalid),
            b"parent" => {}
            b"author" if author.is_some() => return Err(invalid),
            b"author" => author = Some(value),
            b"committer" if committer => return Err(invalid),
            b"committer" => committer = true,
            _ => continuation = true,
        }
    };

    let (author, authored_at) = author.map(parse_author).unwrap_or_default();
    Ok(Commit {
        sha,
        author,
        subject: parse_subject(message),
        authored_at,
        tree,
    })
}

fn parse_author(line: &[u8]) -> (Option<String>, Option<OffsetDateTime>) {
    let Some(end) = line.iter().rposition(|&byte| byte == b'>') else {
        return (None, None);
    };
    let identity = &line[..=end];
    let author = identity.contains(&b'<').then(|| display_text(identity));
    let seconds = line[end + 1..]
        .trim_ascii_start()
        .split(u8::is_ascii_whitespace)
        .next()
        .and_then(|word| std::str::from_utf8(word).ok())
        .and_then(|word| word.parse().ok());
    // PostgreSQL's finite timestamptz starts at Julian day zero; its upper
    // bound is beyond the range of OffsetDateTime.
    const PG_MIN_UNIX_SECONDS: i64 = -2_440_588 * 86_400;
    let authored_at = seconds
        .filter(|&value| value >= PG_MIN_UNIX_SECONDS)
        .and_then(|value| OffsetDateTime::from_unix_timestamp(value).ok());
    (author, authored_at)
}

fn parse_subject(message: &[u8]) -> Option<String> {
    let mut lines = message
        .split(|&byte| byte == b'\n')
        .map(<[u8]>::trim_ascii)
        .skip_while(|line| line.is_empty());
    let mut subject = String::from_utf8_lossy(lines.next()?).into_owned();
    for line in lines.take_while(|line| !line.is_empty()) {
        subject.push(' ');
        subject.push_str(&String::from_utf8_lossy(line));
    }
    subject.retain(|ch| ch != '\0');
    (!subject.is_empty()).then_some(subject)
}

fn display_text(bytes: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    text.retain(|ch| ch != '\0');
    text
}

/// Streams the opened object once to verify both its storage address and Git blob ID.
///
/// The caller passes a fresh file at offset zero and runs this on a blocking thread.
pub(super) fn verify_blob(
    format: ObjectFormat,
    digest: &Sha256,
    mut file: File,
    size: u64,
) -> Result<GitOid, VerifyError> {
    if file.metadata()?.len() != size {
        return Err(LayerRejection::InvalidResult.into());
    }
    let mut git = ObjectHasher::new(format, b"blob", size);
    let mut content = Sha256Hasher::new();
    let mut remaining = size;
    let mut buffer = [0; READ_CHUNK_BYTES];
    while remaining != 0 {
        let count = remaining.min(READ_CHUNK_BYTES as u64) as usize;
        let chunk = &mut buffer[..count];
        file.read_exact(chunk)?;
        remaining -= count as u64;
        git.update(chunk);
        content.update(chunk);
    }
    if decode_hex::<32>(digest.as_str().as_bytes()) != Some(content.finalize().into()) {
        return Err(LayerRejection::InvalidResult.into());
    }
    // Small objects fit in the one chunk; never reject a large file on a prefix match.
    if size < LFS_POINTER_CUTOFF as u64 && is_lfs_pointer(&buffer[..size as usize]) {
        return Err(LayerRejection::Lfs.into());
    }
    Ok(git.finish())
}

fn is_lfs_pointer(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut lines = text.trim().lines().filter(|line| !line.is_empty());
    if !matches!(
        lines.next(),
        Some(
            "version https://git-lfs.github.com/spec/v1"
                | "version https://hawser.github.com/spec/v1"
                | "version http://git-media.io/v/2"
        )
    ) {
        return false;
    }

    let mut priorities = 0u16;
    let oid = loop {
        let Some(line) = lines.next() else {
            return false;
        };
        if let Some(oid) = line.strip_prefix("oid ") {
            break oid;
        }
        let Some((key, oid)) = line
            .strip_prefix("ext-")
            .and_then(|line| line.split_once(' '))
        else {
            return false;
        };
        let Some((priority, extension)) = key.split_once('-') else {
            return false;
        };
        let [priority @ b'0'..=b'9'] = priority.as_bytes() else {
            return false;
        };
        let bit = 1u16 << (priority - b'0');
        if priorities & bit != 0
            || !extension
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || !is_lfs_oid(oid)
        {
            return false;
        }
        priorities |= bit;
    };
    is_lfs_oid(oid)
        && lines
            .next()
            .and_then(|line| line.strip_prefix("size "))
            .and_then(|size| size.parse::<i64>().ok())
            .is_some_and(|size| size >= 0)
        && lines.next().is_none()
}

fn is_lfs_oid(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .and_then(|hex| decode_hex::<32>(hex.as_bytes()))
        .is_some()
}

struct Directory<'a> {
    name: &'a str,
    entries: Vec<u8>,
}

impl Directory<'_> {
    fn append(&mut self, mode: &[u8], name: &str, oid: GitOid) {
        self.entries.extend_from_slice(mode);
        self.entries.push(b' ');
        self.entries.extend_from_slice(name.as_bytes());
        self.entries.push(0);
        self.entries.extend_from_slice(oid.as_bytes());
    }
}

/// Reconstructs the Git tree from a validated, path-ordered manifest.
pub(super) fn verify_tree(
    commit: &Commit,
    manifest: &LayerManifest,
    blobs: &BTreeMap<Sha256, GitOid>,
) -> Result<(), LayerRejection> {
    let tree = tree_oid(commit.format(), manifest, |digest| {
        blobs.get(digest).copied()
    })?;
    if tree != commit.tree {
        return Err(LayerRejection::InvalidResult);
    }
    Ok(())
}

pub(super) fn tree_oid(
    format: ObjectFormat,
    manifest: &LayerManifest,
    blob_oid: impl Fn(&Sha256) -> Option<GitOid>,
) -> Result<GitOid, LayerRejection> {
    let mut stack = vec![Directory {
        name: "",
        entries: Vec::new(),
    }];
    for entry in &manifest.entries {
        let path = entry.path.as_str();
        let (dirs, name) = path.rsplit_once('/').unwrap_or(("", path));
        let mut parts = dirs.split_terminator('/').peekable();
        let mut common = 1; // Root is always open.
        for dir in &stack[1..] {
            if parts.next_if_eq(&dir.name).is_none() {
                break;
            }
            common += 1;
        }
        while stack.len() > common {
            close_directory(format, &mut stack);
        }
        stack.extend(parts.map(|name| Directory {
            name,
            entries: Vec::new(),
        }));

        let (mode, oid) = match &entry.kind {
            LayerEntryKind::File { sha256, .. } => (
                &b"100644"[..],
                blob_oid(sha256).ok_or(LayerRejection::InvalidResult)?,
            ),
            LayerEntryKind::Exec { sha256, .. } => (
                &b"100755"[..],
                blob_oid(sha256).ok_or(LayerRejection::InvalidResult)?,
            ),
            LayerEntryKind::Symlink { target } => {
                (&b"120000"[..], format.hash(b"blob", target.as_bytes()))
            }
            LayerEntryKind::Gitlink => return Err(LayerRejection::Submodule),
        };
        stack
            .last_mut()
            .expect("root directory remains on the stack")
            .append(mode, name, oid);
    }
    while stack.len() > 1 {
        close_directory(format, &mut stack);
    }

    let root = stack.pop().expect("root directory remains on the stack");
    Ok(format.hash(b"tree", &root.entries))
}

fn close_directory(format: ObjectFormat, stack: &mut Vec<Directory<'_>>) {
    // Git orders directory names as though they end with '/', so this consumes
    // the manifest's pathname order directly, including siblings like a.b, a/, a0.
    let dir = stack.pop().expect("closing an open directory");
    let oid = format.hash(b"tree", &dir.entries);
    stack
        .last_mut()
        .expect("closing a non-root directory")
        .append(b"40000", dir.name, oid);
}

#[cfg(test)]
mod tests {
    use std::io::{Seek, Write};
    use std::path::Path;
    use std::process::{Command, Stdio};

    use obsr_storage_client::v1::layers::{LAYER_MANIFEST_VERSION, LayerEntry, TreePath};
    use proptest::prelude::*;

    use super::*;

    fn manifest(entries: Vec<LayerEntry>) -> LayerManifest {
        LayerManifest {
            version: LAYER_MANIFEST_VERSION,
            entries,
        }
    }

    fn entry(path: &str, kind: LayerEntryKind) -> LayerEntry {
        LayerEntry {
            path: TreePath::parse(path).expect("valid test path"),
            kind,
        }
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;

        let mut hex = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(hex, "{byte:02x}").expect("write hex to string");
        }
        hex
    }

    fn upload(format: ObjectFormat, commit: Vec<u8>) -> LayerUpload {
        LayerUpload {
            commit_sha: hex(format.hash(b"commit", &commit).as_bytes()),
            commit,
            manifest: manifest(Vec::new()),
        }
    }

    fn content_digest(bytes: &[u8]) -> Sha256 {
        hex(Sha256Hasher::digest(bytes).as_ref())
            .parse()
            .expect("test SHA-256")
    }

    fn pinned(bytes: &[u8]) -> File {
        let mut file = tempfile::tempfile().expect("create test blob");
        file.write_all(bytes).expect("store test blob");
        file.rewind().expect("prepare test blob for reading");
        file
    }

    fn git(dir: &Path, args: &[&str], input: &[u8]) -> Vec<u8> {
        let mut child = Command::new("git")
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start Git compatibility fixture");
        child
            .stdin
            .take()
            .expect("Git stdin")
            .write_all(input)
            .expect("write Git fixture input");
        let output = child.wait_with_output().expect("Git fixture completes");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn git_oid(dir: &Path, args: &[&str], input: &[u8]) -> String {
        String::from_utf8(git(dir, args, input))
            .expect("Git emits a hexadecimal ID")
            .trim_end()
            .to_owned()
    }

    #[test]
    fn verifies_git_sha1_and_sha256_trees_with_exact_modes_names_and_contents() {
        let content = vec![b'x'; READ_CHUNK_BYTES * 2 + 1];
        let digest = content_digest(&content);
        let size = content.len() as u64;
        for object_format in ["sha1", "sha256"] {
            let repo = tempfile::tempdir().expect("create isolated Git fixture");
            let repo = repo.path();
            git(
                repo,
                &[
                    "init",
                    "--bare",
                    "--quiet",
                    "--template=",
                    &format!("--object-format={object_format}"),
                ],
                b"",
            );
            let blob = git_oid(repo, &["hash-object", "-w", "--stdin"], &content);
            let link = git_oid(repo, &["hash-object", "-w", "--stdin"], b"a.b");
            let deep = git_oid(
                repo,
                &["mktree"],
                format!("100644 blob {blob}\tfile\n").as_bytes(),
            );
            let child = git_oid(
                repo,
                &["mktree"],
                format!("040000 tree {deep}\tdeep\n100644 blob {blob}\tf\n").as_bytes(),
            );
            let tree = git_oid(
                repo,
                &["mktree"],
                format!(
                    "100755 blob {blob}\ta0\n040000 tree {child}\ta\n\
                     120000 blob {link}\tsymlink\n100644 blob {blob}\ta.b\n"
                )
                .as_bytes(),
            );
            let raw = format!(
                "tree {tree}\nauthor Alice <alice@example.org> 1700000000 -0500\n\
                 committer Another <other@example.org> 1700000001 +0100\n\n\
                 Refresh recipes\nand tests\n\nBody\n"
            );
            let commit_sha = git_oid(
                repo,
                &["hash-object", "-t", "commit", "-w", "--stdin"],
                raw.as_bytes(),
            );
            let file = LayerEntryKind::File {
                sha256: digest.clone(),
                size,
            };
            let exec = LayerEntryKind::Exec {
                sha256: digest.clone(),
                size,
            };
            let mut upload = LayerUpload {
                commit: git(repo, &["cat-file", "commit", &commit_sha], b""),
                commit_sha,
                manifest: manifest(vec![
                    entry("a.b", file.clone()),
                    entry("a/deep/file", file.clone()),
                    entry("a/f", file.clone()),
                    entry("a0", exec),
                    entry(
                        "symlink",
                        LayerEntryKind::Symlink {
                            target: "a.b".to_owned(),
                        },
                    ),
                ]),
            };
            upload.manifest.validate().expect("canonical Git fixture");
            let commit = parse_commit(&upload).expect("verify raw Git commit");
            assert_eq!(commit.author.as_deref(), Some("Alice <alice@example.org>"));
            assert_eq!(
                commit.authored_at.map(OffsetDateTime::unix_timestamp),
                Some(1_700_000_000)
            );
            assert_eq!(commit.subject.as_deref(), Some("Refresh recipes and tests"));
            let oid = verify_blob(commit.format(), &digest, pinned(&content), size)
                .expect("verify multi-chunk Git blob");
            assert_eq!(hex(oid.as_bytes()), blob);
            let blobs = BTreeMap::from([(digest.clone(), oid)]);
            verify_tree(&commit, &upload.manifest, &blobs).expect("verify Git tree");

            upload.manifest.entries[3].kind = file;
            assert_eq!(
                verify_tree(&commit, &upload.manifest, &blobs),
                Err(LayerRejection::InvalidResult),
                "mode changes must invalidate a {object_format} tree"
            );
        }
    }

    #[test]
    fn rejects_invalid_commit_but_sanitizes_its_metadata() {
        const TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
        let mut raw = format!("tree {TREE}\n").into_bytes();
        raw.extend_from_slice(
            b"author A\xff\0 <a@example.org> 9223372036854775807 +0000\n\
              gpgsig signature\n continuation\n \n another continuation\n\n\
              \nSubject\0 \xff\n\nBody\n",
        );
        let mut upload = upload(ObjectFormat::Sha1, raw);
        let commit = parse_commit(&upload).expect("accept legacy display metadata");
        assert_eq!(commit.author.as_deref(), Some("A� <a@example.org>"));
        assert_eq!(commit.subject.as_deref(), Some("Subject �"));
        assert_eq!(commit.authored_at, None);
        verify_tree(&commit, &upload.manifest, &BTreeMap::new()).expect("valid empty Git tree");

        upload.commit.push(b'x');
        assert!(matches!(
            parse_commit(&upload),
            Err(LayerRejection::InvalidResult)
        ));
    }

    #[test]
    fn rejects_malformed_commit_even_when_its_id_matches() {
        const TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
        for raw in [
            format!("tree {TREE}\n"),
            format!("tree {TREE}\ntree {TREE}\n\n"),
            format!("tree {TREE}\nparent {TREE}x\n\n"),
            format!("tree {TREE}\n author orphaned-continuation\n\n"),
            "tree not-a-tree\n\n".to_owned(),
        ] {
            assert!(matches!(
                parse_commit(&upload(ObjectFormat::Sha1, raw.into_bytes())),
                Err(LayerRejection::InvalidResult)
            ));
        }
    }

    #[test]
    fn rejects_lfs_blobs_and_address_mismatches_not_pointer_like_text() {
        let pointer = format!(
            "version https://git-lfs.github.com/spec/v1\r\n\
             ext-0-example sha256:{:064x}\r\noid sha256:{:064x}\r\nsize 7340032\r\n",
            1, 2
        );
        let bytes = pointer.as_bytes();
        let digest = content_digest(bytes);
        assert!(matches!(
            verify_blob(
                ObjectFormat::Sha1,
                &digest,
                pinned(bytes),
                bytes.len() as u64
            ),
            Err(VerifyError::Rejected(LayerRejection::Lfs))
        ));

        let mut ordinary = bytes.to_vec();
        ordinary[0] = b'V';
        assert!(matches!(
            verify_blob(
                ObjectFormat::Sha256,
                &digest,
                pinned(&ordinary),
                ordinary.len() as u64
            ),
            Err(VerifyError::Rejected(LayerRejection::InvalidResult))
        ));
        let ordinary_digest = content_digest(&ordinary);
        verify_blob(
            ObjectFormat::Sha256,
            &ordinary_digest,
            pinned(&ordinary),
            ordinary.len() as u64,
        )
        .expect("ordinary small blobs must remain supported");
        assert!(matches!(
            verify_blob(
                ObjectFormat::Sha256,
                &ordinary_digest,
                pinned(&ordinary),
                ordinary.len() as u64 - 1
            ),
            Err(VerifyError::Rejected(LayerRejection::InvalidResult))
        ));
    }

    proptest! {
        #[test]
        fn commit_parser_handles_arbitrary_content(body in prop::collection::vec(any::<u8>(), 0..2048)) {
            let mut raw = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n".to_vec();
            raw.extend_from_slice(&body);
            let upload = upload(ObjectFormat::Sha1, raw);
            if let Ok(commit) = parse_commit(&upload) {
                prop_assert!(!commit.author.is_some_and(|author| author.contains('\0')));
                prop_assert!(!commit.subject.is_some_and(|subject| subject.contains('\0')));
            }
        }
    }
}
