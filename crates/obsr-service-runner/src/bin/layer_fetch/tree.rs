use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::process::{ChildStdin, ChildStdout, Stdio};

use obsr_model::scm::CommitSha;
use obsr_model::types::Sha256;
use obsr_storage_client::v1::layers::{
    LAYER_MANIFEST_VERSION, LayerEntry, LayerEntryKind, LayerManifest, LayerRejection,
    MAX_LAYER_COMMIT_BYTES, MAX_LAYER_JSON_BYTES, TreePath,
};
use sha2::{Digest, Sha256 as Sha256Hasher};

use super::git::{Git, GitChild, capture, parse_commit};
use super::wire::{FetchFailure, FetchLimits};

const MAX_TREE_RECORD: u64 = 8192;
const MAX_LINK_BYTES: u64 = 4095;
const LFS_POINTER_CUTOFF: u64 = 1024;
const COPY_CHUNK: usize = 64 * 1024;

struct Leaf {
    path: TreePath,
    mode: Mode,
    id: CommitSha,
    size: u64,
}

enum Mode {
    File,
    Exec,
    Symlink,
}

pub(crate) fn extract(
    git: &Git,
    commit: &CommitSha,
    limits: FetchLimits,
    output: &Path,
) -> Result<(), FetchFailure> {
    extract_commit(git, commit, &output.join("commit"))?;
    let (leaves, mut metadata_bytes) = read_tree(git, commit, limits)?;
    let mut objects = Objects::start(git)?;
    let mut blobs = BufWriter::new(File::create(output.join("blobs")).map_err(io_failure)?);
    let mut manifest = LayerManifest {
        version: LAYER_MANIFEST_VERSION,
        entries: Vec::with_capacity(leaves.len()),
    };
    let mut content_ids = HashSet::new();
    let mut objects_seen = HashMap::<CommitSha, Sha256>::new();
    let mut buffer = [0; COPY_CHUNK];
    // The tree is sorted by pathname (not Git's directory sort order). The
    // first manifest occurrence of each digest determines its blob offset.
    for Leaf {
        path,
        mode,
        id,
        size,
    } in leaves
    {
        let kind = match mode {
            Mode::Symlink => {
                if size > MAX_LINK_BYTES {
                    return Err(FetchFailure::UnsafePath);
                }
                charge_metadata(&mut metadata_bytes, size as usize)?;
                let mut target = vec![0; size as usize];
                objects.open(&id, size)?;
                objects.output.read_exact(&mut target).map_err(io_failure)?;
                objects.end()?;
                let target = String::from_utf8(target).map_err(|_| FetchFailure::UnsafePath)?;
                LayerEntryKind::Symlink { target }
            }
            mode @ (Mode::File | Mode::Exec) => {
                let sha256 = if let Some(sha256) = objects_seen.get(&id) {
                    sha256.clone()
                } else {
                    let sha256 = objects.copy_blob(&id, size, &mut buffer, &mut blobs)?;
                    if !content_ids.insert(sha256.clone()) {
                        // Two distinct Git blob IDs cannot describe the same bytes.
                        return Err(FetchFailure::InvalidResult);
                    }
                    objects_seen.insert(id, sha256.clone());
                    sha256
                };
                if matches!(mode, Mode::Exec) {
                    LayerEntryKind::Exec { sha256, size }
                } else {
                    LayerEntryKind::File { sha256, size }
                }
            }
        };
        manifest.entries.push(LayerEntry { path, kind });
    }
    objects.finish()?;
    blobs.flush().map_err(io_failure)?;
    manifest.validate().map_err(|error| match error {
        LayerRejection::UnsafePath => FetchFailure::UnsafePath,
        LayerRejection::LimitExceeded => FetchFailure::LimitExceeded,
        LayerRejection::Submodule => FetchFailure::Submodule,
        _ => FetchFailure::InvalidResult,
    })?;
    write_manifest(&output.join("manifest.json"), &manifest)
}

fn extract_commit(git: &Git, commit: &CommitSha, path: &Path) -> Result<(), FetchFailure> {
    let raw = capture(
        git.local().args(["cat-file", "commit", commit.as_str()]),
        MAX_LAYER_COMMIT_BYTES as u64,
    )?;
    fs::write(path, raw).map_err(io_failure)?;
    let hash = capture(
        git.local()
            .args(["hash-object", "-t", "commit", "--stdin"])
            .stdin(File::open(path).map_err(io_failure)?),
        128,
    )?;
    if parse_commit(&hash)? != *commit {
        return Err(FetchFailure::InvalidResult);
    }
    Ok(())
}

fn read_tree(
    git: &Git,
    commit: &CommitSha,
    limits: FetchLimits,
) -> Result<(Vec<Leaf>, usize), FetchFailure> {
    let mut child =
        GitChild::spawn(
            git.local()
                .args(["ls-tree", "-rtzl", "--full-tree", commit.as_str()]),
        )?;
    let mut stdout = BufReader::new(child.0.stdout.take().ok_or(FetchFailure::FetchFailed)?);
    let mut record = Vec::new();
    let mut leaves = Vec::new();
    let mut pending_tree = None::<TreePath>;
    let mut total = 0u64;
    let mut metadata_bytes = 0;
    while read_record(&mut stdout, &mut record, b'\0', MAX_TREE_RECORD)? {
        let Some(tab) = record.iter().position(|&byte| byte == b'\t') else {
            return Err(FetchFailure::InvalidResult);
        };
        let path = std::str::from_utf8(&record[tab + 1..]).map_err(|_| FetchFailure::UnsafePath)?;
        let path = TreePath::parse(path).map_err(|_| FetchFailure::UnsafePath)?;
        if let Some(tree) = pending_tree.take()
            && !path
                .as_str()
                .strip_prefix(tree.as_str())
                .is_some_and(|tail| tail.starts_with('/'))
        {
            // An explicit empty subtree has no representation in a layer manifest.
            return Err(FetchFailure::InvalidResult);
        }
        let header =
            std::str::from_utf8(&record[..tab]).map_err(|_| FetchFailure::InvalidResult)?;
        let mut fields = header.split_ascii_whitespace();
        let mode = match (fields.next(), fields.next()) {
            (Some("040000"), Some("tree")) => {
                pending_tree = Some(path);
                continue;
            }
            (Some("160000"), Some("commit")) => return Err(FetchFailure::Submodule),
            (Some("100644"), Some("blob")) => Mode::File,
            (Some("100755"), Some("blob")) => Mode::Exec,
            (Some("120000"), Some("blob")) => Mode::Symlink,
            _ => return Err(FetchFailure::InvalidResult),
        };
        let id = fields
            .next()
            .ok_or(FetchFailure::InvalidResult)?
            .parse::<CommitSha>()
            .map_err(|_| FetchFailure::InvalidResult)?;
        let size = fields
            .next()
            .ok_or(FetchFailure::InvalidResult)?
            .parse::<u64>()
            .map_err(|_| FetchFailure::InvalidResult)?;
        if id.as_str().len() != commit.as_str().len() || fields.next().is_some() {
            return Err(FetchFailure::InvalidResult);
        }
        if leaves.len() as u64 >= u64::from(limits.max_files) || size > limits.max_file_bytes {
            return Err(FetchFailure::LimitExceeded);
        }
        total = total
            .checked_add(size)
            .filter(|size| *size <= limits.max_total_bytes)
            .ok_or(FetchFailure::LimitExceeded)?;
        charge_metadata(&mut metadata_bytes, path.as_str().len())?;
        leaves.push(Leaf {
            path,
            mode,
            id,
            size,
        });
    }
    child.finish()?;
    if pending_tree.is_some() {
        return Err(FetchFailure::InvalidResult);
    }
    leaves.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    Ok((leaves, metadata_bytes))
}

fn charge_metadata(total: &mut usize, bytes: usize) -> Result<(), FetchFailure> {
    *total = total
        .checked_add(bytes)
        .filter(|size| *size <= MAX_LAYER_JSON_BYTES)
        .ok_or(FetchFailure::LimitExceeded)?;
    Ok(())
}

fn read_record(
    input: &mut impl BufRead,
    bytes: &mut Vec<u8>,
    delimiter: u8,
    max: u64,
) -> Result<bool, FetchFailure> {
    bytes.clear();
    if input
        .take(max)
        .read_until(delimiter, bytes)
        .map_err(io_failure)?
        == 0
    {
        return Ok(false);
    }
    if bytes.pop() != Some(delimiter) {
        return Err(FetchFailure::InvalidResult);
    }
    Ok(true)
}

struct Objects {
    child: GitChild,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    header: Vec<u8>,
}

impl Objects {
    fn start(git: &Git) -> Result<Self, FetchFailure> {
        let mut child = GitChild::spawn(
            git.local()
                .args(["cat-file", "--batch"])
                .stdin(Stdio::piped()),
        )?;
        let input = child.0.stdin.take().ok_or(FetchFailure::FetchFailed)?;
        let output = child.0.stdout.take().ok_or(FetchFailure::FetchFailed)?;
        Ok(Self {
            child,
            input,
            output: BufReader::new(output),
            header: Vec::new(),
        })
    }

    fn open(&mut self, id: &CommitSha, size: u64) -> Result<(), FetchFailure> {
        writeln!(self.input, "{id}").map_err(io_failure)?;
        if !read_record(&mut self.output, &mut self.header, b'\n', 128)? {
            return Err(FetchFailure::InvalidResult);
        }
        let header = std::str::from_utf8(&self.header).map_err(|_| FetchFailure::InvalidResult)?;
        let mut fields = header.split(' ');
        if fields.next() != Some(id.as_str())
            || fields.next() != Some("blob")
            || fields.next().and_then(|value| value.parse::<u64>().ok()) != Some(size)
            || fields.next().is_some()
        {
            return Err(FetchFailure::InvalidResult);
        }
        Ok(())
    }

    fn end(&mut self) -> Result<(), FetchFailure> {
        let mut end = [0];
        self.output.read_exact(&mut end).map_err(io_failure)?;
        if end != *b"\n" {
            return Err(FetchFailure::InvalidResult);
        }
        Ok(())
    }

    fn copy_blob(
        &mut self,
        id: &CommitSha,
        size: u64,
        buffer: &mut [u8; COPY_CHUNK],
        blobs: &mut impl Write,
    ) -> Result<Sha256, FetchFailure> {
        self.open(id, size)?;
        let mut hash = Sha256Hasher::new();
        let mut remaining = size;
        while remaining != 0 {
            let count = remaining.min(COPY_CHUNK as u64) as usize;
            let chunk = &mut buffer[..count];
            self.output.read_exact(chunk).map_err(io_failure)?;
            if size < LFS_POINTER_CUTOFF && is_lfs_pointer(chunk) {
                return Err(FetchFailure::Lfs);
            }
            hash.update(&*chunk);
            blobs.write_all(chunk).map_err(io_failure)?;
            remaining -= count as u64;
        }
        self.end()?;
        Sha256::try_from(hex::encode(hash.finalize())).map_err(|_| FetchFailure::InvalidResult)
    }

    fn finish(self) -> Result<(), FetchFailure> {
        drop(self.input);
        self.child.finish()
    }
}

// Recognize small Git LFS pointer objects, including old signatures and extensions.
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
        let Some((priority, name)) = key.split_once('-') else {
            return false;
        };
        let [priority @ b'0'..=b'9'] = priority.as_bytes() else {
            return false;
        };
        let bit = 1u16 << (priority - b'0');
        if priorities & bit != 0
            || !is_lfs_oid(oid)
            || !name
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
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
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn write_manifest(path: &Path, manifest: &LayerManifest) -> Result<(), FetchFailure> {
    struct Budget {
        file: BufWriter<File>,
        remaining: usize,
        exceeded: bool,
    }
    impl Write for Budget {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.remaining {
                self.exceeded = true;
                return Err(io::Error::other("manifest size limit"));
            }
            let len = self.file.write(bytes)?;
            self.remaining -= len;
            Ok(len)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }
    let mut budget = Budget {
        file: BufWriter::new(File::create(path).map_err(io_failure)?),
        remaining: MAX_LAYER_JSON_BYTES,
        exceeded: false,
    };
    serde_json::to_writer(&mut budget, manifest).map_err(|error| {
        if budget.exceeded || error.io_error_kind() == Some(io::ErrorKind::StorageFull) {
            FetchFailure::LimitExceeded
        } else {
            FetchFailure::FetchFailed
        }
    })?;
    budget.flush().map_err(io_failure)
}

fn io_failure(error: io::Error) -> FetchFailure {
    if error.kind() == io::ErrorKind::StorageFull {
        FetchFailure::LimitExceeded
    } else {
        FetchFailure::FetchFailed
    }
}
