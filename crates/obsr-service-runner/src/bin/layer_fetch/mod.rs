pub(crate) mod git;
pub(crate) mod tree;
#[path = "../../layer_sync/wire.rs"]
pub(crate) mod wire;

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use git::{Git, Selection};
use wire::{FetchFailure, FetchRequest, FetchResult};

const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
const ARTIFACTS: [&str; 3] = ["commit", "manifest.json", "blobs"];

/// Runs one archive exchange; expected failures are reported only in the result.
pub(crate) fn run(input: &Path, output: &Path, work: &Path) -> io::Result<()> {
    let request = read_request(input);
    let artifacts = tempfile::tempdir_in(output)?;
    let result = match request.and_then(|req| fetch(req, work, artifacts.path())) {
        Ok(result) => result,
        Err(failure) => FetchResult::Failed(failure),
    };
    if matches!(result, FetchResult::Fetched { .. }) {
        for name in ARTIFACTS {
            fs::rename(artifacts.path().join(name), output.join(name))?;
        }
    }
    artifacts.close()?;
    serde_json::to_writer(File::create(output.join("result.json"))?, &result)
        .map_err(io::Error::other)?;
    Ok(())
}

fn read_request(input: &Path) -> Result<FetchRequest, FetchFailure> {
    let mut bytes = Vec::new();
    File::open(input.join("request.json"))
        .and_then(|file| file.take(MAX_REQUEST_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| FetchFailure::InvalidResult)?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err(FetchFailure::LimitExceeded);
    }
    serde_json::from_slice(&bytes).map_err(|_| FetchFailure::InvalidResult)
}

fn fetch(request: FetchRequest, work: &Path, output: &Path) -> Result<FetchResult, FetchFailure> {
    let selection = Selection::parse(request.git_ref.as_deref())?;
    let current = request.current.as_ref();
    if let Selection::Pinned(commit) = &selection
        && current == Some(commit)
    {
        return Ok(FetchResult::Unchanged {
            commit: commit.clone(),
        });
    }

    let work = tempfile::tempdir_in(work).map_err(|_| FetchFailure::FetchFailed)?;
    let git = Git::new(work.path(), &request)?;
    let remote = git.resolve(selection)?;
    if current == Some(&remote.commit) {
        return Ok(FetchResult::Unchanged {
            commit: remote.commit,
        });
    }
    let commit = git.fetch(&remote)?;
    if current == Some(&commit) {
        return Ok(FetchResult::Unchanged { commit });
    }
    tree::extract(&git, &commit, request.limits, output)?;
    Ok(FetchResult::Fetched { commit })
}
