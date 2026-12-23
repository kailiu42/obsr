use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use obsr_storage_client::v1::layers::{LayerEntryKind, LayerManifest};
use url::Url;

use crate::layer_fetch::git::{self, Git, Selection};
use crate::layer_fetch::wire::{FetchFailure, FetchLimits, FetchRequest, FetchResult};
use crate::layer_fetch::{run, tree};

const LIMITS: FetchLimits = FetchLimits {
    max_files: 100,
    max_total_bytes: 16384,
    max_file_bytes: 8192,
};

struct Fixture {
    repo: tempfile::TempDir,
}

impl Fixture {
    fn new(format: &str) -> Self {
        let repo = tempfile::tempdir().unwrap();
        let fixture = Self { repo };
        fixture.git(&["init", "-b", "main", &format!("--object-format={format}")]);
        fixture
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        let output = Command::new("/usr/bin/git")
            .current_dir(self.repo.path())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/nonexistent")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.test",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    fn write(&self, path: &str, content: &[u8]) {
        fs::write(self.repo.path().join(path), content).unwrap();
    }

    fn commit(&self) -> obsr_model::scm::CommitSha {
        self.git(&["commit", "-m", "fixture"]);
        git::parse_commit(&self.git(&["rev-parse", "HEAD"])).unwrap()
    }

    fn client(&self, work: &Path) -> Git {
        let url = Url::from_directory_path(self.repo.path()).unwrap();
        Git::with_config(work, url, false, |config| {
            config.write_all(b"[protocol \"file\"]\n    allow = always\n")
        })
        .unwrap()
    }
}

#[test]
fn exact_refs_and_shallow_fetch_in_both_object_formats() {
    for format in ["sha1", "sha256"] {
        let fixture = Fixture::new(format);
        fixture.write("contents", b"first");
        fixture.git(&["add", "."]);
        let first = fixture.commit();
        fixture.git(&["tag", "-am", "annotated", "main"]);
        fixture.git(&["tag", "lightweight"]);
        fixture.write("contents", b"second");
        fixture.git(&["add", "."]);
        let second = fixture.commit();
        fixture.git(&["branch", "prefix/suffix", second.as_str()]);

        for (reference, want) in [
            (None, &second),
            (Some("main"), &second),
            (Some("refs/heads/main"), &second),
            (Some("refs/tags/main"), &first),
            (Some("lightweight"), &first),
            (Some(first.as_str()), &first),
        ] {
            let work = tempfile::tempdir().unwrap();
            let git = fixture.client(work.path());
            let resolved = git.resolve(Selection::parse(reference).unwrap()).unwrap();
            assert_eq!(&resolved.commit, want, "{format} {reference:?}");
            assert_eq!(
                &git.fetch(&resolved).unwrap(),
                want,
                "{format} {reference:?}"
            );
            assert_eq!(
                git::capture(git.local().args(["rev-list", "--count", "FETCH_HEAD"]), 16).unwrap(),
                b"1\n",
                "{format} {reference:?}",
            );
        }
        let work = tempfile::tempdir().unwrap();
        for missing in ["suffix", "refs/tags/absent", &first.as_str()[..12]] {
            let git = fixture.client(work.path());
            assert!(
                matches!(
                    git.resolve(Selection::parse(Some(missing)).unwrap()),
                    Err(FetchFailure::RefNotFound)
                ),
                "{format} {missing}"
            );
        }

        let git = fixture.client(work.path());
        let observed = git
            .resolve(Selection::parse(Some("main")).unwrap())
            .unwrap();
        fixture.write("contents", b"third");
        fixture.git(&["add", "."]);
        let third = fixture.commit();
        assert_eq!(observed.commit, second);
        assert_eq!(git.fetch(&observed).unwrap(), third);
    }
}

#[test]
fn archive_preserves_raw_commit_modes_link_and_first_blob_order() {
    let fixture = Fixture::new("sha256");
    fixture.write("a", b"same");
    fixture.write("b", b"second");
    fixture.write("x", b"same");
    fs::set_permissions(
        fixture.repo.path().join("x"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::create_dir(fixture.repo.path().join("nested")).unwrap();
    symlink("../a", fixture.repo.path().join("nested/link")).unwrap();
    fixture.git(&["add", "."]);
    let expected = fixture.commit();

    let work = tempfile::tempdir().unwrap();
    let output = tempfile::tempdir().unwrap();
    let git = fixture.client(work.path());
    let resolved = git.resolve(Selection::parse(None).unwrap()).unwrap();
    let commit = git.fetch(&resolved).unwrap();
    tree::extract(&git, &commit, LIMITS, output.path()).unwrap();

    assert_eq!(commit, expected);
    assert_eq!(
        fs::read(output.path().join("commit")).unwrap(),
        fixture.git(&["cat-file", "commit", "HEAD"])
    );
    assert_eq!(
        fs::read(output.path().join("blobs")).unwrap(),
        b"samesecond"
    );
    let manifest: LayerManifest =
        serde_json::from_reader(File::open(output.path().join("manifest.json")).unwrap()).unwrap();
    let [a, b, link, x] = manifest.entries.as_slice() else {
        panic!("unexpected tree: {manifest:?}")
    };
    assert_eq!(
        [
            a.path.as_str(),
            b.path.as_str(),
            link.path.as_str(),
            x.path.as_str()
        ],
        ["a", "b", "nested/link", "x"]
    );
    assert!(matches!((&a.kind, &x.kind),
        (LayerEntryKind::File { sha256: a, size: 4 }, LayerEntryKind::Exec { sha256: x, size: 4 }) if a == x));
    assert!(matches!(&link.kind, LayerEntryKind::Symlink { target } if target == "../a"));
}

#[test]
fn rejects_gitlinks_lfs_and_escaping_links() {
    let fixture = Fixture::new("sha1");
    fixture.write("base", b"contents");
    fixture.git(&["add", "."]);
    let base = fixture.commit();
    let gitlink = format!("160000,{base},external");
    fixture.git(&["update-index", "--add", "--cacheinfo", &gitlink]);
    fixture.commit();
    refuse(&fixture, LIMITS, FetchFailure::Submodule);

    fixture.git(&["rm", "--cached", "external"]);
    fixture.write(
        "pointer",
        format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 99\n",
            "a".repeat(64)
        )
        .as_bytes(),
    );
    fixture.git(&["add", "."]);
    fixture.commit();
    refuse(&fixture, LIMITS, FetchFailure::Lfs);

    fixture.git(&["rm", "pointer"]);
    symlink("../outside", fixture.repo.path().join("link")).unwrap();
    fixture.git(&["add", "."]);
    fixture.commit();
    refuse(&fixture, LIMITS, FetchFailure::UnsafePath);
}

#[test]
fn expanded_tree_limits_count_duplicate_content() {
    let fixture = Fixture::new("sha1");
    fixture.write("first", b"same");
    fixture.write("second", b"same");
    fixture.git(&["add", "."]);
    fixture.commit();
    for limits in [
        FetchLimits {
            max_files: 1,
            ..LIMITS
        },
        FetchLimits {
            max_file_bytes: 3,
            ..LIMITS
        },
        FetchLimits {
            max_total_bytes: 7,
            ..LIMITS
        },
    ] {
        refuse(&fixture, limits, FetchFailure::LimitExceeded);
    }
}

fn refuse(fixture: &Fixture, limits: FetchLimits, failure: FetchFailure) {
    let work = tempfile::tempdir().unwrap();
    let output = tempfile::tempdir().unwrap();
    let git = fixture.client(work.path());
    let resolved = git.resolve(Selection::parse(None).unwrap()).unwrap();
    let commit = git.fetch(&resolved).unwrap();
    assert_eq!(
        tree::extract(&git, &commit, limits, output.path()),
        Err(failure)
    );
}

#[test]
fn fixed_sha_equal_to_current_never_uses_remote_or_work_volume() {
    let input = tempfile::tempdir().unwrap();
    let output = tempfile::tempdir().unwrap();
    let hash = "a".repeat(64);
    let commit = hash.parse().unwrap();
    let request = FetchRequest {
        repository: "https://unavailable.example.test/repo".to_owned(),
        git_ref: Some(hash),
        current: Some(commit),
        limits: LIMITS,
        proxy_url: "https://unavailable.example.test:8444".to_owned(),
        proxy_ca: String::new(),
        session_token: String::new(),
        origin_ca: None,
        rewritten_ssh: false,
    };
    serde_json::to_writer(
        File::create(input.path().join("request.json")).unwrap(),
        &request,
    )
    .unwrap();
    run(
        input.path(),
        output.path(),
        &input.path().join("absent-work"),
    )
    .unwrap();
    let result = serde_json::from_reader::<_, FetchResult>(
        File::open(output.path().join("result.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        result,
        FetchResult::Unchanged {
            commit: request.current.unwrap()
        }
    );
    assert_eq!(fs::read_dir(output.path()).unwrap().count(), 1);
}
