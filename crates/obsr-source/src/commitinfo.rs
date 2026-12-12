//! Version and release seed of a source revision, as computed by `getcommitinfo`.

use std::sync::{Arc, LazyLock};

use axum::http::StatusCode;
use futures_util::TryStreamExt as _;
use obsr_buildrecipe::findfile::find_recipe;
use obsr_buildrecipe::prjconf::{BuildConfig, read_config};
use obsr_buildrecipe::recipe::{RecipeContext, RecipeError, RecipeInfo, RecipeParser, RecipeType};
use obsr_buildrecipe::spec::MAX_INPUT_BYTES;
#[cfg(any(test, feature = "testing"))]
use obsr_buildrecipe::spec::{SpecOptions, SpecParser};
use obsr_db::source::revisions::TreeEntry;
use obsr_filestore::Volume;
use obsr_model::types::{FileName, Md5, PackageName, Sha256};
use obsr_storage_client::server::response::ApiError;
use regex::bytes::Regex;
use sha2::{Digest as _, Sha256 as Sha256Hasher};

use crate::revision::cmp_decimal;
use crate::srcstore::routes::{blob_path, lower_hex};
use crate::srcstore::{SrcstoreState, cpu};

const COMMIT_RECIPE_TYPES: [RecipeType; 5] = [
    RecipeType::Spec,
    RecipeType::Dsc,
    RecipeType::Kiwi,
    RecipeType::Docker,
    RecipeType::ProductCompose,
];

#[derive(Debug)]
pub(crate) struct CommitInfo {
    pub(crate) version: Option<String>,
    pub(crate) release: Option<String>,
}

impl CommitInfo {
    fn unknown(release: String) -> Self {
        Self {
            version: Some("unknown".to_owned()),
            release: Some(release),
        }
    }
}

pub(crate) trait RecipeBackend: Send + Sync {
    /// Lets the probe elide I/O for a type before constructing its parser.
    fn supports(&self, ty: RecipeType) -> bool;

    fn parse(
        &self,
        ty: RecipeType,
        config: &BuildConfig,
        input: &[u8],
        context: &RecipeContext<'_>,
    ) -> Result<RecipeInfo, RecipeError>;
}

pub(crate) struct GatedRecipes;

impl RecipeBackend for GatedRecipes {
    fn supports(&self, ty: RecipeType) -> bool {
        ty.is_enabled()
    }

    fn parse(
        &self,
        ty: RecipeType,
        config: &BuildConfig,
        input: &[u8],
        context: &RecipeContext<'_>,
    ) -> Result<RecipeInfo, RecipeError> {
        RecipeParser::new(ty, config)?.parse(input, context)
    }
}

#[cfg(any(test, feature = "testing"))]
pub(crate) struct UngatedSpec;

#[cfg(any(test, feature = "testing"))]
impl RecipeBackend for UngatedSpec {
    fn supports(&self, ty: RecipeType) -> bool {
        ty == RecipeType::Spec
    }

    fn parse(
        &self,
        ty: RecipeType,
        config: &BuildConfig,
        input: &[u8],
        context: &RecipeContext<'_>,
    ) -> Result<RecipeInfo, RecipeError> {
        if !self.supports(ty) {
            return Err(RecipeError::Unsupported(ty));
        }
        Ok(SpecParser::new(config).parse(input, context, SpecOptions::obs_backend())?)
    }
}

enum Selection<'tree> {
    Special,
    Link,
    Candidates(Vec<Candidate<'tree>>),
}

struct Candidate<'tree> {
    ty: RecipeType,
    name: &'tree FileName,
    md5: &'tree Md5,
    sha256: &'tree Sha256,
    size: u64,
}

fn select<'tree>(
    package: &PackageName,
    entries: &'tree [TreeEntry],
    recipes: &dyn RecipeBackend,
) -> Selection<'tree> {
    if matches!(package.as_str(), "_project" | "_pattern") {
        return Selection::Special;
    }
    if entries
        .iter()
        .any(|entry| matches!(entry, TreeEntry::File { name, .. } if name.as_str() == "_link"))
    {
        return Selection::Link;
    }
    Selection::Candidates(
        COMMIT_RECIPE_TYPES
            .into_iter()
            .filter(|&ty| recipes.supports(ty))
            .filter_map(|ty| {
                let names = entries.iter().filter_map(|entry| match entry {
                    TreeEntry::File { name, .. } => Some(name.as_str().as_bytes()),
                    _ => None,
                });
                let selected = find_recipe(names, package.as_str().as_bytes(), None, ty)?;
                entries.iter().find_map(|entry| match entry {
                    TreeEntry::File {
                        name,
                        md5,
                        sha256,
                        size,
                    } if name.as_str().as_bytes() == selected => Some(Candidate {
                        ty,
                        name,
                        md5,
                        sha256,
                        size: *size,
                    }),
                    _ => None,
                })
            })
            .collect(),
    )
}

/// Parses the commit-time `noarch` configuration without occupying an async worker.
pub(crate) async fn config(text: Option<String>) -> Result<BuildConfig, ApiError> {
    let Some(text) = text.filter(|text| !text.is_empty()) else {
        return Ok(read_config(b"noarch", b""));
    };
    let permit = cpu::acquire().await;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read_config(b"noarch", text.as_bytes())
    })
    .await
    .map_err(storage_error)
}

/// Computes commit metadata from local blobs without acquiring a database connection.
pub(crate) async fn probe(
    state: &SrcstoreState,
    package: &PackageName,
    entries: &[TreeEntry],
    config: &Arc<BuildConfig>,
) -> Result<CommitInfo, ApiError> {
    probe_tree(state.volume(), state.recipes(), package, entries, config).await
}

async fn probe_tree(
    volume: &Volume,
    recipes: &Arc<dyn RecipeBackend>,
    package: &PackageName,
    entries: &[TreeEntry],
    config: &Arc<BuildConfig>,
) -> Result<CommitInfo, ApiError> {
    let candidates = match select(package, entries, recipes.as_ref()) {
        Selection::Special => {
            return Ok(CommitInfo {
                version: None,
                release: None,
            });
        }
        Selection::Link => return Ok(CommitInfo::unknown("0".to_owned())),
        Selection::Candidates(candidates) => candidates,
    };
    let start = config.cicntstart.as_ref().map(|start| start.as_slice());
    for candidate in candidates {
        if candidate.size > MAX_INPUT_BYTES as u64 {
            continue;
        }
        // Gate the buffer as well as parsing; a queued request need not hold a full spec.
        let permit = cpu::acquire().await;
        let data = read_blob(volume, package, &candidate).await?;
        let recipes = Arc::clone(recipes);
        let config = Arc::clone(config);
        let Candidate {
            ty, name, sha256, ..
        } = candidate;
        let name = name.clone();
        let sha256 = sha256.clone();
        let info = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if lower_hex(&Sha256Hasher::digest(&data)) != sha256.as_str() {
                return Err(storage_error(
                    "registered recipe blob has a different SHA-256",
                ));
            }
            let context = RecipeContext {
                recipe_name: Some(name.as_str().as_bytes()),
                ..RecipeContext::default()
            };
            // A rejected recipe (for example, one exceeding preprocessing budgets)
            // lets the next supported type supply the metadata.
            let start = config.cicntstart.as_ref().map(|start| start.as_slice());
            Ok(recipes
                .parse(ty, &config, &data, &context)
                .ok()
                .and_then(|info| parsed_info(info, start)))
        })
        .await
        .map_err(storage_error)??;
        if let Some(info) = info {
            return Ok(info);
        }
    }
    Ok(CommitInfo::unknown(apply_cicntstart("0", start)))
}

async fn read_blob(
    volume: &Volume,
    package: &PackageName,
    candidate: &Candidate<'_>,
) -> Result<Vec<u8>, ApiError> {
    let path = blob_path(package, candidate.md5, candidate.name)
        .map_err(|_| storage_error("invalid registered recipe blob path"))?;
    let reader = volume.open_object(&path).await.map_err(storage_error)?;
    if reader.len() != candidate.size {
        return Err(storage_error(
            "registered recipe blob has a different length",
        ));
    }
    let mut stream = reader
        .range(0, candidate.size)
        .await
        .map_err(storage_error)?;
    let size = usize::try_from(candidate.size).expect("bounded recipe input fits usize");
    let mut data = Vec::with_capacity(size);
    while let Some(chunk) = stream.try_next().await.map_err(storage_error)? {
        data.extend_from_slice(&chunk);
    }
    if data.len() != size {
        return Err(storage_error("registered recipe blob was truncated"));
    }
    Ok(data)
}

fn storage_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "source commit metadata probe failed");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage_error",
        "source commit metadata probe failed",
    )
}

fn parsed_info(info: RecipeInfo, start: Option<&[u8]>) -> Option<CommitInfo> {
    // PostgreSQL text cannot store these versions. Treat them as no parsed version
    // instead of persisting a lossy value or rejecting the source commit.
    let version = String::from_utf8(info.version?.into()).ok()?;
    if version.as_bytes().contains(&0) {
        return None;
    }
    let release = normalize_release(info.release.as_ref().map(|release| release.as_slice()));
    let release = apply_cicntstart(release, start);
    if info.multiversion {
        Some(CommitInfo::unknown(release))
    } else {
        Some(CommitInfo {
            version: Some(version),
            release: Some(release),
        })
    }
}

fn normalize_release(release: Option<&[u8]>) -> &str {
    static PATTERNS: LazyLock<[Regex; 3]> = LazyLock::new(|| {
        [
            r"(?-u)(\d+)\.<B_CNT>",
            r"(?-u)<RELEASE(\d+)>",
            r"(?-u)^(\d+)",
        ]
        .map(|pattern| Regex::new(pattern).expect("static commit release regex is valid"))
    });
    let Some(release) = release else {
        return "0";
    };
    PATTERNS
        .iter()
        .find_map(|pattern| {
            let digits = pattern.captures(release)?.get(1)?.as_bytes();
            Some(str::from_utf8(digits).expect("matched ASCII digits"))
        })
        .unwrap_or("0")
}

fn apply_cicntstart(release: &str, start: Option<&[u8]>) -> String {
    static SUFFIX: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?-u)\d+$").expect("static CiCntStart regex is valid"));
    if let Some(start) = start.filter(|start| *start != b"0")
        && let Some(digits) = SUFFIX.find(start)
        && let Ok(start) = str::from_utf8(start)
        && !start.as_bytes().contains(&0)
    {
        if cmp_decimal(release, &start[digits.start()..]).is_gt() {
            return format!("{}{release}", &start[..digits.start()]);
        }
        return start.to_owned();
    }
    release.to_owned()
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use axum::response::IntoResponse as _;
    use obsr_db::source::revisions::PseudoEntry;
    use obsr_filestore::{VolumeIdentity, VolumeOptions};
    use obsr_storage_client::v1::ErrorBody;

    use super::*;

    const MISSING_MD5: &str = "00000000000000000000000000000000";

    #[test]
    fn normalizes_release_using_upstream_pattern_priority_and_ascii_digits() {
        for (release, expected) in [
            ("1.<B_CNT>", "1"),
            ("4.<RELEASE42>", "42"),
            ("4.<RELEASE42>.6.<B_CNT>", "6"),
            ("7.1", "7"),
            ("abc", "0"),
            ("", "0"),
            ("0", "0"),
            ("00", "00"),
            ("05", "05"),
            ("１２.<B_CNT>", "0"),
        ] {
            assert_eq!(
                normalize_release(Some(release.as_bytes())),
                expected,
                "release {release:?}"
            );
        }
    }

    #[test]
    fn cicntstart_raises_the_release_floor_without_reformatting_it() {
        for (release, start, expected) in [
            ("0", "1.1", "1.1"),
            ("1", "1.1", "1.1"),
            ("5", "1.1", "1.5"),
            ("05", "1.01", "1.05"),
            ("05", "1.005", "1.005"),
            ("05", "0", "05"),
            ("05", "no_digits", "05"),
            ("05", "1.９", "05"),
            (
                "9999999999999999999999999",
                "1.1000000000000000000000000",
                "1.9999999999999999999999999",
            ),
        ] {
            assert_eq!(
                apply_cicntstart(release, Some(start.as_bytes())),
                expected,
                "release {release:?}, CiCntStart {start:?}"
            );
        }
    }

    #[tokio::test]
    async fn links_and_special_packages_skip_recipe_reads_and_ignore_cicntstart() {
        let (_root, volume) = volume().await;
        let recipes: Arc<dyn RecipeBackend> = Arc::new(UngatedSpec);
        let config = Arc::new(
            config(Some("CiCntStart: 1.1".to_owned()))
                .await
                .expect("parse test configuration"),
        );
        let tree = [absent_file("pkg.spec", 1), absent_file("_link", 1)];
        for special in ["_project", "_pattern"] {
            let info = probe_tree(&volume, &recipes, &package(special), &tree, &config)
                .await
                .expect("special packages must not open recipe blobs");
            assert_eq!((info.version, info.release), (None, None), "{special}");
        }
        let info = probe_tree(&volume, &recipes, &package("pkg"), &tree, &config)
            .await
            .expect("links must not open recipe blobs");
        assert_info(info, "unknown", "0");

        let tree = [TreeEntry::Pseudo {
            kind: PseudoEntry::Link,
            md5: Md5::try_from(MISSING_MD5).expect("valid fixture MD5"),
        }];
        let info = probe_tree(&volume, &recipes, &package("pkg"), &tree, &config)
            .await
            .expect("trees without a recipe use the configured floor");
        assert_info(info, "unknown", "1.1");
    }

    #[tokio::test]
    async fn reads_specs_only_when_the_production_gate_is_enabled() {
        let (_root, volume) = volume().await;
        let recipes: Arc<dyn RecipeBackend> = Arc::new(GatedRecipes);
        let config = Arc::new(config(None).await.expect("load empty test config"));
        let package = package("pkg");
        let tree = [absent_file("pkg.spec", 1)];
        let result = probe_tree(&volume, &recipes, &package, &tree, &config).await;
        if RecipeType::Spec.is_enabled() {
            assert_storage_error(result.expect_err("enabled recipe must open its blob")).await;
            let file = write_spec(&volume, &package, b"Name: pkg\nVersion: 12\nRelease: 9\n").await;
            let info = probe_tree(&volume, &recipes, &package, &[file], &config)
                .await
                .expect("enabled production parser should read the real version");
            assert_info(info, "12", "9");
        } else {
            assert_info(
                result.expect("disabled recipe must not open its missing blob"),
                "unknown",
                "0",
            );
        }
    }

    #[tokio::test]
    async fn oversize_recipes_are_skipped_but_a_missing_bounded_blob_fails_closed() {
        let (_root, volume) = volume().await;
        let recipes: Arc<dyn RecipeBackend> = Arc::new(UngatedSpec);
        let config = Arc::new(config(None).await.expect("load empty test config"));
        let package = package("pkg");
        let tree = [absent_file("pkg.spec", MAX_INPUT_BYTES as u64 + 1)];
        let info = probe_tree(&volume, &recipes, &package, &tree, &config)
            .await
            .expect("oversize recipe must not open its missing blob");
        assert_info(info, "unknown", "0");

        let tree = [absent_file("pkg.spec", MAX_INPUT_BYTES as u64)];
        let error = probe_tree(&volume, &recipes, &package, &tree, &config)
            .await
            .expect_err("a missing blob at the size limit is not an unknown version");
        assert_storage_error(error).await;
    }

    #[tokio::test]
    async fn fails_closed_when_a_recipe_blob_has_the_right_size_but_wrong_sha256() {
        let (_root, volume) = volume().await;
        let recipes: Arc<dyn RecipeBackend> = Arc::new(UngatedSpec);
        let config = Arc::new(config(None).await.expect("load empty test config"));
        let package = package("pkg");
        let mut file = write_spec(&volume, &package, b"Name: pkg\nVersion: 12\n").await;
        let TreeEntry::File { sha256, .. } = &mut file else {
            panic!("a written spec must be a real file");
        };
        *sha256 = Sha256::try_from("0".repeat(64)).expect("valid test digest");
        let error = probe_tree(&volume, &recipes, &package, &[file], &config)
            .await
            .expect_err("a stored recipe with a mismatched digest must fail closed");
        assert_storage_error(error).await;
    }

    #[tokio::test]
    async fn multiversion_uses_its_release_but_unusable_versions_do_not() {
        let (_root, volume) = volume().await;
        let recipes: Arc<dyn RecipeBackend> = Arc::new(UngatedSpec);
        let config = Arc::new(
            config(Some("CiCntStart: 1.1".to_owned()))
                .await
                .expect("parse test configuration"),
        );
        let package = package("pkg");
        for (data, release) in [
            (
                b"Name: pkg\nVersion: 12\nRelease: 05\n%package doc\nVersion: 13\n".as_slice(),
                "1.05",
            ),
            (b"Name: pkg\nVersion: \xff\nRelease: 05\n", "1.1"),
            (b"Name: pkg\nVersion: a\0b\nRelease: 05\n", "1.1"),
            (b"Name: pkg\nRelease: 05\n", "1.1"),
        ] {
            let file = write_spec(&volume, &package, data).await;
            let info = probe_tree(&volume, &recipes, &package, &[file], &config)
                .await
                .expect("unusable version does not reject the commit");
            assert_info(info, "unknown", release);
        }
    }

    async fn volume() -> (tempfile::TempDir, Volume) {
        let root = tempfile::tempdir().expect("isolated test volume");
        let volume = Volume::open(
            root.path(),
            VolumeIdentity::new("src", 1),
            VolumeOptions::default(),
        )
        .await
        .expect("open test volume");
        (root, volume)
    }

    fn package(name: &str) -> PackageName {
        name.parse().expect("valid fixture package name")
    }

    fn absent_file(name: &str, size: u64) -> TreeEntry {
        TreeEntry::File {
            name: name.parse().expect("valid fixture file name"),
            md5: Md5::try_from(MISSING_MD5).expect("valid fixture MD5"),
            sha256: Sha256::try_from("0".repeat(64)).expect("valid fixture SHA-256"),
            size,
        }
    }

    async fn write_spec(volume: &Volume, package: &PackageName, data: &[u8]) -> TreeEntry {
        let name = "pkg.spec".parse().expect("valid fixture spec name");
        let mut writer = volume.writer().await.expect("stage fixture spec");
        writer.write_chunk(data).await.expect("write fixture spec");
        let info = writer.info();
        let md5 = Md5::try_from(lower_hex(&info.md5)).expect("encoded MD5");
        let sha256 = Sha256::try_from(lower_hex(&info.sha256)).expect("encoded SHA-256");
        let path = blob_path(package, &md5, &name).expect("fixture blob path");
        writer
            .commit_replace(&path)
            .await
            .expect("publish fixture spec");
        TreeEntry::File {
            name,
            md5,
            sha256,
            size: info.size,
        }
    }

    fn assert_info(info: CommitInfo, version: &str, release: &str) {
        assert_eq!(
            (info.version.as_deref(), info.release.as_deref()),
            (Some(version), Some(release))
        );
    }

    async fn assert_storage_error(error: ApiError) {
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(response.into_body(), 1024)
            .await
            .expect("read error response");
        let error: ErrorBody = serde_json::from_slice(&body).expect("decode error response");
        assert_eq!(error.error, "storage_error");
    }
}
