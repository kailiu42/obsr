use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, IsTerminal, Read as _, Seek as _, Write as _};
use std::path::{self, Path};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{Method, RequestBuilder, StatusCode};
use tokio::process::Command;

use super::{BaseArchiveArgs, Run, SeedBaseArgs, exec, obs};
use crate::{cpio, http};

const REPOSITORY: &str = "https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/";
const BUILD_PATH: &str = "/build/obsr-e2e:base/standard/x86_64/_repository";

struct Package {
    path: String,
    sha256: String,
}

impl Package {
    fn filename(&self) -> &str {
        self.path
            .rsplit('/')
            .next()
            .expect("validated package path")
    }
}

fn read_lock(root: &Path) -> Result<Vec<Package>> {
    let text = fs::read_to_string(root.join("e2e/fixtures/base/rpms.lock"))?;
    let mut packages = Vec::new();
    let mut names = HashSet::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<_> = line.split('\t').collect();
        ensure!(fields.len() == 3, "invalid lock line {}", index + 1);
        let (nevra, path, sha256) = (fields[0], fields[1], fields[2]);
        let Some((arch, file)) = path.split_once('/') else {
            bail!("invalid package path {path}");
        };
        ensure!(
            matches!(arch, "x86_64" | "noarch")
                && file.ends_with(".rpm")
                && !file.contains('/')
                && file == format!("{nevra}.rpm")
                && nevra.ends_with(&format!(".{arch}"))
                && file
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-~".contains(&b)),
            "invalid package path or NEVRA: {path}"
        );
        ensure!(
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid sha256 for {path}"
        );
        // Only one version per package can be selected for the build root.
        let name = nevra
            .strip_suffix(&format!(".{arch}"))
            .and_then(|value| value.rsplit_once('-'))
            .and_then(|(value, release)| (!release.is_empty()).then_some(value))
            .and_then(|value| value.rsplit_once('-'))
            .filter(|(name, version)| !name.is_empty() && !version.is_empty())
            .map(|(name, _)| name)
            .with_context(|| format!("invalid NEVRA: {nevra}"))?;
        ensure!(names.insert(name), "duplicate package {name}");
        packages.push(Package {
            path: path.into(),
            sha256: sha256.into(),
        });
    }
    ensure!(!packages.is_empty(), "base package lock is empty");
    Ok(packages)
}

enum ArchiveCommands<'a> {
    Nightly(&'a Run),
    Standalone(&'a Path),
}

impl ArchiveCommands<'_> {
    fn private(&self) -> &Path {
        match self {
            Self::Nightly(run) => &run.private,
            Self::Standalone(private) => private,
        }
    }

    async fn exec(&self, cmd: &mut Command) -> Result<String> {
        if let Self::Nightly(run) = self {
            return run.exec(cmd).await;
        }
        let output = exec::capture(cmd, self.private()).await?;
        ensure!(
            output.status.success(),
            "{} failed ({}): {}",
            cmd.as_std().get_program().to_string_lossy(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim_end()
        );
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    async fn verify_rpm(&self, package: &Package, path: &Path, rpmdb: &Path) -> Result<()> {
        let digest = self.exec(Command::new("sha256sum").arg(path)).await?;
        ensure!(
            digest.split_whitespace().next() == Some(package.sha256.as_str()),
            "sha256 mismatch for {}",
            package.filename()
        );
        let signature = self
            .exec(
                Command::new("rpmkeys")
                    .arg("--dbpath")
                    .arg(rpmdb)
                    .arg("--checksig")
                    .arg(path),
            )
            .await?;
        ensure!(
            signature.to_ascii_lowercase().contains("signature"),
            "RPM is not signed: {}",
            package.filename()
        );
        Ok(())
    }
}

async fn build_archive(
    root: &Path,
    cache: &Path,
    out: &Path,
    packages: &[Package],
    commands: ArchiveCommands<'_>,
) -> Result<()> {
    let parent = out
        .parent()
        .context("base archive must name an output file")?;
    fs::create_dir_all(parent)?;
    let archive = tempfile::NamedTempFile::new_in(parent)?;
    fs::create_dir_all(cache)?;
    let rpmdb = commands.private().join("rpmdb");
    fs::create_dir_all(&rpmdb)?;
    let keys = root.join("e2e/fixtures/base/keys");
    let mut key_count = 0;
    for entry in fs::read_dir(keys)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "asc") {
            commands
                .exec(
                    Command::new("rpmkeys")
                        .arg("--dbpath")
                        .arg(&rpmdb)
                        .arg("--import")
                        .arg(path),
                )
                .await?;
            key_count += 1;
        }
    }
    ensure!(key_count != 0, "no base repository signing keys");
    // Repository overrides can redirect, unlike authenticated OBS requests.
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?;
    let repository =
        std::env::var("OBSR_E2E_BASE_REPOSITORY").unwrap_or_else(|_| REPOSITORY.to_owned());
    for package in packages {
        let cached = cache.join(package.filename());
        if cached.exists() {
            if commands.verify_rpm(package, &cached, &rpmdb).await.is_ok() {
                continue;
            }
            fs::remove_file(&cached)?;
        }
        let url = format!("{repository}{}", package.path);
        let response = client
            .get(&url)
            .send()
            .await
            .context("downloading base RPM")?;
        if response.status() == StatusCode::NOT_FOUND {
            bail!(
                "locked base RPM not found at {} (HTTP 404); check the openSUSE CDN at {REPOSITORY} and run e2e/scripts/refresh-base-lock.sh only if the RPM has been removed there",
                response.url()
            );
        }
        let bytes = response.error_for_status()?.bytes().await?;
        let tmp = tempfile::NamedTempFile::new_in(cache)?;
        fs::write(tmp.path(), bytes)?;
        commands.verify_rpm(package, tmp.path(), &rpmdb).await?;
        tmp.persist(&cached)?;
    }
    let names = commands.private().join("base-files");
    let mut list = io::BufWriter::new(fs::File::create(&names)?);
    for package in packages {
        writeln!(list, "{}", package.filename())?;
    }
    list.flush()?;
    commands
        .exec(
            Command::new("sh")
                .arg("-c")
                .arg("cpio -o -H newc < \"$1\" > \"$2\"")
                .arg("sh")
                .arg(&names)
                .arg(archive.path())
                .current_dir(cache),
        )
        .await?;
    archive.persist(out)?;
    Ok(())
}

async fn upload_archive(
    mut archive: fs::File,
    path: &str,
    packages: &[Package],
    put: impl Fn(&str) -> RequestBuilder,
) -> Result<()> {
    let mut bytes = Vec::new();
    archive.read_to_end(&mut bytes)?;
    let response = put(&format!("{path}/base.cpio")).body(bytes).send().await?;
    if !matches!(
        response.status(),
        StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::NOT_IMPLEMENTED
    ) {
        response.error_for_status()?;
        return Ok(());
    }

    // Older servers may need individual uploads. Read the archive again only on this path.
    let mut bytes = Vec::new();
    archive.rewind()?;
    archive.read_to_end(&mut bytes)?;
    let mut members = HashMap::new();
    cpio::for_each_member(&bytes, |name, data| {
        ensure!(
            members.insert(name, data).is_none(),
            "duplicate archive member {name}"
        );
        Ok(())
    })
    .context("reading base archive for individual RPM uploads")?;
    let files = packages
        .iter()
        .map(|package| {
            let name = package.filename();
            let data = members
                .get(name)
                .with_context(|| format!("base archive missing {name}"))?;
            Ok((name, *data))
        })
        .collect::<Result<Vec<_>>>()?;
    for (name, data) in files {
        put(&format!("{path}/{name}"))
            .body(data.to_vec())
            .send()
            .await?
            .error_for_status()?;
    }
    Ok(())
}

async fn wait_until_ready(
    packages: &[Package],
    path: &str,
    poll: Duration,
    mut get: impl AsyncFnMut(&str) -> Result<String>,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let xml = get(path).await?;
        let document = roxmltree::Document::parse(&xml).context("parsing base binary list")?;
        let present: HashSet<_> = document
            .descendants()
            .filter(|n| n.has_tag_name("binary"))
            .filter_map(|n| n.attribute("filename"))
            .collect();
        let missing = packages
            .iter()
            .map(Package::filename)
            .filter(|name| !present.contains(name));
        if missing.clone().next().is_none() {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "base repository missing packages: {}",
            missing.collect::<Vec<_>>().join(", ")
        );
        tokio::time::sleep(poll).await;
    }
}

pub(super) async fn base_archive(args: BaseArchiveArgs, root: &Path) -> Result<()> {
    let root = root.canonicalize()?;
    let cache = path::absolute(args.cache)?;
    let out = path::absolute(args.out)?;
    let packages = read_lock(&root)?;
    let work = tempfile::tempdir()?;
    let private = work.path().canonicalize()?;
    build_archive(
        &root,
        &cache,
        &out,
        &packages,
        ArchiveCommands::Standalone(&private),
    )
    .await
}

fn project_meta(root: &Path, project: &str) -> Result<String> {
    let mut xml = fs::read_to_string(root.join("e2e/fixtures/meta/base.xml"))?;
    let document = roxmltree::Document::parse(&xml).context("parsing base project meta")?;
    let template = document.root_element();
    ensure!(
        template.has_tag_name("project"),
        "base meta must describe a project"
    );
    let name = template
        .attribute_node("name")
        .context("base meta is missing the project name")?
        .range_value();
    let maintainer = template
        .children()
        .find(|node| node.has_tag_name("person") && node.attribute("role") == Some("maintainer"))
        .and_then(|node| node.attribute_node("userid"))
        .context("base meta is missing a maintainer")?
        .range_value();
    // Replace the later attribute first to preserve the earlier byte offsets.
    xml.replace_range(maintainer, "admin");
    xml.replace_range(name, project);
    Ok(xml)
}

pub(super) async fn seed_base(args: SeedBaseArgs, root: &Path) -> Result<()> {
    let stdin = io::stdin();
    ensure!(
        !stdin.is_terminal(),
        "refusing to read admin token from a terminal; pipe it into stdin"
    );
    let token = io::read_to_string(stdin.lock()).context("reading admin token from stdin")?;
    let token = token.trim_end();
    ensure!(
        !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()),
        "invalid admin token on stdin"
    );
    let project = &args.project;
    ensure!(
        !project.is_empty()
            && !matches!(project.as_str(), "." | "..")
            && project
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-:".contains(&b)),
        "invalid base project name"
    );
    let api = http::credential_url(&args.api)?;
    let api = api.as_str().trim_end_matches('/');
    let download_url = http::credential_url(&args.download_url)?;
    let client = obs::client(args.ca.as_deref())?;
    let packages = read_lock(root)?;
    let meta = project_meta(root, project)?;
    let config = fs::read(root.join("e2e/fixtures/base/prjconf"))?;
    let archive = fs::File::open(&args.archive)
        .with_context(|| format!("opening base archive {}", args.archive.display()))?;
    let request = |method, path: &str| {
        client
            .request(method, format!("{api}{path}"))
            .bearer_auth(token)
    };
    obs::set_download_url(request(Method::PUT, "/configuration"), &download_url).await?;
    request(Method::PUT, &format!("/source/{project}/_meta"))
        .header("Content-Type", "application/xml")
        .body(meta)
        .send()
        .await?
        .error_for_status()?;
    request(Method::PUT, &format!("/source/{project}/_config"))
        .header("Content-Type", "text/plain")
        .body(config)
        .send()
        .await?
        .error_for_status()?;
    let path = format!("/build/{project}/standard/x86_64/_repository");
    upload_archive(archive, &path, &packages, |path| request(Method::PUT, path)).await?;
    wait_until_ready(
        &packages,
        &path,
        Duration::from_millis(args.poll_ms),
        async |path| obs::get(request(Method::GET, path), path).await,
    )
    .await
}

impl Run {
    pub(super) async fn base_upload(&mut self) -> Result<()> {
        let packages = read_lock(&self.root)?;
        let archive = self.private.join("base.cpio");
        build_archive(
            &self.root,
            &self.cache,
            &archive,
            &packages,
            ArchiveCommands::Nightly(self),
        )
        .await?;
        // A cold cache can take longer than the initial login's lifetime.
        self.login_admin().await?;
        upload_archive(fs::File::open(archive)?, BUILD_PATH, &packages, |path| {
            self.admin_request(Method::PUT, path)
        })
        .await
    }

    pub(super) async fn base_ready(&mut self) -> Result<()> {
        let packages = read_lock(&self.root)?;
        wait_until_ready(&packages, BUILD_PATH, self.poll, async |path| {
            self.refresh().await?;
            self.get(path).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_rejects_invalid_entries() -> Result<()> {
        read_lock(Path::new(env!("CARGO_MANIFEST_DIR")))?;
        let root = tempfile::tempdir()?;
        let dir = root.path().join("e2e/fixtures/base");
        fs::create_dir_all(&dir)?;
        let hash = "a".repeat(64);
        let valid = format!("pkg-1-1.x86_64\tx86_64/pkg-1-1.x86_64.rpm\t{hash}\n");
        for invalid in [
            format!("{valid}{valid}"),
            format!("{valid}pkg-2-1.noarch\tnoarch/pkg-2-1.noarch.rpm\t{hash}\n"),
            format!("pkg-1-1.aarch64\taarch64/pkg-1-1.aarch64.rpm\t{hash}\n"),
            "pkg-1-1.x86_64\tx86_64/pkg-1-1.x86_64.rpm\tbad\n".to_owned(),
        ] {
            fs::write(dir.join("rpms.lock"), invalid)?;
            assert!(read_lock(root.path()).is_err());
        }
        fs::write(dir.join("rpms.lock"), valid)?;
        assert_eq!(read_lock(root.path())?[0].filename(), "pkg-1-1.x86_64.rpm");
        Ok(())
    }
}
