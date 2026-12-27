//! Select, stage and seal one complete Yocto runtime-package closure.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use obsr_db::build::jobs::JobAttempt;
use obsr_db::yocto::results::{self, YoctoArtifact};
use obsr_filestore::{PublishArea, PublishedPath, SealedSnapshot, StagedSnapshot};
use obsr_model::types::{Arch, MultibuildName, ProjectName, Sha256};
use obsr_model::yocto::YoctoFeedFormat as Format;
use obsr_storage_client::sign::SignClient;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::manifest::{ContextSummary, Origin, Target, hash_file};
use crate::{metadata, policy::PolicyKey, sign};

mod ipk;
mod rpm;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CheckpointFeed {
    pub(super) format: Format,
    pub(super) complete: bool,
    pub(super) units: BTreeMap<MultibuildName, Target>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Feed {
    pub(super) format: Format,
    pub(super) generation: i64,
    pub(super) origins: BTreeMap<MultibuildName, Origin>,
    contexts: BTreeMap<Sha256, ContextSummary>,
    pub(super) files: Vec<FeedFile>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FeedFile {
    pub(super) package_arch: String,
    pub(super) relative: String,
    pub(super) sha256: Sha256,
    pub(super) size: u64,
}

// format → package architecture → package name. Keep absent packages' records
// in the private snapshot manifest; a later reappearance still must not regress.
pub(super) type Watermarks = BTreeMap<String, BTreeMap<String, BTreeMap<String, Watermark>>>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Watermark {
    version: String,
    original: Sha256,
}

struct Input {
    unit: MultibuildName,
    artifact: YoctoArtifact,
}

enum Package {
    Rpm(rpm::Package),
    Ipk(ipk::Package),
}

impl Package {
    fn identity(&self) -> (&str, &str, &str) {
        match self {
            Self::Rpm(package) => (&package.name, &package.arch, &package.version),
            Self::Ipk(package) => (&package.name, &package.arch, &package.version),
        }
    }
}

pub(super) struct Candidate {
    feed: Feed,
    inputs: Vec<Input>,
}

#[derive(Default)]
pub(super) struct Prepared {
    rpm: BTreeMap<String, Vec<String>>,
    ipk: BTreeMap<String, BTreeMap<String, ipk::Package>>,
}

impl CheckpointFeed {
    pub(super) async fn capture(
        self,
        conn: &mut PgConnection,
        generation: i64,
        contexts: &BTreeMap<Sha256, ContextSummary>,
    ) -> Result<Candidate> {
        let mut origins = BTreeMap::new();
        let mut inputs = Vec::new();
        let mut sources = BTreeMap::new();
        for (unit, target) in self.units {
            let origin = target.origin.context("missing completed feed origin")?;
            let job = JobAttempt {
                id: origin.job,
                attempt: origin.attempt,
            };
            for artifact in results::unit_artifacts(conn, job, &unit).await? {
                if parts(self.format, &artifact.path).is_some() {
                    inputs.push(Input {
                        unit: unit.clone(),
                        artifact,
                    });
                }
            }
            if !sources.contains_key(&origin.context_digest) {
                let context = contexts
                    .get(&origin.context_digest)
                    .context("missing feed origin context")?;
                sources.insert(origin.context_digest.clone(), context.clone());
            }
            origins.insert(unit, origin);
        }
        Ok(Candidate {
            feed: Feed {
                format: self.format,
                generation,
                origins,
                contexts: sources,
                files: Vec::new(),
            },
            inputs,
        })
    }
}

fn parts(format: Format, path: &str) -> Option<(&str, &str)> {
    let tail = path.strip_prefix(format.as_str())?.strip_prefix('/')?;
    let (arch, relative) = tail.split_once('/')?;
    // IPK_HIERARCHICAL_FEED adds source directories, not public feed directories.
    let basename = match format {
        Format::Ipk => relative.rsplit('/').next()?,
        Format::Rpm => relative,
    };
    basename
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext == format.as_str())
        .then_some((arch, basename))
}

impl Candidate {
    pub(super) fn source_projects(&self) -> Result<BTreeSet<ProjectName>> {
        self.feed.source_projects()
    }

    pub(super) fn stage(
        mut self,
        area: &PublishArea,
        id: i64,
        directory: &StagedSnapshot,
        arch: &Arch,
        watermarks: &mut Watermarks,
    ) -> Result<(Feed, Prepared)> {
        let tree = directory.tree_path();
        let mut output = Prepared::default();
        let mut readers = BTreeMap::new();
        let mut identities = BTreeSet::new();
        let mut packages = BTreeMap::new();
        let format = self.feed.format;
        for Input { unit, artifact } in self.inputs {
            let (package_arch, basename) =
                parts(format, &artifact.path).context("invalid feed artifact path")?;
            ensure!(!basename.contains('/'), "nested feed package path");
            let path = PublishedPath::yocto_feed(arch, package_arch, basename)?;
            let destination = tree.join(path.as_str());
            let reader = match readers.entry(unit) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let origin = &self.feed.origins[entry.key()];
                    let reader = area.build_package(id, arch, entry.key())?;
                    ensure!(
                        reader.matches_yocto_job(origin.job, origin.attempt)?,
                        "Yocto feed build view no longer points at {}",
                        entry.key()
                    );
                    entry.insert(reader)
                }
            };
            // A duplicate deployment is harmless only if it is the exact same
            // imported object. Do not let one unit overwrite another's package.
            if let Some(prior) = packages.get(path.as_str()) {
                let file = reader.open_yocto_artifact(&artifact.path)?;
                ensure!(
                    prior == &artifact.sha256
                        && file.metadata()?.len() == artifact.size
                        && hash_file(file)? == artifact.sha256,
                    "conflicting feed artifacts at {}",
                    path.as_str()
                );
                continue;
            }
            // RPM signing writes a new file and renames it over this link; it
            // never writes through to the imported inode. IPKs keep the link.
            let linked = directory.link_yocto_feed(reader, &artifact.path, &path, artifact.size)?;
            ensure!(
                hash_file(linked)? == artifact.sha256,
                "feed package digest changed"
            );
            let package = match format {
                Format::Rpm => {
                    let Some(package) = rpm::read(&destination)? else {
                        fs::remove_file(&destination)?;
                        continue;
                    };
                    Package::Rpm(package)
                }
                Format::Ipk => Package::Ipk(ipk::read(&destination)?),
            };
            let (name, header_arch, version) = package.identity();
            if name.ends_with("-dbg") || name.ends_with("-src") {
                fs::remove_file(&destination)?;
                continue;
            }
            ensure!(
                header_arch == package_arch,
                "feed architecture for {name} is {header_arch}, not {package_arch}"
            );
            ensure!(
                identities.insert((package_arch.to_owned(), name.to_owned())),
                "multiple feed packages for {name}/{package_arch}"
            );
            let names = watermarks
                .entry(format.as_str().to_owned())
                .or_default()
                .entry(package_arch.to_owned())
                .or_default();
            advance(names, format, name, version, &artifact.sha256)?;
            packages.insert(path.as_str().to_owned(), artifact.sha256.clone());
            self.feed.files.push(FeedFile {
                package_arch: package_arch.to_owned(),
                relative: basename.to_owned(),
                sha256: artifact.sha256,
                size: artifact.size,
            });
            match package {
                Package::Rpm(_) => output
                    .rpm
                    .entry(package_arch.to_owned())
                    .or_default()
                    .push(basename.to_owned()),
                Package::Ipk(package) => {
                    output
                        .ipk
                        .entry(package_arch.to_owned())
                        .or_default()
                        .insert(basename.to_owned(), package);
                }
            }
        }
        Ok((self.feed, output))
    }
}

fn advance(
    names: &mut BTreeMap<String, Watermark>,
    format: Format,
    name: &str,
    version: &str,
    original: &Sha256,
) -> Result<()> {
    if let Some(previous) = names.get(name) {
        let compare = match format {
            Format::Ipk => ipk::compare,
            Format::Rpm => rpm::compare,
        };
        match compare(version, &previous.version) {
            Ordering::Greater => {}
            Ordering::Equal if original == &previous.original => return Ok(()),
            _ => anyhow::bail!(
                "Yocto {format} feed refused {name} version {version} (published {})",
                previous.version
            ),
        }
    }
    names.insert(
        name.to_owned(),
        Watermark {
            version: version.to_owned(),
            original: original.clone(),
        },
    );
    Ok(())
}

impl Feed {
    pub(super) fn source_projects(&self) -> Result<BTreeSet<ProjectName>> {
        let mut sources = BTreeSet::new();
        for context in self.contexts.values() {
            // The scheduler records its bundled, trusted oe-core as the first
            // layer. The tool and additional layers require domain grants.
            let layers = context
                .layers
                .as_array()
                .context("invalid feed layer provenance")?;
            for source in std::iter::once(&context.bitbake).chain(layers.iter().skip(1)) {
                sources.insert(
                    source["project"]
                        .as_str()
                        .context("missing feed source project")?
                        .parse()?,
                );
            }
        }
        Ok(sources)
    }

    pub(super) fn validate(&self, arch: &Arch, input: i64) -> Result<()> {
        ensure!(
            self.generation > 0 && self.generation <= input && !self.origins.is_empty(),
            "invalid Yocto feed generation or provenance"
        );
        let mut digests = BTreeSet::new();
        for origin in self.origins.values() {
            ensure!(
                origin.plan_id > 0
                    && origin.job.get() > 0
                    && origin.attempt.get() > 0
                    && self
                        .contexts
                        .get(&origin.context_digest)
                        .is_some_and(|c| c.digest == origin.context_digest),
                "invalid Yocto feed origin"
            );
            digests.insert(&origin.context_digest);
        }
        ensure!(
            digests.len() == self.contexts.len(),
            "unreferenced feed context"
        );
        let mut last = None;
        for file in &self.files {
            let key = (&file.package_arch, &file.relative);
            ensure!(last.is_none_or(|prior| prior < key), "duplicate feed path");
            last = Some(key);
            file.path(arch)?;
        }
        Ok(())
    }

    pub(super) fn carry(
        &self,
        arch: &Arch,
        directory: &StagedSnapshot,
        previous: &SealedSnapshot,
    ) -> Result<()> {
        for file in &self.files {
            let path = file.path(arch)?;
            let linked = directory.link_snapshot(previous, &path, file.size)?;
            ensure!(
                hash_file(linked)? == file.sha256,
                "carried feed file changed"
            );
        }
        Ok(())
    }
}

impl FeedFile {
    pub(super) fn path(&self, arch: &Arch) -> Result<PublishedPath> {
        Ok(PublishedPath::yocto_feed(
            arch,
            &self.package_arch,
            &self.relative,
        )?)
    }
}

impl Prepared {
    pub(super) fn meta(&self, root: &Path) -> Result<()> {
        for (package_arch, packages) in &self.ipk {
            let dir = root.join(package_arch);
            ipk::write(
                &dir,
                packages
                    .iter()
                    .map(|(name, package)| (name.as_str(), package)),
            )?;
        }
        Ok(())
    }

    pub(super) async fn finish(
        self,
        mut feed: Feed,
        root: PathBuf,
        project: &ProjectName,
        key: &PolicyKey,
        signer: &SignClient,
        createrepo: &Path,
    ) -> Result<Feed> {
        let mut indexes = Vec::new();
        for (package_arch, packages) in &self.rpm {
            let dir = root.join(package_arch);
            for filename in packages {
                rpm::sign(
                    &dir.join(filename),
                    signer,
                    project,
                    &key.fingerprint,
                    key.id,
                )
                .await?;
            }
            metadata::rpm_feed(&dir, createrepo).await?;
            indexes.push((dir.join("repodata/repomd.xml"), true));
        }
        indexes.extend(
            self.ipk
                .keys()
                .map(|arch| (root.join(arch).join("Packages"), false)),
        );
        sign::feed(signer, project, key, indexes).await?;
        tokio::task::spawn_blocking(move || {
            // Only RPM payload bytes change; IPKs keep the staged digest.
            for file in &mut feed.files {
                if feed.format == Format::Rpm {
                    let path = root.join(&file.package_arch).join(&file.relative);
                    (file.size, file.sha256) = measure(&path)?;
                }
            }
            for package_arch in self.rpm.into_keys() {
                let dir = root.join(&package_arch);
                for entry in fs::read_dir(dir.join("repodata"))? {
                    let entry = entry?;
                    ensure!(entry.file_type()?.is_file(), "not a regular RPM index");
                    let name = entry
                        .file_name()
                        .into_string()
                        .ok()
                        .context("invalid RPM index")?;
                    let relative = format!("repodata/{name}");
                    feed.files.push(record(&dir, &package_arch, &relative)?);
                }
            }
            for package_arch in self.ipk.into_keys() {
                let dir = root.join(&package_arch);
                for name in ["Packages", "Packages.gz", "Packages.sig"] {
                    feed.files.push(record(&dir, &package_arch, name)?);
                }
            }
            feed.files.sort_unstable_by(|a, b| {
                (&a.package_arch, &a.relative).cmp(&(&b.package_arch, &b.relative))
            });
            Ok(feed)
        })
        .await?
    }
}

fn record(root: &Path, package_arch: &str, relative: &str) -> Result<FeedFile> {
    let (size, sha256) = measure(&root.join(relative))?;
    Ok(FeedFile {
        package_arch: package_arch.to_owned(),
        relative: relative.to_owned(),
        sha256,
        size,
    })
}

fn measure(path: &Path) -> Result<(u64, Sha256)> {
    let file = File::open(path)?;
    Ok((file.metadata()?.len(), hash_file(file)?))
}
