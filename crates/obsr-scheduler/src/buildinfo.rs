//! Scheduler-to-worker build information and pinned RPM build inputs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str;

use bstr::BString;
use obsr_buildrecipe::prjconf::BuildConfig;
use obsr_model::{
    types::{FileName, MultibuildName, Prpa, VRev},
    xml::{
        BuildInfo,
        buildinfo::{BuildDependency, BuildPath},
    },
};
use obsr_solv::{Pool, PreparedHashes};

use crate::sources::{Prepared, PreparedPackage, PreparedRecipe};

/// Render the RPM release using the selected project's template and build counter.
///
/// # Errors
///
/// Returns an error if the configured release template is not UTF-8.
pub fn release(config: &BuildConfig, vrev: &str, bcnt: u64) -> Result<String, String> {
    let template = config
        .release_templates
        .as_ref()
        .and_then(|templates| {
            templates
                .iter()
                .skip(1)
                .rev()
                .find_map(|value| value.as_slice().strip_prefix(b"spec:"))
        })
        .or_else(|| config.release.as_ref().map(|value| value.as_slice()));
    match template {
        Some(template) => Ok(str::from_utf8(template)
            .map_err(|error| format!("invalid release template: {error}"))?
            .replace("<CI_CNT>", vrev)
            .replace("<B_CNT>", &bcnt.to_string())),
        None => Ok(format!("{vrev}.{bcnt}")),
    }
}

pub(super) struct JobInfo<'a> {
    prepared: &'a Prepared,
    paths: Vec<BuildPath>,
}

impl<'a> JobInfo<'a> {
    pub fn new(prepared: &'a Prepared) -> Self {
        let paths = prepared
            .solv
            .iter()
            .map(|repo| {
                let mut path = BuildPath::default();
                path.project = Some(repo.target.project().to_string());
                path.repository = Some(repo.target.repository().to_string());
                path
            })
            .collect();
        Self { prepared, paths }
    }

    pub fn package(
        &self,
        name: &MultibuildName,
        package: &PreparedPackage,
        recipe: &PreparedRecipe,
        previous_subpacks: &[String],
        debuginfo: bool,
    ) -> Result<BuildInfo, String> {
        let target = &self.prepared.target;
        let config = &self.prepared.config;
        let source = package
            .srcmd5
            .as_ref()
            .ok_or_else(|| "missing source checksum".to_owned())?;
        let mut info = BuildInfo::default();
        info.project = Some(target.project().clone());
        info.repository = Some(target.repository().clone());
        info.package = Some(name.clone());
        info.arch = Some(target.arch().clone());
        info.srcmd5 = Some(source.clone());
        info.verifymd5 = Some(package.verifymd5.as_ref().unwrap_or(source).clone());
        if let Some(revision) = &package.revision {
            info.rev = Some(
                revision
                    .rev
                    .to_string()
                    .parse()
                    .map_err(|error| format!("invalid source revision: {error}"))?,
            );
            info.revtime = revision.time.unix_timestamp().try_into().ok();
        }
        let version = recipe
            .info
            .version
            .as_ref()
            .map(|v| str::from_utf8(v.as_slice()))
            .transpose()
            .map_err(|error| format!("invalid recipe version: {error}"))?
            .or_else(|| {
                package
                    .revision
                    .as_ref()
                    .and_then(|rev| rev.version.as_deref())
            })
            .ok_or_else(|| "missing recipe version".to_owned())?;
        let vrev = package.vrev.as_ref().map_or("0", VRev::as_str);
        info.versrel = Some(format!("{version}-{vrev}"));
        info.file = Some(recipe.file.to_string());
        info.debuginfo = debuginfo.then_some(true);
        info.nouseforbuild = recipe.info.no_use_for_build.then_some(true);
        info.constraintsmd5 = package.constraintsmd5.clone();
        info.project_constraints = text_list(&config.constraint)?;
        info.recipe_constraints = text_list(&recipe.info.build_constraints)?;
        info.subpackages = previous_subpacks.to_vec();
        info.paths.clone_from(&self.paths);
        Ok(info)
    }
}

fn text_list(values: &[BString]) -> Result<Vec<String>, String> {
    values
        .iter()
        .map(|value| {
            str::from_utf8(value.as_slice())
                .map(str::to_owned)
                .map_err(|error| format!("invalid build constraint: {error}"))
        })
        .collect()
}

#[derive(Default)]
pub(super) struct InstallLists {
    pub preinstall: Vec<BString>,
    pub vminstall: Vec<BString>,
    pub runscripts: Vec<BString>,
}

/// Catalog row IDs and RPM names keyed by the selected filenames in one repository.
pub(super) type IndexedBinaries = BTreeMap<FileName, (i64, String)>;

/// Reuse the selected binary's job fields across builds of different source packages.
pub(super) struct BinaryInputs<'a> {
    pool: &'a Pool,
    hashes: &'a PreparedHashes,
    local: &'a Prpa,
    producers: HashMap<&'a str, Option<&'a MultibuildName>>,
    repositories: HashMap<String, &'a Prpa>,
    resolved: HashMap<&'a str, BuildDependency>,
    pub(super) indexed_binaries: BTreeMap<&'a Prpa, IndexedBinaries>,
}

impl<'a> BinaryInputs<'a> {
    pub fn new(
        pool: &'a Pool,
        hashes: &'a PreparedHashes,
        local: &'a Prpa,
        producers: HashMap<&'a str, Option<&'a MultibuildName>>,
        repositories: impl IntoIterator<Item = &'a Prpa>,
    ) -> Self {
        Self {
            pool,
            hashes,
            local,
            producers,
            repositories: repositories
                .into_iter()
                .map(|target| (target.prp().to_string(), target))
                .collect(),
            resolved: HashMap::new(),
            indexed_binaries: BTreeMap::new(),
        }
    }

    pub fn dependencies(
        &mut self,
        installs: &InstallLists,
        tracked: &[BString],
        build: &[BString],
    ) -> Result<Vec<BuildDependency>, String> {
        let mut seen = HashSet::new();
        let preinstall = names(&installs.preinstall);
        let vminstall = names(&installs.vminstall);
        let runscripts = names(&installs.runscripts);
        let tracked_names = names(tracked);
        installs
            .preinstall
            .iter()
            .chain(&installs.vminstall)
            .chain(tracked)
            .chain(build)
            .filter(|name| seen.insert(name.as_slice()))
            .map(|name| {
                let key = str::from_utf8(name.as_slice())
                    .map_err(|error| format!("invalid build dependency name: {error}"))?;
                let mut dep = self.resolve(key)?.clone();
                dep.preinstall = preinstall.contains(name.as_slice()).then_some(true);
                dep.vminstall = vminstall.contains(name.as_slice()).then_some(true);
                dep.runscripts = runscripts.contains(name.as_slice()).then_some(true);
                dep.notmeta = (!tracked_names.contains(name.as_slice())).then_some(true);
                Ok(dep)
            })
            .collect()
    }

    fn resolve(&mut self, name: &str) -> Result<&BuildDependency, String> {
        let (name, id) = self
            .hashes
            .dep2pkg
            .get_key_value(name)
            .ok_or_else(|| format!("nothing provides {name}"))?;
        let entry = match self.resolved.entry(name.as_str()) {
            std::collections::hash_map::Entry::Occupied(found) => found.into_mut(),
            std::collections::hash_map::Entry::Vacant(slot) => {
                let package = self
                    .pool
                    .pkg(*id)
                    .ok_or_else(|| format!("unknown binary {name}"))?;
                let &target = self
                    .repositories
                    .get(package.repo_name())
                    .ok_or_else(|| format!("unknown repository for {name}"))?;
                let source = &self.hashes.dep2src[name];
                let binary = package.data();
                let index = binary
                    .id
                    .as_deref()
                    .and_then(|s| s.parse::<i64>().ok())
                    .zip(binary.path);
                let indexed = index.is_some();
                if let Some((id, path)) = index {
                    self.indexed_binaries.entry(target).or_default().insert(
                        path.try_into()
                            .map_err(|e| format!("invalid :full path: {e}"))?,
                        (id, binary.name.clone()),
                    );
                }

                let checksum = binary
                    .hdrmd5
                    .ok_or_else(|| format!("missing hdrmd5 for {name}"))?;
                let mut dep = BuildDependency::default();
                dep.name = Some(binary.name);
                dep.package = if target != self.local {
                    // A remote RPM source need not be a valid OBS package.
                    // Its pinned header, not a local success meta, is used.
                    source.parse().ok()
                } else if indexed {
                    // A catalogued local binary's source name is not its ownership.
                    // An upload has no package to resolve, even if its source name is valid.
                    None
                } else if let Some(Some(producer)) = self.producers.get(source.as_str()) {
                    Some((*producer).clone())
                } else {
                    Some(
                        source
                            .parse()
                            .map_err(|error| format!("source for {name}: {error}"))?,
                    )
                };
                dep.project = Some(target.project().clone());
                dep.repository = Some(target.repository().clone());
                dep.repoarch = Some(target.arch().clone());
                dep.arch = Some(
                    binary
                        .arch
                        .try_into()
                        .map_err(|error| format!("architecture for {name}: {error}"))?,
                );
                dep.hdrmd5 = Some(
                    checksum
                        .try_into()
                        .map_err(|error| format!("hdrmd5 for {name}: {error}"))?,
                );
                dep.epoch = binary.epoch;
                dep.version = Some(binary.version);
                dep.release = binary.release;
                slot.insert(dep)
            }
        };
        Ok(entry)
    }
}

fn names(values: &[BString]) -> HashSet<&[u8]> {
    values.iter().map(|value| value.as_slice()).collect()
}

#[cfg(test)]
mod tests {
    use obsr_buildrecipe::prjconf::read_config;
    use obsr_solv::{BinaryInfo, RepoOrder};

    use super::*;

    #[test]
    fn spec_release_override_retains_dotted_checkin_counter() {
        let config = read_config(
            b"x86_64",
            b"Type: spec\nRelease: fallback dsc:deb spec:<CI_CNT>.obs.<B_CNT>",
        );
        assert_eq!(release(&config, "7.3", 12).as_deref(), Ok("7.3.obs.12"));
    }

    #[test]
    fn remote_rpm_source_outside_obs_namespace_still_pins_binary() {
        let mut pool = Pool::new();
        let local: Prpa = "Build/standard/x86_64".parse().expect("local");
        let remote: Prpa = "Base/standard/x86_64".parse().expect("remote");
        let binary = BinaryInfo {
            name: "libtool".into(),
            arch: "noarch".into(),
            version: "1".into(),
            hdrmd5: Some("123456789abcdef0123456789abcdef0".into()),
            source: Some("s".repeat(201)),
            ..BinaryInfo::default()
        };
        pool.repo_from_data("Base/standard", &[binary])
            .expect("repository");
        pool.create_whatprovides(RepoOrder::Ordered).expect("index");
        let hashes = pool.prepare_hashes("Build/standard", &Default::default());
        let mut binaries = BinaryInputs::new(&pool, &hashes, &local, HashMap::new(), [&remote]);
        let dep = binaries.resolve("libtool").expect("remote binary");
        assert_eq!(dep.package, None);
        assert_eq!(dep.project.as_ref(), Some(remote.project()));
        assert_eq!(
            dep.hdrmd5.as_ref().map(obsr_model::types::Md5::as_str),
            Some("123456789abcdef0123456789abcdef0")
        );
    }

    #[test]
    fn catalogued_local_rpm_does_not_require_an_obs_source_package_name() {
        let mut pool = Pool::new();
        let local: Prpa = "Build/standard/x86_64".parse().expect("local target");
        pool.repo_from_data(
            "Build/standard",
            &[BinaryInfo {
                name: "libtool".into(),
                arch: "noarch".into(),
                version: "1".into(),
                source: Some("s".repeat(201)),
                hdrmd5: Some("123456789abcdef0123456789abcdef0".into()),
                path: Some("libtool.rpm".into()),
                id: Some("1".into()),
                ..BinaryInfo::default()
            }],
        )
        .expect("repository");
        pool.create_whatprovides(RepoOrder::Ordered).expect("index");
        let hashes = pool.prepare_hashes("Build/standard", &Default::default());
        let mut binaries = BinaryInputs::new(&pool, &hashes, &local, HashMap::new(), [&local]);
        let dep = binaries.resolve("libtool").expect("local binary");
        assert_eq!(dep.package, None);
        assert_eq!(
            dep.hdrmd5.as_ref().map(obsr_model::types::Md5::as_str),
            Some("123456789abcdef0123456789abcdef0")
        );
    }

    #[test]
    fn pins_selected_binary_and_merges_install_flags_without_duplicate_entries() {
        let mut pool = Pool::new();
        let target: Prpa = "Build/standard/x86_64".parse().expect("target name");
        let chosen = BinaryInfo {
            name: "bootstrap".into(),
            arch: "noarch".into(),
            version: "11".into(),
            epoch: Some("2".into()),
            release: Some("4".into()),
            hdrmd5: Some("11111111111111111111111111111111".into()),
            source: Some("toolchain".into()),
            ..BinaryInfo::default()
        };
        pool.repo_from_data("Build/standard", &[chosen])
            .expect("RPM repository");
        pool.create_whatprovides(RepoOrder::Ordered)
            .expect("provider index");
        let hashes = pool.prepare_hashes("Build/standard", &Default::default());
        let package: MultibuildName = "obs-toolchain".parse().expect("OBS package name");
        let mut binaries = BinaryInputs::new(
            &pool,
            &hashes,
            &target,
            HashMap::from([("toolchain", Some(&package))]),
            [&target],
        );
        let installs = InstallLists {
            preinstall: vec!["bootstrap".into()],
            vminstall: vec!["bootstrap".into()],
            runscripts: vec!["bootstrap".into()],
        };
        let deps = binaries
            .dependencies(&installs, &["bootstrap".into()], &["bootstrap".into()])
            .expect("pinned build dependency");
        let [dep] = deps.as_slice() else {
            panic!("expected a single input, got {deps:?}")
        };
        assert_eq!(dep.preinstall, Some(true));
        assert_eq!(dep.vminstall, Some(true));
        assert_eq!(dep.runscripts, Some(true));
        assert_eq!(dep.notmeta, None);
        assert_eq!(
            dep.hdrmd5.as_ref().map(obsr_model::types::Md5::as_str),
            Some("11111111111111111111111111111111")
        );
        assert_eq!(dep.package.as_ref(), Some(&package));
        assert_eq!(dep.repoarch.as_ref(), Some(target.arch()));
        assert_eq!(dep.epoch.as_deref(), Some("2"));
        assert_eq!(dep.version.as_deref(), Some("11"));
        assert_eq!(dep.release.as_deref(), Some("4"));
    }
}
