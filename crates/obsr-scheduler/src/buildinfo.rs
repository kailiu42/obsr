//! Scheduler-to-worker build information and pinned binary inputs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str;

use anyhow::Result;
use bstr::BString;
use obsr_buildrecipe::{prjconf::BuildConfig, recipe::RecipeType};
use obsr_db::build::{Target, history::next_bcnt};
use obsr_model::{
    types::{FileName, MultibuildName, Prpa, VRev},
    xml::{
        BuildInfo,
        buildinfo::{BuildDependency, BuildPath},
    },
};
use obsr_solv::{Pool, PreparedHashes};
use sqlx::PgConnection;

use crate::sources::{Prepared, PreparedPackage, PreparedRecipe, recipe_format};

// Repository snapshots use `project/repository`; the uploaded intrepo has no OBS location.
pub(super) const LOCAL_DEPS_REPO: &str = "";

/// Render the release using the last matching recipe template and build counter.
///
/// # Errors
///
/// Returns an error if the configured release template is not UTF-8.
pub fn release(
    config: &BuildConfig,
    kind: RecipeType,
    vrev: &str,
    bcnt: u64,
) -> Result<String, String> {
    let template = recipe_format(kind)
        .zip(config.release_templates.as_deref())
        .and_then(|(format, templates)| {
            templates.iter().skip(1).rev().find_map(|value| {
                value
                    .as_slice()
                    .strip_prefix(format.recipe().as_bytes())?
                    .strip_prefix(b":")
            })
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
        Self {
            prepared,
            paths: Self::paths(prepared),
        }
    }

    pub fn paths(prepared: &Prepared) -> Vec<BuildPath> {
        prepared
            .solv
            .iter()
            .map(|repo| {
                let mut path = BuildPath::default();
                path.project = Some(repo.target.project().to_string());
                path.repository = Some(repo.target.repository().to_string());
                path
            })
            .collect()
    }

    fn target_base(target: &Prpa, name: Option<&MultibuildName>) -> BuildInfo {
        let mut info = BuildInfo::default();
        info.project = Some(target.project().clone());
        info.repository = Some(target.repository().clone());
        info.package = name.cloned();
        info.arch = Some(target.arch().clone());
        info
    }

    pub(crate) fn target_error(
        target: &Prpa,
        name: Option<&MultibuildName>,
        error: String,
    ) -> BuildInfo {
        let mut info = Self::target_base(target, name);
        info.error = Some(error);
        info
    }

    pub fn source_base(
        target: &Prpa,
        name: Option<&MultibuildName>,
        package: &PreparedPackage,
    ) -> BuildInfo {
        let mut info = Self::target_base(target, name);
        info.srcmd5.clone_from(&package.srcmd5);
        info.verifymd5 = package
            .verifymd5
            .as_ref()
            .or(package.srcmd5.as_ref())
            .cloned();
        if let Some(revision) = &package.revision {
            info.rev = Some(
                revision
                    .rev
                    .to_string()
                    .try_into()
                    .expect("a stored numeric revision is a valid revision selector"),
            );
            info.revtime = revision.time.unix_timestamp().try_into().ok();
        }
        info.file = package
            .recipe
            .as_ref()
            .map(|recipe| &recipe.file)
            .or(package.selected_file.as_ref())
            .map(ToString::to_string);
        info
    }

    pub fn package(
        &self,
        name: &MultibuildName,
        package: &PreparedPackage,
        recipe: &PreparedRecipe,
        previous_subpacks: &[String],
        debuginfo: bool,
    ) -> Result<BuildInfo, String> {
        let mut info = Self::source_base(&self.prepared.target, Some(name), package);
        Self::set_versrel(&mut info, package, recipe)?;
        Self::set_recipe_fields(
            &mut info,
            &self.prepared.config,
            package,
            recipe,
            BuildInfoView::Scheduled,
        )?;
        info.debuginfo = debuginfo.then_some(true);
        info.subpackages = previous_subpacks.to_vec();
        info.paths.clone_from(&self.paths);
        Ok(info)
    }

    pub fn set_versrel(
        info: &mut BuildInfo,
        package: &PreparedPackage,
        recipe: &PreparedRecipe,
    ) -> Result<(), String> {
        if info.srcmd5.is_none() {
            return Err("missing source checksum".to_owned());
        }
        let version = recipe
            .info
            .version
            .as_ref()
            .map(|v| str::from_utf8(v.as_slice()))
            .transpose()
            .map_err(|error| format!("invalid recipe version: {error}"))?
            // A control file normally has no Version. Its check-in revision still
            // identifies the counter stream (bs_srcserver:getprojpack).
            .or_else(|| is_debian_control(recipe).then_some("unknown"))
            .or_else(|| {
                package
                    .revision
                    .as_ref()
                    .and_then(|rev| rev.version.as_deref())
            })
            .ok_or_else(|| "missing recipe version".to_owned())?;
        info.versrel = Some(format!("{version}-{}", version_revision(package)));
        Ok(())
    }

    pub fn set_recipe_fields(
        info: &mut BuildInfo,
        config: &BuildConfig,
        package: &PreparedPackage,
        recipe: &PreparedRecipe,
        view: BuildInfoView,
    ) -> Result<(), String> {
        if matches!(view, BuildInfoView::Scheduled) {
            info.nouseforbuild = recipe.info.no_use_for_build.then_some(true);
        }
        if view.has_job_fields() {
            info.constraintsmd5.clone_from(&package.constraintsmd5);
            info.project_constraints = text_list(&config.constraint)?;
        } else {
            // Report invalid project constraints consistently without copying hidden fields.
            config
                .constraint
                .iter()
                .try_for_each(|value| constraint_text(value).map(|_| ()))?;
        }
        info.recipe_constraints = text_list(&recipe.info.build_constraints)?;
        Ok(())
    }
}

fn is_debian_control(recipe: &PreparedRecipe) -> bool {
    let filename = recipe.file.as_str();
    let logical_name = filename
        .strip_prefix("_service:")
        .and_then(|rest| rest.rsplit_once(':'))
        .map_or(filename, |(_, name)| name);
    recipe.kind == RecipeType::Dsc && logical_name == "debian.control"
}

pub(super) fn version_revision(package: &PreparedPackage) -> &str {
    package.vrev.as_ref().map_or("0", VRev::as_str)
}

/// Add the next read-only build counter for a GET with a stored source version.
pub(crate) async fn add_build_counter(
    conn: &mut PgConnection,
    target: &Target,
    prepared: &Prepared,
    name: &MultibuildName,
    info: &mut BuildInfo,
) -> Result<()> {
    let Some(versrel) = &info.versrel else {
        return Ok(());
    };
    let count = u64::try_from(next_bcnt(conn, target, name, versrel).await?)?;
    info.bcnt = Some(count);
    let package = &prepared.packages[name];
    let recipe = package
        .recipe
        .as_ref()
        .expect("GET versrel is computed from a parsed recipe");
    match release(
        &prepared.config,
        recipe.kind,
        version_revision(package),
        count,
    ) {
        Ok(value) => info.release = Some(value),
        Err(error) => {
            info.error.get_or_insert(error);
        }
    }
    Ok(())
}

/// Strip worker fields and mirror BSRepServer/BuildInfo.pm:212,221-223.
/// GET keeps the filename and repository subpackages from BuildJob.pm:955,961.
/// POST prefers parsed subpackages, even when resolution failed. Arch, Debian, and APK
/// uploads without a parsed list keep the repository subpackages from the solve.
pub(crate) fn fixup(info: &mut BuildInfo, uploaded: Option<&PreparedRecipe>) {
    info.job = None;
    info.needed = None;
    info.constraintsmd5 = None;
    info.project_constraints.clear();
    info.nounchanged = None;
    info.revtime = None;
    info.reason = None;
    info.nodbgpkgs = None;
    info.nosrcpkgs = None;
    info.config = None;
    info.specfile.clone_from(&info.file);
    if let Some(recipe) = uploaded
        && (!matches!(
            recipe.kind,
            RecipeType::Arch | RecipeType::Dsc | RecipeType::Apk
        ) || !recipe.info.subpacks.is_empty())
    {
        info.subpackages = recipe
            .info
            .subpacks
            .iter()
            .map(|name| String::from_utf8_lossy(name.as_slice()).into_owned())
            .collect();
    }
    info.subpackages.sort_unstable();
    info.debuginfo.get_or_insert(false);
    for dep in &mut info.build_dependencies {
        dep.package = None;
        dep.repoarch = None;
        dep.binary = None;
        dep.annotation = None;
    }
}

fn text_list(values: &[BString]) -> Result<Vec<String>, String> {
    values
        .iter()
        .map(|value| constraint_text(value).map(str::to_owned))
        .collect()
}

fn constraint_text(value: &BString) -> Result<&str, String> {
    str::from_utf8(value.as_slice()).map_err(|error| format!("invalid build constraint: {error}"))
}

#[derive(Default)]
pub(super) struct InstallLists {
    pub preinstall: Vec<BString>,
    pub vminstall: Vec<BString>,
    pub runscripts: Vec<BString>,
    pub system: Vec<BString>,
}

/// Catalog row IDs and binary names keyed by the selected filenames in one repository.
pub(super) type IndexedBinaries = BTreeMap<FileName, (i64, String)>;

#[derive(Clone, Copy)]
pub(super) enum BuildInfoView {
    Scheduled,
    Internal,
    Public,
}

impl BuildInfoView {
    fn has_job_fields(self) -> bool {
        !matches!(self, Self::Public)
    }
}

/// Reuse the selected binary's job fields across builds of different source packages.
pub(super) struct BinaryInputs<'a> {
    pool: &'a Pool,
    hashes: &'a PreparedHashes,
    local: &'a Prpa,
    producers: HashMap<&'a str, Option<&'a MultibuildName>>,
    repositories: HashMap<String, &'a Prpa>,
    resolved: HashMap<&'a str, BuildDependency>,
    view: BuildInfoView,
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
            view: BuildInfoView::Scheduled,
            indexed_binaries: BTreeMap::new(),
        }
    }

    pub fn with_view(mut self, view: BuildInfoView) -> Self {
        self.view = view;
        self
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
        let system = (!installs.system.is_empty()).then(|| (names(build), names(&installs.system)));
        installs
            .preinstall
            .iter()
            .chain(&installs.vminstall)
            .chain(tracked)
            .chain(build)
            .chain(&installs.system)
            .filter(|name| seen.insert(name.as_slice()))
            .map(|name| {
                let key = str::from_utf8(name.as_slice())
                    .map_err(|error| format!("invalid build dependency name: {error}"))?;
                let mut dep = self.resolve(key)?.clone();
                dep.preinstall = preinstall.contains(name.as_slice()).then_some(true);
                dep.vminstall = vminstall.contains(name.as_slice()).then_some(true);
                dep.runscripts = runscripts.contains(name.as_slice()).then_some(true);
                dep.notmeta = (!tracked_names.contains(name.as_slice())).then_some(true);
                if let Some((build_names, system_names)) = &system {
                    let in_system = system_names.contains(name.as_slice());
                    let in_build = build_names.contains(name.as_slice());
                    dep.installonly = (in_system && !in_build).then_some(true);
                    dep.noinstall = (in_build
                        && !in_system
                        && dep.preinstall.is_none()
                        && dep.vminstall.is_none())
                    .then_some(true);
                }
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
                let binary = package.data();
                let mut dep = BuildDependency::default();
                dep.name = Some(binary.name);
                dep.arch = Some(
                    binary
                        .arch
                        .try_into()
                        .map_err(|error| format!("architecture for {name}: {error}"))?,
                );
                dep.epoch = binary.epoch.filter(|epoch| epoch != "0");
                dep.version = Some(binary.version);
                dep.release = binary.release;
                if package.repo_name() == LOCAL_DEPS_REPO {
                    return Ok(slot.insert(dep));
                }
                let &target = self
                    .repositories
                    .get(package.repo_name())
                    .ok_or_else(|| format!("unknown repository for {name}"))?;
                if self.view.has_job_fields() {
                    let source = &self.hashes.dep2src[name];
                    let index = binary
                        .id
                        .as_deref()
                        .and_then(|s| s.parse::<i64>().ok())
                        .zip(binary.path);
                    let indexed = index.is_some();
                    if matches!(self.view, BuildInfoView::Scheduled)
                        && let Some((id, path)) = index
                    {
                        self.indexed_binaries.entry(target).or_default().insert(
                            path.try_into()
                                .map_err(|e| format!("invalid :full path: {e}"))?,
                            (id, name.clone()),
                        );
                    }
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
                    dep.repoarch = Some(target.arch().clone());
                }

                let checksum = binary
                    .hdrmd5
                    .ok_or_else(|| format!("missing hdrmd5 for {name}"))?;
                dep.project = Some(target.project().clone());
                dep.repository = Some(target.repository().clone());
                dep.hdrmd5 = Some(
                    checksum
                        .try_into()
                        .map_err(|error| format!("hdrmd5 for {name}: {error}"))?,
                );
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
    use std::sync::Arc;

    use obsr_buildrecipe::{prjconf::read_config, recipe::RecipeInfo};
    use obsr_solv::{BinaryInfo, RepoOrder};

    use super::*;

    #[test]
    fn release_uses_last_exact_recipe_override_and_retains_dotted_checkin_counter() {
        let config = read_config(
            b"x86_64",
            b"Type: spec\nRelease: fallback dsc:old arch:<CI_CNT>-<B_CNT> dsc:<CI_CNT>+<B_CNT> \
              spec:<CI_CNT>.obs.<B_CNT> apk:<CI_CNT>.r<B_CNT> dsc-extra:wrong",
        );
        for (recipe, expected) in [
            (RecipeType::Spec, "7.3.obs.12"),
            (RecipeType::Dsc, "7.3+12"),
            (RecipeType::Arch, "7.3-12"),
            (RecipeType::Apk, "7.3.r12"),
        ] {
            assert_eq!(release(&config, recipe, "7.3", 12).as_deref(), Ok(expected));
        }
        let config = read_config(b"x86_64", b"Type: dsc\nRelease: global spec:rpm");
        assert_eq!(
            release(&config, RecipeType::Dsc, "7.3", 12).as_deref(),
            Ok("global")
        );
    }

    #[test]
    fn public_upload_replaces_repository_subpackages_without_a_filename() {
        let mut parsed = RecipeInfo::default();
        parsed.subpacks = vec!["current-z".into(), "current-a".into()];
        let recipe = PreparedRecipe {
            file: "pkg.spec".parse().expect("recipe filename"),
            kind: RecipeType::Spec,
            info: Arc::new(parsed),
        };
        let mut info = BuildInfo::default();
        info.subpackages.push("previous".into());

        fixup(&mut info, Some(&recipe));

        assert_eq!(info.subpackages, ["current-a", "current-z"]);
        assert!(info.file.is_none() && info.specfile.is_none());
    }

    #[test]
    fn public_get_keeps_repository_subpackages_without_worker_fields() {
        let mut info = BuildInfo::default();
        info.file = Some("pkg.spec".into());
        info.job = Some("old-job".into());
        info.needed = Some(1);
        info.revtime = Some(2);
        info.reason = Some("new source".into());
        info.config = Some("Type: spec".into());
        info.project_constraints.push("hardware:cpu".into());
        info.recipe_constraints.push("hardware:disk".into());
        info.versrel = Some("1-2".into());
        info.bcnt = Some(3);
        info.release = Some("2.3".into());
        info.subpackages = vec!["previous-z".into(), "previous-a".into()];
        let mut dep = BuildDependency::default();
        dep.name = Some("gcc".into());
        dep.package = Some("toolchain".parse().expect("OBS package"));
        dep.repoarch = Some("x86_64".parse().expect("repository architecture"));
        dep.hdrmd5 = Some(
            "11111111111111111111111111111111"
                .parse()
                .expect("checksum"),
        );
        dep.notmeta = Some(true);
        info.build_dependencies.push(dep);

        fixup(&mut info, None);

        assert_eq!(info.subpackages, ["previous-a", "previous-z"]);
        assert_eq!(info.specfile.as_deref(), Some("pkg.spec"));
        assert_eq!(info.debuginfo, Some(false));
        assert_eq!(info.versrel.as_deref(), Some("1-2"));
        assert_eq!(info.bcnt, Some(3));
        assert_eq!(info.release.as_deref(), Some("2.3"));
        assert_eq!(info.recipe_constraints, ["hardware:disk"]);
        assert!(info.project_constraints.is_empty());
        assert!(info.job.is_none() && info.needed.is_none() && info.revtime.is_none());
        assert!(info.reason.is_none() && info.config.is_none());
        let dep = &info.build_dependencies[0];
        assert_eq!(dep.notmeta, Some(true));
        assert!(dep.package.is_none() && dep.repoarch.is_none());
        assert_eq!(
            dep.hdrmd5.as_ref().map(obsr_model::types::Md5::as_str),
            Some("11111111111111111111111111111111")
        );
    }

    #[test]
    fn local_upload_overrides_remote_binary_without_pinning_coordinates() {
        let mut pool = Pool::new();
        let target: Prpa = "Build/standard/x86_64".parse().expect("target");
        let uploaded = BinaryInfo {
            name: "bootstrap".into(),
            arch: "noarch".into(),
            version: "1".into(),
            ..BinaryInfo::default()
        };
        let remote = BinaryInfo {
            version: "11".into(),
            hdrmd5: Some("11111111111111111111111111111111".into()),
            ..uploaded.clone()
        };
        pool.repo_from_data(LOCAL_DEPS_REPO, &[uploaded])
            .expect("local repository");
        pool.repo_from_data("Build/standard", &[remote])
            .expect("remote repository");
        pool.create_whatprovides(RepoOrder::Ordered)
            .expect("provider index");
        let hashes = pool.prepare_hashes("Build/standard", &Default::default());
        let mut binaries = BinaryInputs::new(&pool, &hashes, &target, HashMap::new(), [&target]);
        let dep = binaries.resolve("bootstrap").expect("local dependency");
        assert_eq!(dep.version.as_deref(), Some("1"));
        assert_eq!(
            dep.arch.as_ref().map(obsr_model::types::Arch::as_str),
            Some("noarch")
        );
        assert!(dep.project.is_none() && dep.repository.is_none());
        assert!(dep.package.is_none() && dep.repoarch.is_none() && dep.hdrmd5.is_none());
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
            system: Vec::new(),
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
