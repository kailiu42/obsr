//! The OBS commit-file-list handshake and local commit transaction.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use md5::{Digest, Md5};
use obsr_model::service::ServiceSelection;
use obsr_model::types::{FileName, PackageName};
use obsr_model::xml::directory::{
    DirectoryEntry, DirectoryItem, DirectoryRevision, DirectorySource, LinkInfo, ServiceInfo,
};
use obsr_model::xml::{self, Directory};
use reqwest::{Method, StatusCode};
use sha2::Sha256;
use tokio::sync::Notify;

use super::{
    FileState, PackageWc, ProjectWc, WcError, files_xml, service, state::PackageState, update,
};
use crate::api::{ApiError, QueryValue, RequestBody};
use crate::config::GeneralOptions;
use crate::remote::Remote;
use crate::store::{Metadata, ProjectPackages, Store};

/// Commit selection and request metadata. An empty file selection means all files.
#[derive(Debug, Clone, Copy, Default)]
pub struct CommitOptions<'a> {
    /// Restrict the commit to these filenames while keeping other tracked files in the manifest.
    pub files: &'a [&'a str],
    /// Message sent as the revision comment.
    pub message: &'a str,
    /// Informational login included in the commit query, if known.
    pub user: Option<&'a str>,
    /// Allow an empty commit or force deletion of a tracked package.
    pub force: bool,
    /// Skip local precommit services without suppressing server-side execution.
    pub skip_local_services: bool,
    /// Path prefix used in progress messages.
    pub display_path: Option<&'a Path>,
    /// Signal coordination shared with the command runner, if any.
    pub critical: Option<&'a CommitCritical>,
    /// How long to wait for server-side source services after committing.
    pub service_poll: ServicePoll,
}

/// Polling policy for server-side source services after a commit.
#[derive(Debug, Clone, Copy)]
pub struct ServicePoll {
    /// Delay before each status request.
    pub interval: Duration,
    /// Maximum number of status requests while the service is running.
    pub attempts: usize,
}

impl Default for ServicePoll {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(2),
            attempts: 300,
        }
    }
}

/// Allows cancellation to wait until an accepted revision has reached its working copy.
#[derive(Debug, Default)]
pub struct CommitCritical {
    active: AtomicBool,
    finished: Notify,
}

impl CommitCritical {
    /// Waits for the current accepted commit to finish changing local metadata.
    pub async fn wait_for_safe_stop(&self) {
        while self.active.load(Ordering::Acquire) {
            self.finished.notified().await;
        }
    }

    fn enter(&self) -> CriticalGuard<'_> {
        self.active.store(true, Ordering::Release);
        CriticalGuard(self)
    }
}

struct CriticalGuard<'a>(&'a CommitCritical);

impl Drop for CriticalGuard<'_> {
    fn drop(&mut self) {
        self.0.active.store(false, Ordering::Release);
        self.0.finished.notify_one();
    }
}

/// Whether a new revision was accepted or the package could not be committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitOutcome {
    /// The server confirmed a new revision and local metadata was updated.
    Committed,
    /// There was nothing to commit, or a local condition prevented committing.
    Skipped,
}

impl PackageWc {
    /// Commits the selected files, leaving unselected changes in the working copy.
    ///
    /// # Errors
    ///
    /// Returns an error for an outdated checkout, failed protocol exchange, or failed write.
    pub async fn commit(
        &self,
        remote: &Remote<'_>,
        options: CommitOptions<'_>,
        general: &GeneralOptions,
        mut output: impl FnMut(&str),
    ) -> Result<CommitOutcome, WcError> {
        let names = Source::from_store(&self.store)?;
        let listing = self.store.files()?;
        let mut link = Link::new(&self.store, &listing, general)?;
        let upstream = link
            .latest(remote, &names, &self.store, &listing, &mut output)
            .await?;
        if listing.rev != upstream {
            return Err(WcError::Invalid(format!(
                "Working copy '{}' is out of date (rev {} vs rev {}).\n\
                 Looks as if you need to update it first.",
                self.store.root().display(),
                revision_text(listing.rev.as_ref()),
                revision_text(upstream.as_ref()),
            )));
        }
        if general.local_service_run && !options.skip_local_services {
            service::run_local(remote, self, ServiceSelection::PreCommit, None, &mut output)
                .await
                .map_err(|error| match error {
                    WcError::ServiceExit(code) => {
                        WcError::Invalid(format!("A service failed with error: {code}"))
                    }
                    error => error,
                })?;
        }
        if names.package != "_project"
            && let Some(Metadata::Package(meta)) = self.store.metadata()?
            && let Some(project) = meta.project
            && project.as_str() != names.project
        {
            return Err(WcError::Invalid(format!(
                "Branching {} before committing a link to a different project is not supported yet",
                names.package,
            )));
        }

        let display = options.display_path.unwrap_or_else(|| self.store.root());
        let state = PackageState::load(&self.store)?;
        let Some(mut changes) = Changes::collect(self, &state, options, general, &mut output)?
        else {
            return Ok(CommitOutcome::Skipped);
        };
        if !options.force
            && changes.changed.is_empty()
            && changes.deleted.is_empty()
            && !link.repair
            && link.pulled.is_none()
        {
            output(&format!("nothing to do for package {}\n", names.package));
            return Ok(CommitOutcome::Skipped);
        }

        let stage = Stage::new(&self.store)?;
        changes.stage_changed(&self.store, &stage)?;
        let mut body = changes.body();
        output("Transmitting file data ");
        let mut response = names
            .send_filelist(remote, &link, options, &body, true)
            .await?;
        if response.directory.error.is_some() {
            let mut hashed = false;
            for entry in entries(&response.directory).filter(|entry| entry.hash.is_some()) {
                let name = entry_name(entry)?;
                let Some(change) = changes.entries.get_mut(name) else {
                    return Err(WcError::Invalid(format!(
                        "server requested a checksum for unlisted file '{name}'"
                    )));
                };
                let Some(path) = change
                    .source
                    .path_for_hash(&self.store, &stage, name, &link)?
                else {
                    output(&format!(
                        "There is no sha256 sum for file {name}.\n\
                         This could be due to an outdated working copy.\n\
                         Please update your working copy with osc update and\n\
                         commit again afterwards.\n"
                    ));
                    return Ok(CommitOutcome::Skipped);
                };
                change.hash = Some(digest::<Sha256>(&path)?);
                hashed = true;
            }
            if hashed {
                body = changes.body();
                response = names
                    .send_filelist(remote, &link, options, &body, false)
                    .await?;
            }
        }

        let mut missing = response.missing()?;
        for _ in 0..3 {
            if missing.is_empty() {
                break;
            }
            for name in missing {
                let entry = changes.entries.get(name).ok_or_else(|| {
                    WcError::Invalid(format!("server requested unlisted file '{name}'"))
                })?;
                let path = stage.path(name);
                if !path.try_exists()?
                    && stage.copy(name, &self.store.sources_get_path(name)?)? != entry.md5
                {
                    return Err(WcError::Invalid(format!(
                        "cached file '{name}' does not match the commit checksum"
                    )));
                }
                output(".");
                remote
                    .send(
                        Method::PUT,
                        &names.file(name),
                        &[("rev", QueryValue::Text("repository"))],
                        RequestBody::File(path),
                    )
                    .await?;
            }
            response = names
                .send_filelist(remote, &link, options, &body, false)
                .await?;
            missing = response.missing()?;
        }
        if response.directory.error.is_some() {
            return Err(WcError::Invalid(format!(
                "server does not accept filelist:\n{}\nmissing:\n{}",
                String::from_utf8_lossy(&body),
                String::from_utf8_lossy(&response.raw),
            )));
        }

        let critical = options.critical.map(CommitCritical::enter);
        let committed_revision = revision_text(response.directory.rev.as_ref()).to_owned();
        let mut unexpanded_receipt = None;
        if link.expanded {
            let revision = link_info(&response.directory)
                .and_then(|info| info.xsrcmd5.as_ref())
                .ok_or_else(|| {
                    WcError::Invalid(format!(
                        "linkinfo has no xsrcmd5 attr:\n{}",
                        String::from_utf8_lossy(&response.raw),
                    ))
                })?;
            let expanded = names
                .files(remote, revision.as_str(), None, false, &link)
                .await?;
            let original = std::mem::replace(&mut response, expanded);
            if service_info(&original.directory).is_some() {
                unexpanded_receipt = Some(original.directory);
            }
            if let Some(error) = &response.directory.error {
                return Err(WcError::Invalid(format!(
                    "could not load committed files: {error}"
                )));
            }
        }
        // No await from the final response through updating the pristine cache and metadata.
        changes.finish(self, &stage, &state, &response, &link, general)?;
        self.store.write_file("_pulled", None)?;
        self.store.write_file("_linkrepair", None)?;
        drop(stage);
        drop(critical);
        output(&format!("\nCommitted revision {committed_revision}.\n"));
        if link.repair {
            output("The source link has been repaired. This directory can now be removed.\n");
        }

        let receipt = unexpanded_receipt.unwrap_or(response.directory);
        if service_info(&receipt).is_some() {
            let Some(terminal) = names
                .poll_services(remote, receipt, options.service_poll, &mut output)
                .await?
            else {
                return Ok(CommitOutcome::Committed);
            };
            if let Some(info) = service_info(&terminal)
                && info.code.as_deref() == Some("failed")
            {
                let reason = info.error.as_deref().or(info.error_attribute.as_deref());
                output("Warning: server-side source services failed");
                if let Some(reason) = reason {
                    output(&format!(": {reason}"));
                }
                output("\n");
            }
            let revision = if link.expanded {
                match expanded_revision(&names, terminal)? {
                    Some(revision) => Some(revision),
                    None => self.store.files()?.rev,
                }
            } else {
                terminal.rev
            };
            let options = update::UpdateOptions {
                revision: revision
                    .as_ref()
                    .map(|rev| revision_text(Some(rev)).to_owned()),
                ..update::UpdateOptions::default()
            };
            let refreshed = PackageWc::open(self.store.root())?;
            update::update_package(remote, &refreshed, display, &options, general, output).await?;
        } else if names.package != "_project" && !self.store.exists("_meta")? {
            let raw = remote
                .send(Method::GET, &names.file("_meta"), &[], RequestBody::Empty)
                .await?
                .bytes()
                .await
                .map_err(ApiError::from)?;
            self.store.set_metadata_raw(Some(&raw))?;
        }
        Ok(CommitOutcome::Committed)
    }
}

/// Project package tracking and server availability for a multi-package commit.
#[derive(Debug)]
pub struct ProjectCommit<'a> {
    wc: &'a ProjectWc,
    packages: ProjectPackages,
    available: HashSet<String>,
}

impl<'a> ProjectCommit<'a> {
    /// Loads local package tracking and the project's remote package names.
    ///
    /// # Errors
    ///
    /// Returns an error if the project state or server response is invalid.
    pub async fn open(wc: &'a ProjectWc, remote: &Remote<'_>) -> Result<Self, WcError> {
        let packages = wc.tracked_packages()?;
        let project = wc
            .store
            .project()?
            .ok_or_else(|| WcError::Invalid("missing _project".into()))?;
        let reply = Reply::receive(
            remote,
            Method::GET,
            &["source", &project],
            &[],
            RequestBody::Empty,
        )
        .await?;
        let available = entries(&reply.directory)
            .map(|entry| {
                let name = entry.name.as_deref().ok_or_else(|| {
                    WcError::Invalid("missing 'name' attribute in project package list".into())
                })?;
                PackageName::try_from(name)
                    .map(Into::into)
                    .map_err(|error| WcError::Invalid(error.to_string()))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            wc,
            packages,
            available,
        })
    }

    /// Returns tracked names and states in working-copy order.
    pub fn tracked(&self) -> impl Iterator<Item = (&str, &str)> {
        self.packages
            .packages
            .iter()
            .map(|package| (package.name.as_str(), package.state.as_str()))
    }

    /// Writes the current project package tracker, including after a failed package commit.
    ///
    /// # Errors
    ///
    /// Returns an error if the project metadata cannot be written.
    pub fn save(&self) -> Result<(), WcError> {
        files_xml::set_packages(&self.wc.store, &self.packages)
    }

    /// Commits, creates, or deletes a package selected via its enclosing project.
    ///
    /// `remote` addresses the package checkout's API, or the project's API for a deletion.
    ///
    /// # Errors
    ///
    /// Returns an error if the package checkout is invalid or the operation fails.
    pub async fn apply(
        &mut self,
        remote: &Remote<'_>,
        name: &str,
        package: Option<&PackageWc>,
        options: CommitOptions<'_>,
        general: &GeneralOptions,
        mut output: impl FnMut(&str),
    ) -> Result<(), WcError> {
        PackageName::try_from(name).map_err(|error| WcError::Invalid(error.to_string()))?;
        let index = self
            .packages
            .packages
            .iter()
            .position(|package| package.name == name);
        let display = options.display_path.unwrap_or_else(|| Path::new(name));
        match (
            index.map(|index| self.packages.packages[index].state.as_str()),
            package,
        ) {
            (Some("D"), package) => {
                let project = self
                    .wc
                    .store
                    .project()?
                    .ok_or_else(|| WcError::Invalid("missing _project".into()))?;
                output(&format!("Deleting    {}\n", display.display()));
                let force = [("force", QueryValue::Bool(true))];
                remote
                    .send(
                        Method::DELETE,
                        &["source", &project, name],
                        if options.force { &force } else { &[] },
                        RequestBody::Empty,
                    )
                    .await?;
                if let Some(package) = package {
                    let root = package.store.root();
                    fs::remove_dir_all(root.join(".osc"))?;
                    match fs::remove_dir(root) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                self.packages
                    .packages
                    .retain(|package| package.name != name);
                self.save()?;
            }
            (Some("A"), _) if self.available.contains(name) => {
                output(&format!("package '{name}' already exists\n"));
            }
            (Some("A"), Some(package)) => {
                let names = Source::from_store(&package.store)?;
                prepare_package(
                    remote,
                    &names,
                    name,
                    options.user,
                    MetaUse::Replace,
                    &mut output,
                )
                .await?;
                output(&format!("Sending    {}\n", display.display()));
                package
                    .commit(remote, options, general, &mut output)
                    .await?;
                if let Some(index) = index {
                    self.packages.packages[index].state = " ".into();
                    self.save()?;
                }
            }
            (Some("A"), None) => {
                return Err(WcError::Invalid(format!(
                    "commit failed: package '{name}' is missing"
                )));
            }
            (Some(" "), Some(package)) => {
                package
                    .commit(remote, options, general, &mut output)
                    .await?;
            }
            (None, Some(package)) => {
                let names = Source::from_store(&package.store)?;
                prepare_package(
                    remote,
                    &names,
                    name,
                    options.user,
                    MetaUse::IfAbsent,
                    &mut output,
                )
                .await?;
                package
                    .commit(remote, options, general, &mut output)
                    .await?;
            }
            (Some(" ") | None, None) => {
                if self.wc.store.root().join(name).try_exists()? {
                    output(&format!("osc: '{name}' is not under version control\n"));
                } else {
                    output(&format!("osc: '{name}' package not found\n"));
                }
            }
            (Some(_), _) => {}
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MetaUse {
    Replace,
    IfAbsent,
}

async fn prepare_package(
    remote: &Remote<'_>,
    source: &Source,
    name: &str,
    user: Option<&str>,
    usage: MetaUse,
    output: &mut impl FnMut(&str),
) -> Result<(), WcError> {
    let path = source.file("_meta");
    let body = match remote
        .send(Method::GET, &path, &[], RequestBody::Empty)
        .await
    {
        Ok(_) if usage == MetaUse::IfAbsent => return Ok(()),
        Ok(response) => RequestBody::Bytes(response.bytes().await.map_err(ApiError::from)?),
        Err(ApiError::Http {
            code: StatusCode::NOT_FOUND,
            ..
        }) => RequestBody::bytes(package_meta_template(name, user).into_bytes()),
        Err(error) => return Err(error.into()),
    };
    output("Sending meta data...\n");
    remote.send(Method::PUT, &path, &[], body).await?;
    output("Done.\n");
    Ok(())
}

/// Returns the osc template used when creating new package metadata.
pub fn package_meta_template(name: &str, user: Option<&str>) -> String {
    let name = quick_xml::escape::escape(name);
    let user = quick_xml::escape::escape(user.unwrap_or_default());
    format!(
        r#"<package name="{name}">

  <title></title> <!-- Title of package -->

  <description></description> <!-- for long description -->

  <!-- Uncomment and specify an URL and branch if your package is managed in git.
  <scmsync>url#branch</scmsync>
  -->

<!-- following roles are inherited from the parent project
  <person role="maintainer" userid="{user}"/>
  <person role="bugowner" userid="{user}"/>
-->
<!--
  <url>PUT_UPSTREAM_URL_HERE</url>
-->

<!--
  use one of the examples below to disable building of this package
  on a certain architecture, in a certain repository,
  or a combination thereof:

  <disable arch="x86_64"/>
  <disable repository="Fedora_Rawhide"/>
  <disable repository="Fedora_Rawhide" arch="x86_64"/>

  Possible sections where you can use the tags above:
  <build>
  </build>
  <debuginfo>
  </debuginfo>
  <publish>
  </publish>
  <useforbuild>
  </useforbuild>

  Please have a look at:
  http://en.opensuse.org/Restricted_formats
  Packages containing formats listed there are NOT allowed to
  be packaged in the openSUSE Buildservice and will be deleted!

-->

</package>
"#
    )
}

struct Source {
    project: String,
    package: String,
}

impl Source {
    fn from_store(store: &Store) -> Result<Self, WcError> {
        Ok(Self {
            project: store
                .project()?
                .ok_or_else(|| WcError::Invalid("missing _project".into()))?,
            package: store
                .package()?
                .ok_or_else(|| WcError::Invalid("missing _package".into()))?,
        })
    }

    fn path(&self) -> [&str; 3] {
        ["source", &self.project, &self.package]
    }

    fn file<'a>(&'a self, name: &'a str) -> [&'a str; 4] {
        ["source", &self.project, &self.package, name]
    }

    async fn files(
        &self,
        remote: &Remote<'_>,
        revision: &str,
        linkrev: Option<&str>,
        repair: bool,
        link: &Link,
    ) -> Result<Reply, WcError> {
        let mut query = Vec::with_capacity(4);
        query.push(("rev", QueryValue::Text(revision)));
        if let Some(rev) = linkrev.or(link.control.then_some("base")) {
            query.push(("linkrev", QueryValue::Text(rev)));
        }
        if link.meta {
            query.push(("meta", QueryValue::Bool(true)));
        }
        if repair {
            query.push(("emptylink", QueryValue::Bool(true)));
        }
        Reply::receive(
            remote,
            Method::GET,
            &self.path(),
            &query,
            RequestBody::Empty,
        )
        .await
    }

    async fn poll_services(
        &self,
        remote: &Remote<'_>,
        mut listing: Directory,
        policy: ServicePoll,
        output: &mut impl FnMut(&str),
    ) -> Result<Option<Directory>, WcError> {
        // The commit is already durable. Never let a slow status request extend the
        // ten-minute polling window, or treat a different HEAD as its result.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
        let revision = listing.rev.clone();
        let source = listing.srcmd5.clone();
        let mark = service_info(&listing).and_then(|info| info.xsrcmd5.clone());
        output("Waiting for server side source service run\n");
        for _ in 0..policy.attempts {
            if !service_is_running(&listing) {
                break;
            }
            let request = async {
                if !policy.interval.is_zero() {
                    tokio::time::sleep(policy.interval).await;
                }
                output(".");
                Reply::receive(remote, Method::GET, &self.path(), &[], RequestBody::Empty).await
            };
            let Ok(reply) = tokio::time::timeout_at(deadline, request).await else {
                break;
            };
            listing = reply?.directory;
            let info = service_info(&listing);
            if listing.rev != revision
                || source
                    .as_ref()
                    .is_some_and(|source| listing.srcmd5.as_ref() != Some(source))
                || mark
                    .as_ref()
                    .zip(info.and_then(|info| info.xsrcmd5.as_ref()))
                    .is_some_and(|(committed, head)| committed != head)
                || info.is_none()
            {
                output(
                    "\nWarning: server no longer reports this revision's source service run; run 'osc up' to update.\n",
                );
                return Ok(None);
            }
        }
        output("\n");
        if service_is_running(&listing) {
            output(
                "Warning: server-side source services are still running; run 'osc up' once they finish.\n",
            );
            return Ok(None);
        }
        Ok(Some(listing))
    }

    async fn send_filelist(
        &self,
        remote: &Remote<'_>,
        link: &Link,
        options: CommitOptions<'_>,
        body: &Bytes,
        validate: bool,
    ) -> Result<Reply, WcError> {
        let mut query = Vec::with_capacity(7);
        if link.expanded {
            query.push(("keeplink", QueryValue::Bool(true)));
        }
        let linkrev = if link.expanded {
            link.pulled.as_deref().or(if link.control || link.frozen {
                link.base.as_deref()
            } else {
                None
            })
        } else {
            None
        };
        if let Some(rev) = linkrev {
            query.push(("linkrev", QueryValue::Text(rev)));
        }
        if link.repair || (link.expanded && link.pulled.is_some()) {
            query.push(("repairlink", QueryValue::Bool(true)));
        }
        if validate {
            query.push(("withvalidate", QueryValue::Bool(true)));
        }
        query.push(("cmd", QueryValue::Text("commitfilelist")));
        if let Some(user) = options.user {
            query.push(("user", QueryValue::Text(user)));
        }
        query.push(("comment", QueryValue::Text(options.message)));
        Reply::receive(
            remote,
            Method::POST,
            &self.path(),
            &query,
            RequestBody::Bytes(body.clone()),
        )
        .await
    }
}

struct Reply {
    directory: Directory,
    raw: Bytes,
}

impl Reply {
    async fn receive(
        remote: &Remote<'_>,
        method: Method,
        path: &[&str],
        query: &[(&str, QueryValue<'_>)],
        body: RequestBody,
    ) -> Result<Self, WcError> {
        let raw = remote
            .send(method, path, query, body)
            .await?
            .bytes()
            .await
            .map_err(ApiError::from)?;
        let directory = xml::from_str(xml_text(&raw)?)?;
        Ok(Self { directory, raw })
    }

    fn missing(&self) -> Result<Vec<&str>, WcError> {
        match self.directory.error.as_deref() {
            None => Ok(Vec::new()),
            Some("missing") => entries(&self.directory).map(entry_name).collect(),
            Some(error) => Err(WcError::Invalid(format!(
                "commit_get_missing_files: unexpected 'error' attr: '{error}'"
            ))),
        }
    }
}

struct Link {
    expanded: bool,
    frozen: bool,
    repair: bool,
    control: bool,
    meta: bool,
    base: Option<String>,
    pulled: Option<String>,
}

impl Link {
    fn new(store: &Store, listing: &Directory, general: &GeneralOptions) -> Result<Self, WcError> {
        let info = link_info(listing);
        Ok(Self {
            expanded: info.is_some_and(|i| i.lsrcmd5.is_some() && i.xsrcmd5.is_none()),
            frozen: store.frozen_link()?,
            repair: store.exists("_linkrepair")?,
            control: general.linkcontrol,
            meta: store.meta_mode()?,
            base: info
                .and_then(|i| i.srcmd5.as_ref())
                .and_then(|base| match base {
                    DirectorySource::Digest(digest) => Some(digest.to_string()),
                    DirectorySource::Pattern => Some("pattern".to_owned()),
                    DirectorySource::Upload => Some("upload".to_owned()),
                    _ => None,
                }),
            pulled: store.read_string("_pulled")?,
        })
    }

    async fn latest(
        &mut self,
        remote: &Remote<'_>,
        names: &Source,
        store: &Store,
        local: &Directory,
        output: &mut impl FnMut(&str),
    ) -> Result<Option<DirectoryRevision>, WcError> {
        if self.repair {
            let reply = names.files(remote, "latest", None, true, self).await?;
            return expanded_revision(names, reply.directory);
        }
        if !self.expanded {
            let head = names
                .files(remote, "latest", None, false, self)
                .await?
                .directory;
            // A checkout by service mark (also written by Python osc) has the
            // unexpanded revision's base files, but a different wire revision.
            // Match both tree identities before treating it as current.
            if is_current_service_tree(local, &head) {
                return Ok(local.rev.clone());
            }
            return Ok(head.rev);
        }
        if self.frozen || self.pulled.is_some() {
            let reply = names
                .files(remote, "latest", self.base.as_deref(), false, self)
                .await?;
            return expanded_revision(names, reply.directory);
        }
        if let Ok(revision) = self.latest_expanded(remote, names, None).await {
            return Ok(revision);
        }
        let revision = match self
            .latest_expanded(remote, names, self.base.as_deref())
            .await
        {
            Ok(revision) => revision,
            Err(_) => self.latest_expanded(remote, names, Some("base")).await?,
        };
        store.mark_frozen_link()?;
        self.frozen = true;
        output(&format!(
            "\nThe link in this package (\"{}\") is currently broken. Checking\n\
             out the last working version instead; please use 'osc pull'\n\
             to merge the conflicts.\n\n",
            names.package,
        ));
        Ok(revision)
    }

    async fn latest_expanded(
        &self,
        remote: &Remote<'_>,
        names: &Source,
        linkrev: Option<&str>,
    ) -> Result<Option<DirectoryRevision>, WcError> {
        let reply = names.files(remote, "latest", linkrev, false, self).await?;
        expanded_revision(names, reply.directory)
    }

    fn accepts_pristine_hash(&self) -> bool {
        self.frozen || self.repair || self.pulled.is_some()
    }
}

fn expanded_revision(
    names: &Source,
    listing: Directory,
) -> Result<Option<DirectoryRevision>, WcError> {
    let Some(link) = link_info(&listing) else {
        return Ok(None);
    };
    if let Some(error) = link.error.as_deref().filter(|value| !value.is_empty()) {
        return Err(WcError::Invalid(format!(
            "Link \"{}/{}\" cannot be expanded:\n {error}",
            names.project, names.package
        )));
    }
    link.xsrcmd5
        .as_ref()
        .map(|digest| {
            obsr_model::types::RevSpec::try_from(digest.as_str())
                .map(DirectoryRevision::Revision)
                .map_err(|error| WcError::Invalid(error.to_string()))
        })
        .transpose()
}

fn revision_text(revision: Option<&DirectoryRevision>) -> &str {
    match revision {
        Some(DirectoryRevision::Revision(rev)) => rev.as_str(),
        Some(DirectoryRevision::Pattern) => "pattern",
        _ => "None",
    }
}

fn entries(listing: &Directory) -> impl Iterator<Item = &DirectoryEntry> {
    listing.items.iter().filter_map(|item| match item {
        DirectoryItem::Entry(entry) => Some(entry),
        _ => None,
    })
}

fn entry_name(entry: &DirectoryEntry) -> Result<&str, WcError> {
    let name = entry
        .name
        .as_deref()
        .ok_or_else(|| WcError::Invalid("missing 'name' attribute in directory entry".into()))?;
    FileName::try_from(name).map_err(|error| WcError::Invalid(error.to_string()))?;
    Ok(name)
}

fn link_info(listing: &Directory) -> Option<&LinkInfo> {
    listing.items.iter().find_map(|item| match item {
        DirectoryItem::LinkInfo(info) => Some(info),
        _ => None,
    })
}

fn service_info(listing: &Directory) -> Option<&ServiceInfo> {
    listing.items.iter().find_map(|item| match item {
        DirectoryItem::ServiceInfo(info) => Some(info),
        _ => None,
    })
}

fn service_is_running(listing: &Directory) -> bool {
    service_info(listing).and_then(|info| info.code.as_deref()) == Some("running")
}

fn is_current_service_tree(local: &Directory, head: &Directory) -> bool {
    let Some(local_origin) = service_info(local).and_then(|info| info.lsrcmd5.as_ref()) else {
        return false;
    };
    let Some(head_info) =
        service_info(head).filter(|info| info.code.as_deref() == Some("succeeded"))
    else {
        return false;
    };
    matches!(head.srcmd5.as_ref(), Some(DirectorySource::Digest(source)) if source == local_origin)
        && matches!(local.srcmd5.as_ref(), Some(DirectorySource::Digest(mark)) if Some(mark) == head_info.xsrcmd5.as_ref())
}

#[derive(Debug, Clone, Copy)]
enum FileSource {
    Working,
    Pristine,
}

impl FileSource {
    fn path_for_hash(
        self,
        store: &Store,
        stage: &Stage,
        name: &str,
        link: &Link,
    ) -> Result<Option<PathBuf>, WcError> {
        match self {
            Self::Working => Ok(Some(stage.path(name))),
            Self::Pristine if link.accepts_pristine_hash() && store.sources_is_file(name)? => {
                Ok(Some(store.sources_get_path(name)?))
            }
            Self::Pristine => Ok(None),
        }
    }
}

struct CommitEntry {
    source: FileSource,
    md5: String,
    hash: Option<String>,
}

struct Changes<'a> {
    entries: BTreeMap<&'a str, CommitEntry>,
    changed: Vec<&'a str>,
    deleted: HashSet<&'a str>,
}

impl<'a> Changes<'a> {
    fn collect(
        wc: &PackageWc,
        package: &'a PackageState,
        options: CommitOptions<'_>,
        general: &GeneralOptions,
        output: &mut impl FnMut(&str),
    ) -> Result<Option<Self>, WcError> {
        let mut changes = Self {
            entries: BTreeMap::new(),
            changed: Vec::new(),
            deleted: HashSet::new(),
        };
        let display = options.display_path.unwrap_or_else(|| wc.store.root());
        let wanted: HashSet<_> = options.files.iter().copied().collect();
        let index = package.index();
        let conflicted: HashSet<_> = package.conflicts.iter().map(String::as_str).collect();
        let new = package
            .added
            .iter()
            .filter(|name| index[name.as_str()].metadata.is_none());
        for name in package
            .files
            .iter()
            .map(|(name, _)| name)
            .chain(new)
            .map(String::as_str)
        {
            if files_xml::is_service_file(name) {
                continue;
            }
            let entry = index[name];
            let selected = wanted.is_empty() || wanted.contains(name);
            let state = if selected || conflicted.contains(name) {
                entry.status(&wc.store, name, general)?
            } else {
                FileState::Unchanged
            };
            if state == FileState::Conflict {
                output(
                    "Please resolve all conflicts before committing using \"osc resolved FILE\"!\n",
                );
                return Ok(None);
            }
            if state == FileState::Missing && entry.added {
                if selected {
                    output(&format!(
                        "file '{name}' is marked as 'A' but does not exist\n"
                    ));
                    return Ok(None);
                }
                continue;
            }
            if selected
                && matches!(
                    state,
                    FileState::Added | FileState::Replaced | FileState::Modified
                )
            {
                changes.changed.push(name);
                output(&format!("Sending    {}\n", display.join(name).display()));
            } else if selected && state == FileState::Deleted {
                changes.deleted.insert(name);
                output(&format!("Deleting    {}\n", display.join(name).display()));
            } else if let Some(entry) = entry.metadata {
                let md5 = entry.md5.as_ref().ok_or_else(|| {
                    WcError::Invalid(format!(
                        "file '{name}' with state '{state}' has no md5 in _files"
                    ))
                })?;
                changes.entries.insert(
                    name,
                    CommitEntry {
                        source: FileSource::Pristine,
                        md5: md5.to_string(),
                        hash: None,
                    },
                );
            }
        }
        Ok(Some(changes))
    }

    fn stage_changed(&mut self, store: &Store, stage: &Stage) -> Result<(), WcError> {
        for &name in &self.changed {
            // Hash the same snapshot that will be uploaded and moved into the pristine cache.
            let md5 = stage.copy(name, &store.root().join(name))?;
            self.entries.insert(
                name,
                CommitEntry {
                    source: FileSource::Working,
                    md5,
                    hash: None,
                },
            );
        }
        Ok(())
    }

    fn body(&self) -> Bytes {
        if self.entries.is_empty() {
            return Bytes::from_static(b"<directory />");
        }
        let mut xml = String::from("<directory>");
        for (&name, entry) in &self.entries {
            xml.push_str("<entry name=\"");
            xml.push_str(&quick_xml::escape::escape(name));
            xml.push_str("\" md5=\"");
            xml.push_str(&entry.md5);
            if let Some(hash) = &entry.hash {
                xml.push_str("\" hash=\"sha256:");
                xml.push_str(hash);
            }
            xml.push_str("\" />");
        }
        xml.push_str("</directory>");
        Bytes::from(xml)
    }

    fn finish(
        self,
        wc: &PackageWc,
        stage: &Stage,
        old: &PackageState,
        reply: &Reply,
        link: &Link,
        general: &GeneralOptions,
    ) -> Result<(), WcError> {
        let skipped: Vec<_> = old
            .files
            .iter()
            .filter(|(_, entry)| entry.skipped.is_some())
            .map(|(name, _)| name.as_str())
            .collect();
        let files = if link.expanded {
            files_xml::annotate_with_skips(&reply.raw, general, wc.store.size_limit()?, &skipped)?
        } else {
            files_xml::annotate_commit(&reply.raw, &skipped)?
        };
        let manifest: Directory = xml::from_str(xml_text(&files)?)?;
        let omitted = entries(&manifest)
            .filter(|entry| entry.skipped.is_some())
            .filter_map(|entry| entry.name.as_deref())
            .collect::<HashSet<_>>();
        for name in &self.changed {
            if !omitted.contains(name) {
                fs::rename(stage.path(name), wc.store.sources_get_path(name)?)?;
            }
        }
        wc.store.set_files_raw(&files)?;
        let added: Vec<_> = old
            .added
            .iter()
            .filter(|name| {
                !self
                    .entries
                    .get(name.as_str())
                    .is_some_and(|entry| matches!(entry.source, FileSource::Working))
            })
            .collect();
        let deleted: Vec<_> = old
            .deleted
            .iter()
            .filter(|name| !self.deleted.contains(name.as_str()))
            .collect();
        wc.store.write_list(
            "_to_be_added",
            (!added.is_empty()).then_some(added.as_slice()),
        )?;
        wc.store.write_list(
            "_to_be_deleted",
            (!deleted.is_empty()).then_some(deleted.as_slice()),
        )?;
        for name in self.deleted.into_iter().chain(omitted) {
            wc.store.sources_delete_file(name)?;
        }
        Ok(())
    }
}

struct Stage(PathBuf);

impl Stage {
    fn new(store: &Store) -> Result<Self, WcError> {
        let path = store.path("_in_commit")?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => fs::remove_dir_all(&path)?,
            Ok(_) => fs::remove_file(&path)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn copy(&self, name: &str, source: &Path) -> io::Result<String> {
        let mut reader = File::open(source)?;
        let mut writer = File::create_new(self.path(name))?;
        digest_reader::<Md5>(&mut reader, &mut writer)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn digest<D: Digest>(path: &Path) -> io::Result<String> {
    digest_reader::<D>(&mut File::open(path)?, &mut io::sink())
}

fn digest_reader<D: Digest>(reader: &mut File, writer: &mut impl Write) -> io::Result<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digest = D::new();
    let mut buffer = [0; 32 * 1024];
    loop {
        let size = reader.read(&mut buffer)?;
        if size == 0 {
            let digest = digest.finalize();
            let mut hex = String::with_capacity(digest.len() * 2);
            for &byte in digest.iter() {
                hex.push(char::from(HEX[usize::from(byte >> 4)]));
                hex.push(char::from(HEX[usize::from(byte & 0xf)]));
            }
            return Ok(hex);
        }
        digest.update(&buffer[..size]);
        writer.write_all(&buffer[..size])?;
    }
}

fn xml_text(raw: &[u8]) -> Result<&str, WcError> {
    std::str::from_utf8(raw).map_err(|error| WcError::Invalid(error.to_string()))
}
