//! Read and freeze the composition inputs from one scheduling snapshot.

use std::collections::BTreeSet;

use obsr_db::{
    build::scheduling::SchedulingTarget,
    search::projection::PgSearchProjection,
    source::{
        meta::RepositoryPathKind,
        projects::{PgProjects, ProjectRepository},
        scm,
    },
    yocto::{
        config, domains,
        layers::{self, LayerSnapshot},
        projects,
    },
};
use obsr_model::{
    scm::CommitSha,
    yocto::{YoctoConfig, YoctoFeed, YoctoFeedFormat, YoctoRelease, YoctoRole, YoctoSchemaVersion},
};
use obsr_yocto::context::{BitbakeInput, ContextInputs, LayerInput, layer_mount};
use sqlx::PgConnection;

use super::ExecutorImages;

/// Assemble immutable inputs using the caller's repeatable-read snapshot.
pub(super) async fn load(
    conn: &mut PgConnection,
    target: &SchedulingTarget,
    domain_id: i64,
    images: &ExecutorImages,
) -> anyhow::Result<Result<ContextInputs, &'static str>> {
    let Some(revision) = config::get(conn, target.project_id, None).await? else {
        return Ok(Err("composition has no Yocto configuration"));
    };
    let Ok(mut config) = YoctoConfig::parse(&revision.content) else {
        return Ok(Err("invalid Yocto configuration"));
    };
    let Some(repository) = config.repositories.remove(&target.repository) else {
        return Ok(Err("repository has no Yocto machine configured"));
    };
    if config.targets.is_empty()
        || config.targets.iter().collect::<BTreeSet<_>>().len() != config.targets.len()
    {
        return Ok(Err("composition must configure distinct BitBake targets"));
    }

    let ancestors = domains::ancestors(conn, domain_id).await?;
    let image = match config.release {
        YoctoRelease::Kirkstone => &images.kirkstone,
        YoctoRelease::Scarthgap => &images.scarthgap,
    };
    let Some(core_project) = PgProjects.get_by_name(conn, &image.core_project).await? else {
        return Ok(Err("executor's bundled oe-core project is unavailable"));
    };
    let Some(core) = layers::by_id(conn, core_project.id, image.core_snapshot_id).await? else {
        return Ok(Err("executor's bundled oe-core snapshot is unavailable"));
    };
    if core.commit_sha != image.core_commit {
        return Ok(Err(
            "executor's bundled oe-core snapshot does not match its commit",
        ));
    }

    let bitbake_project = config.bitbake.project;
    let Some(tool) = PgProjects.get_by_name(conn, &bitbake_project).await? else {
        return Ok(Err("BitBake project is unavailable"));
    };
    let bitbake = match source_snapshot(
        conn,
        tool.id,
        YoctoRole::Bitbake,
        domain_id,
        &ancestors,
        config.pins.get(&bitbake_project),
    )
    .await?
    {
        Ok(snapshot) => snapshot,
        Err(reason) => return Ok(Err(reason)),
    };

    let mut projects_seen = BTreeSet::new();
    let mut layers = Vec::new();
    for path in target
        .paths
        .iter()
        .filter(|path| path.kind == RepositoryPathKind::Path)
    {
        let name = path.target.project();
        if name == &image.core_project || !projects_seen.insert(name) {
            return Ok(Err("composition has a duplicate Yocto layer project"));
        }
        if layers.len() == 256 {
            return Ok(Err("composition exceeds 256 Yocto layers"));
        }
        // An archived path must not resolve to a new incarnation with the same name.
        if PgSearchProjection.repository_id(conn, &path.target).await? != Some(path.repository_id) {
            return Ok(Err("Yocto layer repository is unavailable"));
        }
        let Some(project) = PgProjects.get_by_name(conn, name).await? else {
            return Ok(Err("Yocto layer project is unavailable"));
        };
        let snapshot = match source_snapshot(
            conn,
            project.id,
            YoctoRole::Layer,
            domain_id,
            &ancestors,
            config.pins.get(name),
        )
        .await?
        {
            Ok(snapshot) => snapshot,
            Err(reason) => return Ok(Err(reason)),
        };
        layers.push(LayerInput {
            project: project.name,
            snapshot_id: snapshot.id,
            commit: snapshot.commit_sha,
            subdir: snapshot.subdir,
            mount: layer_mount(name),
        });
    }

    Ok(Ok(ContextInputs {
        schema_version: YoctoSchemaVersion::V1,
        domain_id,
        release: config.release,
        executor_image: format!("sha256:{}", image.digest),
        bitbake: BitbakeInput {
            project: bitbake_project,
            snapshot_id: bitbake.id,
            commit: bitbake.commit_sha,
            subdir: bitbake.subdir,
        },
        core_project: Some(image.core_project.clone()),
        core_snapshot: BitbakeInput {
            project: core_project.name,
            snapshot_id: core.id,
            commit: core.commit_sha,
            subdir: core.subdir,
        },
        layers,
        machine: repository.machine,
        distro: config.distro,
        local_conf: local_conf(config.conf.unwrap_or_default(), config.feed),
        targets: config.targets,
        revisions: Default::default(),
        config_rev: revision.rev,
    }))
}

fn local_conf(mut conf: String, feed: Option<YoctoFeed>) -> String {
    if let Some(feed) = feed.filter(|feed| feed.enabled) {
        if !conf.is_empty() && !conf.ends_with('\n') {
            conf.push('\n');
        }
        conf.push_str(match feed.format {
            YoctoFeedFormat::Rpm => "PACKAGE_CLASSES = \"package_rpm\"\n",
            YoctoFeedFormat::Ipk => "PACKAGE_CLASSES = \"package_ipk\"\n",
        });
    }
    conf
}

async fn source_snapshot(
    conn: &mut PgConnection,
    project_id: i64,
    role: YoctoRole,
    domain_id: i64,
    ancestors: &[domains::YoctoDomain],
    pin: Option<&CommitSha>,
) -> anyhow::Result<Result<LayerSnapshot, &'static str>> {
    let Some(project) = projects::by_project(conn, project_id).await? else {
        return Ok(Err("source project has no Yocto role"));
    };
    if project.role != role {
        return Ok(Err("source project has an incompatible Yocto role"));
    }
    if !project
        .domain_id
        .is_some_and(|id| id == domain_id || ancestors.iter().any(|parent| parent.id == id))
    {
        return Ok(Err(
            "source project is outside the composition's Yocto domain ancestry",
        ));
    }

    let Some(pin) = pin else {
        return Ok(layers::current(conn, project_id)
            .await?
            .ok_or("source project has no current snapshot"));
    };
    let source = scm::find_source(conn, project_id, None).await?;
    let snapshot = match source {
        Some(source) => layers::by_commit(conn, project_id, pin, source.url.subdir()).await?,
        None => {
            let Some(current) = layers::current(conn, project_id).await? else {
                return Ok(Err("source project has no snapshot for its configured pin"));
            };
            if &current.commit_sha == pin {
                Some(current)
            } else {
                layers::by_commit(conn, project_id, pin, current.subdir.as_ref()).await?
            }
        }
    };
    Ok(snapshot.ok_or("source project has no snapshot for its configured pin"))
}
