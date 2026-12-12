use std::{collections::HashSet, str};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{
        FromRequest, Path, Request, State,
        rejection::{ExtensionRejection, PathRejection},
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use obsr_db::{
    advisory,
    config::{
        Architecture as StoredArchitecture, ArchitectureAvailability,
        Configuration as StoredConfiguration, ConfigurationRepository, PgConfiguration,
    },
};
use obsr_model::{
    types::Arch,
    xml::{
        self as model_xml, About, Architecture, Configuration, Directory,
        configuration::{OnOff, Registration, Schedulers, Setting},
        directory::{DirectoryEntry, DirectoryItem},
    },
};
use sqlx::PgTransaction;

use crate::{app::AppState, authz::Subject, error::ApiError, xml};

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/about", get(about))
        .route("/architectures", get(architectures))
        .route("/architectures/{arch}", get(architecture))
        .route(
            "/configuration",
            get(configuration).put(update_configuration),
        )
}

async fn about() -> Result<Response, ApiError> {
    xml::response(&About {
        title: "Open Build Service API".into(),
        description: "API to the Open Build Service".into(),
        revision: "2.10.50".into(),
        last_deployment: None,
        commit: Some(concat!("obsr-", env!("CARGO_PKG_VERSION")).into()),
        documentation: Vec::new(),
    })
}

async fn architecture_catalog(state: &AppState) -> Result<Vec<StoredArchitecture>, ApiError> {
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    PgConfiguration
        .list_architectures(&mut conn)
        .await
        .map_err(ApiError::internal)
}

async fn architectures(State(state): State<AppState>) -> Result<Response, ApiError> {
    let architectures = architecture_catalog(&state).await?;
    let count = u32::try_from(architectures.len()).map_err(ApiError::internal)?;
    xml::response(&Directory {
        count: Some(count),
        items: architectures
            .into_iter()
            .map(|arch| {
                DirectoryItem::Entry(DirectoryEntry {
                    name: Some(arch.name.into()),
                    ..DirectoryEntry::default()
                })
            })
            .collect(),
        ..Directory::default()
    })
}

async fn architecture(
    State(state): State<AppState>,
    arch: Result<Path<Arch>, PathRejection>,
) -> Result<Response, ApiError> {
    let Path(name) = arch.map_err(|_| unknown_architecture())?;
    if !architecture_catalog(&state)
        .await?
        .iter()
        .any(|arch| arch.name == name)
    {
        return Err(unknown_architecture());
    }
    xml::response(&Architecture { name })
}

fn unknown_architecture() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "unknown_architecture",
        "Architecture does not exist",
    )
}

async fn configuration(State(state): State<AppState>) -> Result<Response, ApiError> {
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let settings = PgConfiguration
        .get(&mut conn)
        .await
        .map_err(ApiError::internal)?;
    let architectures = PgConfiguration
        .list_architectures(&mut conn)
        .await
        .map_err(ApiError::internal)?;
    drop(conn);

    xml::response(&render_configuration(settings, architectures))
}

fn render_configuration(
    config: StoredConfiguration,
    architectures: Vec<StoredArchitecture>,
) -> Configuration {
    let mut settings = vec![
        Setting::Title(config.title),
        Setting::Description(config.description),
        Setting::Anonymous(on_off(config.anonymous)),
        Setting::ChangePassword(OnOff::Off),
        Setting::DisallowGroupCreation(on_off(config.disallow_group_creation)),
        Setting::AllowUserToCreateHomeProject(on_off(config.allow_user_to_create_home_project)),
        Setting::DefaultAccessDisabled(on_off(config.default_access_disabled)),
        Setting::Registration(Registration::Deny),
    ];
    settings.extend(config.default_tracker.map(Setting::DefaultTracker));
    settings.extend(config.download_url.map(Setting::DownloadUrl));
    settings.extend(config.obs_url.map(Setting::ObsUrl));
    settings.extend(config.api_url.map(Setting::ApiUrl));
    settings.extend(config.http_proxy.map(Setting::HttpProxy));
    settings.extend(config.no_proxy.map(Setting::NoProxy));
    settings.extend([
        Setting::Name(config.name),
        Setting::DownloadOnDemand(on_off(config.download_on_demand)),
        Setting::EnforceProjectKeys(on_off(config.enforce_project_keys)),
        Setting::CleanupEmptyProjects(on_off(config.cleanup_empty_projects)),
        Setting::DisablePublishForBranches(on_off(config.disable_publish_for_branches)),
    ]);
    settings.extend(config.ymp_url.map(Setting::YmpUrl));
    settings.extend(config.bugzilla_url.map(Setting::BugzillaUrl));
    settings.extend(config.tos_url.map(Setting::TosUrl));
    settings.extend(config.admin_email.map(Setting::AdminEmail));
    settings.extend(config.theme.map(Setting::Theme));
    settings.extend(
        config
            .cleanup_after_days
            .map(|days| Setting::CleanupAfterDays(days.to_string())),
    );
    settings.extend([
        Setting::Gravatar(on_off(config.gravatar)),
        Setting::HidePrivateOptions(on_off(config.hide_private_options)),
    ]);
    settings.extend(
        config
            .unlisted_projects_filter
            .map(Setting::UnlistedProjectsFilter),
    );
    settings.extend(
        config
            .unlisted_projects_filter_description
            .map(Setting::UnlistedProjectsFilterDescription),
    );
    settings.extend(config.code_of_conduct.map(Setting::CodeOfConduct));
    settings.push(Setting::Schedulers(Schedulers {
        arches: architectures
            .into_iter()
            .filter(|arch| arch.available)
            .map(|arch| arch.name)
            .collect(),
    }));
    Configuration { settings }
}

fn on_off(enabled: bool) -> OnOff {
    if enabled { OnOff::On } else { OnOff::Off }
}

async fn update_configuration(
    State(state): State<AppState>,
    subject: Result<Extension<Subject>, ExtensionRejection>,
    request: Request,
) -> Result<Response, ApiError> {
    let Extension(subject) = subject.map_err(ApiError::internal)?;
    subject.require_admin()?;

    let body = Bytes::from_request(request, &state)
        .await
        .map_err(|error| {
            if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
                ApiError::body_too_large()
            } else {
                invalid_configuration("Could not read configuration XML")
            }
        })?;
    let text =
        str::from_utf8(&body).map_err(|_| invalid_configuration("Invalid configuration XML"))?;
    let requested: Configuration = model_xml::from_str_strict(text)
        .map_err(|_| invalid_configuration("Invalid configuration XML"))?;

    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    // Serialize partial updates so they cannot overwrite unrelated settings from another PUT.
    advisory::xact_lock(&mut tx, "instance-configuration", "singleton")
        .await
        .map_err(ApiError::internal)?;
    let mut settings = PgConfiguration
        .get(&mut tx)
        .await
        .map_err(ApiError::internal)?;
    let schedulers = apply_settings(&mut settings, requested)?;
    PgConfiguration
        .update(&mut tx, &settings)
        .await
        .map_err(ApiError::internal)?;
    if let Some(schedulers) = schedulers {
        update_schedulers(&mut tx, schedulers).await?;
    }
    tx.commit().await.map_err(ApiError::internal)?;
    state.authz.invalidate_settings().await;

    Ok(StatusCode::OK.into_response())
}

fn apply_settings(
    config: &mut StoredConfiguration,
    requested: Configuration,
) -> Result<Option<Schedulers>, ApiError> {
    let mut schedulers = None;
    for setting in requested.settings {
        match setting {
            Setting::Title(value) => config.title = value,
            Setting::Description(value) => config.description = value,
            Setting::Anonymous(value) => config.anonymous = value == OnOff::On,
            Setting::ChangePassword(_) => {
                read_only_setting("change_password");
            }
            Setting::DisallowGroupCreation(value) => {
                config.disallow_group_creation = value == OnOff::On;
            }
            Setting::AllowUserToCreateHomeProject(value) => {
                config.allow_user_to_create_home_project = value == OnOff::On;
            }
            Setting::DefaultAccessDisabled(value) => {
                config.default_access_disabled = value == OnOff::On;
            }
            Setting::Registration(_) => read_only_setting("registration"),
            Setting::DefaultTracker(value) => config.default_tracker = Some(value),
            Setting::DownloadUrl(value) => config.download_url = Some(value),
            Setting::ObsUrl(value) => config.obs_url = Some(value),
            Setting::ApiUrl(value) => config.api_url = Some(value),
            Setting::HttpProxy(value) => config.http_proxy = Some(value),
            Setting::NoProxy(value) => config.no_proxy = Some(value),
            Setting::Name(value) => config.name = value,
            Setting::DownloadOnDemand(value) => config.download_on_demand = value == OnOff::On,
            Setting::EnforceProjectKeys(value) => config.enforce_project_keys = value == OnOff::On,
            Setting::CleanupEmptyProjects(value) => {
                config.cleanup_empty_projects = value == OnOff::On;
            }
            Setting::DisablePublishForBranches(value) => {
                config.disable_publish_for_branches = value == OnOff::On;
            }
            Setting::YmpUrl(value) => config.ymp_url = Some(value),
            Setting::BugzillaUrl(value) => config.bugzilla_url = Some(value),
            Setting::TosUrl(value) => config.tos_url = Some(value),
            Setting::AdminEmail(value) => config.admin_email = Some(value),
            Setting::Theme(value) => config.theme = Some(value),
            Setting::CleanupAfterDays(value) => {
                let value = value.trim();
                config.cleanup_after_days = if value.is_empty() {
                    None
                } else {
                    Some(value.parse().map_err(|_| {
                        invalid_configuration("cleanup_after_days must be an integer")
                    })?)
                };
            }
            Setting::Gravatar(value) => config.gravatar = value == OnOff::On,
            Setting::HidePrivateOptions(value) => config.hide_private_options = value == OnOff::On,
            Setting::UnlistedProjectsFilter(value) => config.unlisted_projects_filter = Some(value),
            Setting::UnlistedProjectsFilterDescription(value) => {
                config.unlisted_projects_filter_description = Some(value);
            }
            Setting::CodeOfConduct(value) => config.code_of_conduct = Some(value),
            Setting::Schedulers(value) => schedulers = Some(value),
            _ => return Err(invalid_configuration("Unsupported configuration setting")),
        }
    }
    Ok(schedulers)
}

fn read_only_setting(setting: &'static str) {
    tracing::warn!(setting, "Ignoring read-only configuration setting");
}

async fn update_schedulers(
    tx: &mut PgTransaction<'_>,
    schedulers: Schedulers,
) -> Result<(), ApiError> {
    let mut requested: HashSet<_> = schedulers.arches.into_iter().collect();
    let architectures = PgConfiguration
        .list_architectures(tx)
        .await
        .map_err(ApiError::internal)?;
    for arch in architectures {
        let available = requested.remove(&arch.name);
        if arch.available != available {
            let availability = if available {
                ArchitectureAvailability::Available
            } else {
                ArchitectureAvailability::Unavailable
            };
            PgConfiguration
                .set_available(tx, &arch.name, availability)
                .await
                .map_err(ApiError::internal)?;
        }
    }
    if !requested.is_empty() {
        return Err(unknown_architecture());
    }
    Ok(())
}

fn invalid_configuration(summary: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "validation_failed", summary)
}
