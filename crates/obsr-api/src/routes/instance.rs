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
use sqlx::{PgConnection, PgTransaction};

use crate::{
    app::AppState,
    authz::Subject,
    error::ApiError,
    mcp::{
        PureRead,
        conditional::{self, Condition},
    },
    xml,
};

pub(crate) const REGISTRATION: Registration = Registration::Deny;
pub(crate) const CHANGE_PASSWORD: OnOff = OnOff::Off;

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
    xml::response(&about_data())
}

pub(crate) fn about_data() -> About {
    About {
        title: "Open Build Service API".into(),
        description: "API to the Open Build Service".into(),
        revision: "2.10.50".into(),
        last_deployment: None,
        commit: Some(concat!("obsr-", env!("CARGO_PKG_VERSION")).into()),
        documentation: Vec::new(),
    }
}

/// Loads the instance's architecture names and current scheduling availability.
pub(crate) async fn architecture_catalog(
    state: &AppState,
) -> Result<Vec<StoredArchitecture>, ApiError> {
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

async fn configuration(
    State(state): State<AppState>,
    pure: Option<Extension<PureRead>>,
    subject: Option<Extension<Subject>>,
) -> Result<Response, ApiError> {
    let internal = pure.is_some();
    let (settings, schedulers) = read_configuration(&state, internal, subject).await?;
    let config = render_configuration(settings, schedulers);
    let response = xml::response(&config)?;
    if internal {
        conditional::with_tag(response, &conditional::etag(&config)?)
    } else {
        Ok(response)
    }
}

pub(crate) async fn read_configuration(
    state: &AppState,
    internal: bool,
    subject: Option<Extension<Subject>>,
) -> Result<(StoredConfiguration, Schedulers), ApiError> {
    if internal {
        subject
            .ok_or_else(ApiError::authentication_required)?
            .require_admin()?;
        // The settings and scheduler list must belong to the same write snapshot.
        let mut tx = configuration_lock(state).await?;
        let snapshot = configuration_snapshot(&mut tx).await?;
        tx.commit().await.map_err(ApiError::internal)?;
        return Ok(snapshot);
    }
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    configuration_snapshot(&mut conn).await
}

async fn configuration_snapshot(
    conn: &mut PgConnection,
) -> Result<(StoredConfiguration, Schedulers), ApiError> {
    let settings = PgConfiguration
        .get(conn)
        .await
        .map_err(ApiError::internal)?;
    Ok((settings, enabled_schedulers(conn).await?))
}

async fn enabled_schedulers(conn: &mut PgConnection) -> Result<Schedulers, ApiError> {
    let architectures = PgConfiguration
        .list_architectures(conn)
        .await
        .map_err(ApiError::internal)?;
    Ok(Schedulers {
        arches: architectures
            .into_iter()
            .filter(|arch| arch.available)
            .map(|arch| arch.name)
            .collect(),
    })
}

pub(crate) fn configuration_etag(
    config: StoredConfiguration,
    schedulers: Schedulers,
) -> Result<String, ApiError> {
    conditional::etag(&render_configuration(config, schedulers))
}

/// Emits settings in upstream OBS's `OPTIONS_YML` order, omitting unset values.
///
/// See [`configuration_constants.rb`] for the order and [`_configuration.xml.builder`]
/// for the rendering, which appends `schedulers` after the settings.
///
/// [`configuration_constants.rb`]: https://github.com/openSUSE/open-build-service/blob/d0db5019b2/src/api/app/models/concerns/configuration_constants.rb
/// [`_configuration.xml.builder`]: https://github.com/openSUSE/open-build-service/blob/d0db5019b2/src/api/app/views/models/_configuration.xml.builder
fn render_configuration(config: StoredConfiguration, schedulers: Schedulers) -> Configuration {
    let mut settings = vec![
        Setting::Title(config.title),
        Setting::Description(config.description),
        Setting::Name(config.name),
        Setting::DownloadOnDemand(on_off(config.download_on_demand)),
        Setting::EnforceProjectKeys(on_off(config.enforce_project_keys)),
        Setting::Anonymous(on_off(config.anonymous)),
        Setting::Registration(REGISTRATION),
        Setting::DefaultAccessDisabled(on_off(config.default_access_disabled)),
        Setting::AllowUserToCreateHomeProject(on_off(config.allow_user_to_create_home_project)),
        Setting::DisallowGroupCreation(on_off(config.disallow_group_creation)),
        Setting::ChangePassword(CHANGE_PASSWORD),
    ];
    settings.extend(config.obs_url.map(Setting::ObsUrl));
    settings.extend(config.api_url.map(Setting::ApiUrl));
    settings.extend([
        Setting::HidePrivateOptions(on_off(config.hide_private_options)),
        Setting::Gravatar(on_off(config.gravatar)),
    ]);
    settings.extend(config.download_url.map(Setting::DownloadUrl));
    settings.extend(config.ymp_url.map(Setting::YmpUrl));
    settings.extend(config.bugzilla_url.map(Setting::BugzillaUrl));
    settings.extend(config.http_proxy.map(Setting::HttpProxy));
    settings.extend(config.no_proxy.map(Setting::NoProxy));
    settings.extend(
        config
            .cleanup_after_days
            .map(|days| Setting::CleanupAfterDays(days.to_string())),
    );
    settings.extend(config.theme.map(Setting::Theme));
    settings.extend([
        Setting::CleanupEmptyProjects(on_off(config.cleanup_empty_projects)),
        Setting::DisablePublishForBranches(on_off(config.disable_publish_for_branches)),
    ]);
    settings.extend(config.admin_email.map(Setting::AdminEmail));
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
    settings.extend(config.tos_url.map(Setting::TosUrl));
    settings.extend(config.code_of_conduct.map(Setting::CodeOfConduct));
    settings.extend(config.default_tracker.map(Setting::DefaultTracker));
    settings.push(Setting::Schedulers(schedulers));
    Configuration { settings }
}

fn on_off(enabled: bool) -> OnOff {
    if enabled { OnOff::On } else { OnOff::Off }
}

async fn update_configuration(
    State(state): State<AppState>,
    subject: Result<Extension<Subject>, ExtensionRejection>,
    condition: Condition,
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

    let tag = write_configuration(&state, &condition, |config| {
        apply_settings(config, requested)
    })
    .await?;
    configuration_receipt(StatusCode::OK, tag.as_deref())
}

async fn configuration_lock(state: &AppState) -> Result<PgTransaction<'_>, ApiError> {
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    // Serialize partial updates so they cannot overwrite unrelated settings from another PUT.
    advisory::xact_lock(&mut tx, "instance-configuration", "singleton")
        .await
        .map_err(ApiError::internal)?;
    Ok(tx)
}

/// Validate and apply a configuration edit after the caller has required an administrator.
pub(crate) async fn write_configuration(
    state: &AppState,
    condition: &Condition,
    apply: impl FnOnce(&mut StoredConfiguration) -> Result<Option<Schedulers>, ApiError>,
) -> Result<Option<String>, ApiError> {
    let mut tx = configuration_lock(state).await?;
    let mut settings = PgConfiguration
        .get(&mut tx)
        .await
        .map_err(ApiError::internal)?;
    if condition.expected().is_some() {
        let tag = configuration_etag(settings.clone(), enabled_schedulers(&mut tx).await?)?;
        condition.check(Some(&tag))?;
    }
    let schedulers = apply(&mut settings)?;
    PgConfiguration
        .update(&mut tx, &settings)
        .await
        .map_err(ApiError::internal)?;
    if let Some(schedulers) = schedulers {
        update_schedulers(&mut tx, schedulers).await?;
    }
    let enforce_project_keys = settings.enforce_project_keys;
    let tag = if condition.expected().is_some() {
        Some(configuration_etag(
            settings,
            enabled_schedulers(&mut tx).await?,
        )?)
    } else {
        None
    };
    tx.commit().await.map_err(ApiError::internal)?;
    state.authz.invalidate_settings().await;
    if enforce_project_keys
        && state
            .signing_keys
            .as_deref()
            .is_none_or(|keys| !keys.administrable())
    {
        tracing::warn!("enforce_project_keys is enabled without a configured signer");
    }

    Ok(tag)
}

pub(crate) fn configuration_receipt(
    status: StatusCode,
    tag: Option<&str>,
) -> Result<Response, ApiError> {
    let response = status.into_response();
    match tag {
        Some(tag) => conditional::with_tag(response, tag),
        None => Ok(response),
    }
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

#[cfg(test)]
mod tests {
    use obsr_db::testing::TestDb;
    use obsr_model::xml::configuration::Schedulers;

    use super::{ConfigurationRepository, PgConfiguration, model_xml, render_configuration};

    #[tokio::test]
    async fn configuration_follows_upstream_element_order() {
        let db = TestDb::start().await;
        let mut config = {
            let mut conn = db.db().pool().acquire().await.expect("connect to test DB");
            PgConfiguration
                .get(&mut conn)
                .await
                .expect("read seeded configuration")
        };
        db.close().await;

        config.admin_email = Some("admin@example.test".into());
        config.api_url = Some("https://api.example.test".into());
        config.bugzilla_url = Some("https://bugs.example.test".into());
        config.cleanup_after_days = Some(30);
        config.code_of_conduct = Some("Treat others with respect.".into());
        config.contact_name = Some("Operations Team".into());
        config.contact_url = Some("https://contact.example.test".into());
        config.default_tracker = Some("bnc".into());
        config.download_url = Some("https://download.example.test".into());
        config.http_proxy = Some("http://proxy.example.test".into());
        config.no_proxy = Some("localhost".into());
        config.obs_url = Some("https://obs.example.test".into());
        config.theme = Some("default".into());
        config.tos_url = Some("https://obs.example.test/terms".into());
        config.unlisted_projects_filter = Some("^home:.+".into());
        config.unlisted_projects_filter_description = Some("home projects".into());
        config.ymp_url = Some("https://obs.example.test/ymp".into());

        // An empty scheduler list leaves no nested opening tags to collect.
        let rendered = render_configuration(config, Schedulers::default());
        let xml = model_xml::to_string(&rendered).expect("serialize configuration");
        let elements: Vec<_> = xml
            .split('<')
            .skip(1)
            .filter(|tag| !tag.starts_with('/'))
            .map(|tag| tag.split_once('>').expect("complete opening tag").0)
            .map(|tag| tag.trim_end_matches('/'))
            .collect();
        assert_eq!(
            elements,
            [
                "configuration",
                "title",
                "description",
                "name",
                "download_on_demand",
                "enforce_project_keys",
                "anonymous",
                "registration",
                "default_access_disabled",
                "allow_user_to_create_home_project",
                "disallow_group_creation",
                "change_password",
                "obs_url",
                "api_url",
                "hide_private_options",
                "gravatar",
                "download_url",
                "ymp_url",
                "bugzilla_url",
                "http_proxy",
                "no_proxy",
                "cleanup_after_days",
                "theme",
                "cleanup_empty_projects",
                "disable_publish_for_branches",
                "admin_email",
                "unlisted_projects_filter",
                "unlisted_projects_filter_description",
                "tos_url",
                "code_of_conduct",
                "default_tracker",
                "schedulers",
            ],
        );
    }
}
