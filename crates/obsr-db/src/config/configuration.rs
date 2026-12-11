use std::future::Future;

use obsr_model::types::{Arch, NameError};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::architectures::{self, Architecture, ArchitectureAvailability};

/// Persistent OBS instance settings; account registration and password policy are not stored here.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Configuration {
    /// Administrative contact address.
    pub admin_email: Option<String>,
    /// Whether users can create their own home projects.
    pub allow_user_to_create_home_project: bool,
    /// Whether anonymous requests can access public content.
    pub anonymous: bool,
    /// Instance API URL.
    pub api_url: Option<String>,
    /// Issue tracker URL used for bug reports.
    pub bugzilla_url: Option<String>,
    /// Age in days after which branches can be cleaned up.
    pub cleanup_after_days: Option<i32>,
    /// Whether branch cleanup also removes newly empty projects.
    pub cleanup_empty_projects: bool,
    /// Instance code of conduct.
    pub code_of_conduct: Option<String>,
    /// Name of the instance contact.
    pub contact_name: Option<String>,
    /// URL for contacting the instance operator.
    pub contact_url: Option<String>,
    /// When this singleton was created.
    pub created_at: OffsetDateTime,
    /// Whether newly created projects are inaccessible by default.
    pub default_access_disabled: bool,
    /// Identifier of the default issue tracker.
    pub default_tracker: Option<String>,
    /// Instance description displayed to users.
    pub description: String,
    /// Whether new branches start with publishing disabled.
    pub disable_publish_for_branches: bool,
    /// Whether creation of user-managed groups is disabled.
    pub disallow_group_creation: bool,
    /// Whether build repositories may use external binary repositories.
    pub download_on_demand: bool,
    /// Base URL of published repositories.
    pub download_url: Option<String>,
    /// Whether newly created projects must have signing keys.
    pub enforce_project_keys: bool,
    /// Whether to obtain profile pictures from Gravatar.
    pub gravatar: bool,
    /// Whether to hide project and package privacy controls.
    pub hide_private_options: bool,
    /// Proxy for outbound HTTP requests.
    pub http_proxy: Option<String>,
    /// Instance name used in generated package metadata.
    pub name: String,
    /// Comma-separated proxy exclusions.
    pub no_proxy: Option<String>,
    /// Public URL of the web interface.
    pub obs_url: Option<String>,
    /// Web interface theme name.
    pub theme: Option<String>,
    /// Title displayed to users.
    pub title: String,
    /// Terms of service URL.
    pub tos_url: Option<String>,
    /// Expression matching projects hidden from listings.
    pub unlisted_projects_filter: Option<String>,
    /// User-visible explanation of the project listing filter.
    pub unlisted_projects_filter_description: Option<String>,
    /// When the settings were last updated.
    pub updated_at: OffsetDateTime,
    /// URL prefix for one-click installation files.
    pub ymp_url: Option<String>,
}

/// Failures reading or changing instance settings.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The seeded configuration singleton is absent.
    #[error("instance configuration is missing")]
    MissingConfiguration,
    /// The named architecture is not in the catalog.
    #[error("unknown architecture")]
    UnknownArch,
    /// A stored architecture name cannot be represented by [`Arch`].
    #[error("invalid stored architecture: {0}")]
    InvalidArch(#[from] NameError),
    /// A database operation failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Reads and writes the instance singleton and architecture catalog.
pub trait ConfigurationRepository: Send + Sync {
    /// Reads the currently persisted settings.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::MissingConfiguration`] if the singleton is absent.
    fn get(
        &self,
        conn: &mut PgConnection,
    ) -> impl Future<Output = Result<Configuration, ConfigError>> + Send;

    /// Replaces the settings. The database maintains both timestamps.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::MissingConfiguration`] if the singleton is absent.
    fn update(
        &self,
        tx: &mut PgTransaction<'_>,
        settings: &Configuration,
    ) -> impl Future<Output = Result<(), ConfigError>> + Send;

    /// Lists the full architecture catalog in bytewise name order, including unavailable entries.
    ///
    /// # Errors
    ///
    /// Returns an error if the catalog cannot be read or contains an invalid name.
    fn list_architectures(
        &self,
        conn: &mut PgConnection,
    ) -> impl Future<Output = Result<Vec<Architecture>, ConfigError>> + Send;

    /// Changes scheduling availability without inserting or removing architectures.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::UnknownArch`] if `name` is not catalogued.
    fn set_available(
        &self,
        tx: &mut PgTransaction<'_>,
        name: &Arch,
        availability: ArchitectureAvailability,
    ) -> impl Future<Output = Result<(), ConfigError>> + Send;
}

/// Stateless PostgreSQL implementation of [`ConfigurationRepository`].
#[derive(Debug, Default, Clone, Copy)]
pub struct PgConfiguration;

impl ConfigurationRepository for PgConfiguration {
    async fn get(&self, conn: &mut PgConnection) -> Result<Configuration, ConfigError> {
        sqlx::query_as!(
            Configuration,
            "SELECT admin_email, allow_user_to_create_home_project, anonymous, api_url,
                    bugzilla_url, cleanup_after_days, cleanup_empty_projects, code_of_conduct,
                    contact_name, contact_url, created_at, default_access_disabled, default_tracker,
                    description, disable_publish_for_branches, disallow_group_creation,
                    download_on_demand, download_url, enforce_project_keys, gravatar,
                    hide_private_options, http_proxy, name, no_proxy, obs_url, theme, title, tos_url,
                    unlisted_projects_filter, unlisted_projects_filter_description, updated_at,
                    ymp_url
             FROM configuration WHERE singleton",
        )
        .fetch_optional(conn)
        .await?
        .ok_or(ConfigError::MissingConfiguration)
    }

    async fn update(
        &self,
        tx: &mut PgTransaction<'_>,
        settings: &Configuration,
    ) -> Result<(), ConfigError> {
        let changed = sqlx::query!(
            "UPDATE configuration
             SET admin_email = $1, allow_user_to_create_home_project = $2, anonymous = $3,
                 api_url = $4, bugzilla_url = $5, cleanup_after_days = $6, cleanup_empty_projects = $7,
                 code_of_conduct = $8, contact_name = $9, contact_url = $10, default_access_disabled = $11,
                 default_tracker = $12, description = $13, disable_publish_for_branches = $14,
                 disallow_group_creation = $15, download_on_demand = $16, download_url = $17,
                 enforce_project_keys = $18, gravatar = $19, hide_private_options = $20, http_proxy = $21,
                 name = $22, no_proxy = $23, obs_url = $24, theme = $25, title = $26, tos_url = $27,
                 unlisted_projects_filter = $28, unlisted_projects_filter_description = $29,
                 ymp_url = $30, updated_at = now()
             WHERE singleton",
            settings.admin_email.as_deref(),
            settings.allow_user_to_create_home_project,
            settings.anonymous,
            settings.api_url.as_deref(),
            settings.bugzilla_url.as_deref(),
            settings.cleanup_after_days,
            settings.cleanup_empty_projects,
            settings.code_of_conduct.as_deref(),
            settings.contact_name.as_deref(),
            settings.contact_url.as_deref(),
            settings.default_access_disabled,
            settings.default_tracker.as_deref(),
            settings.description,
            settings.disable_publish_for_branches,
            settings.disallow_group_creation,
            settings.download_on_demand,
            settings.download_url.as_deref(),
            settings.enforce_project_keys,
            settings.gravatar,
            settings.hide_private_options,
            settings.http_proxy.as_deref(),
            settings.name,
            settings.no_proxy.as_deref(),
            settings.obs_url.as_deref(),
            settings.theme.as_deref(),
            settings.title,
            settings.tos_url.as_deref(),
            settings.unlisted_projects_filter.as_deref(),
            settings.unlisted_projects_filter_description.as_deref(),
            settings.ymp_url.as_deref(),
        )
        .execute(&mut **tx)
        .await?;
        if changed.rows_affected() == 0 {
            return Err(ConfigError::MissingConfiguration);
        }
        Ok(())
    }

    async fn list_architectures(
        &self,
        conn: &mut PgConnection,
    ) -> Result<Vec<Architecture>, ConfigError> {
        architectures::list(conn).await
    }

    async fn set_available(
        &self,
        tx: &mut PgTransaction<'_>,
        name: &Arch,
        availability: ArchitectureAvailability,
    ) -> Result<(), ConfigError> {
        architectures::set_available(tx, name, availability).await
    }
}
