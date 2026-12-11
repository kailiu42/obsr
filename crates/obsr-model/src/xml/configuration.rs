//! Configuration disclosed by the server at `/configuration`.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::types::Arch;

use super::serde_helpers::{UnknownXmlElement, without_unknown};

/// An instance's configuration and enabled schedulers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename = "configuration")]
pub struct Configuration {
    /// Settings in wire order. The RNG interleaves these elements, and the
    /// public API and backend need not emit them in the same order.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "without_unknown"
    )]
    pub settings: Vec<Setting>,
}

/// A typed configuration setting from the API schema or the BSXML contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Setting {
    /// Short title of this OBS instance.
    Title(String),
    /// Instance description shown on the main page.
    Description(String),
    /// Whether logged-out users may view content.
    Anonymous(OnOff),
    /// Whether users may change their own passwords.
    ChangePassword(OnOff),
    /// Whether group creation through the API is disabled.
    DisallowGroupCreation(OnOff),
    /// Whether users may create projects under their home namespace.
    AllowUserToCreateHomeProject(OnOff),
    /// Whether newly created projects are inaccessible by default.
    DefaultAccessDisabled(OnOff),
    /// Account registration policy.
    Registration(Registration),
    /// Default issue tracker.
    DefaultTracker(String),
    /// Base URL of published repositories.
    DownloadUrl(String),
    /// Public URL of the web interface.
    ObsUrl(String),
    /// API URL used by services.
    ApiUrl(String),
    /// HTTP proxy address.
    HttpProxy(String),
    /// Proxy exclusions, in the server's comma-separated format.
    NoProxy(String),
    /// Instance name, exposed in the RPM `DISTURL` macro.
    Name(String),
    /// Whether project repositories may use external package repositories.
    DownloadOnDemand(OnOff),
    /// Whether newly created projects must have a signing key.
    EnforceProjectKeys(OnOff),
    /// Whether source cleanup also deletes newly empty projects.
    CleanupEmptyProjects(OnOff),
    /// Whether package branches start with publishing disabled.
    DisablePublishForBranches(OnOff),
    /// URL prefix of one-click installation files.
    YmpUrl(String),
    /// Bugzilla URL for bugowner reports.
    BugzillaUrl(String),
    /// URL of the instance's terms of service.
    TosUrl(String),
    /// Administrative contact email.
    AdminEmail(String),
    /// Theme of the web interface.
    Theme(String),
    /// Branch cleanup delay, represented as text in the published schema.
    CleanupAfterDays(String),
    /// Whether the web interface obtains profile pictures from Gravatar.
    Gravatar(OnOff),
    /// Whether the web interface hides package and project privacy controls.
    HidePrivateOptions(OnOff),
    /// Server-provided expression matching hidden projects.
    UnlistedProjectsFilter(String),
    /// Explanation of the project listing filter.
    UnlistedProjectsFilterDescription(String),
    /// Instance code of conduct.
    CodeOfConduct(String),
    /// Build scheduler architectures.
    Schedulers(Schedulers),
    /// Legacy multi-action notification setting from BSXML.
    MultiactionNotifySupport(String),
    /// Legacy error reporting service URL from BSXML.
    ErrbitUrl(String),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for Setting {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

// `Setting` already supplies the tag in a `$value` list. Its enum-valued
// payloads must be XML text, not another externally tagged Serde enum.
macro_rules! text_setting {
    ($(#[$doc:meta])* $ty:ident { $($(#[$variant_doc:meta])* $variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum $ty {
            $($(#[$variant_doc])* $variant,)+
        }

        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(match self { $(Self::$variant => $text,)+ })
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = String::deserialize(deserializer)?;
                match value.as_str() {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(serde::de::Error::unknown_variant(&value, &[$($text),+])),
                }
            }
        }
    };
}

text_setting!(
    /// Configuration switch spelled `on` or `off`.
    OnOff {
        /// The feature is enabled.
        On = "on",
        /// The feature is disabled.
        Off = "off",
    }
);

text_setting!(
    /// Instance policy for self-service account registration.
    Registration {
        /// Allow users to register directly.
        Allow = "allow",
        /// Require approval for new registrations.
        Confirmation = "confirmation",
        /// Require an administrator to create accounts.
        Deny = "deny",
    }
);

/// Architectures for which the instance can schedule builds.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Schedulers {
    /// Enabled architectures.
    #[serde(rename = "arch", default, skip_serializing_if = "Vec::is_empty")]
    pub arches: Vec<Arch>,
}
