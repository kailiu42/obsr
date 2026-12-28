//! Source service identities, ordered plans, mode selection and program contracts.

use std::fmt::{self, Display};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use thiserror::Error;

use crate::types::Md5;

mod program;

pub use program::{ServiceParameterError, ServiceParameterSpec, ServiceProgram, ServiceValueKind};

/// Maximum byte length of a service XML document or combined plan text.
pub const MAX_SERVICE_BYTES: usize = 1024 * 1024;
/// Maximum number of steps in an individual document or combined plan.
pub const MAX_SERVICE_STEPS: usize = 64;
/// Maximum total number of parameters, counting repeated parameters individually.
pub const MAX_SERVICE_PARAMS: usize = 1024;

/// Stable identity of a persisted source service run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "i64", into = "i64")]
pub struct ServiceRunId(i64);

impl ServiceRunId {
    /// Wraps a database run ID.
    ///
    /// # Errors
    ///
    /// Rejects zero and negative IDs.
    pub const fn new(value: i64) -> Result<Self, InvalidServiceRunId> {
        if value <= 0 {
            return Err(InvalidServiceRunId);
        }
        Ok(Self(value))
    }

    /// Returns the positive database ID.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl TryFrom<i64> for ServiceRunId {
    type Error = InvalidServiceRunId;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ServiceRunId> for i64 {
    fn from(value: ServiceRunId) -> Self {
        value.get()
    }
}

impl Display for ServiceRunId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}

/// A service run ID was zero or negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("service run ID must be positive")]
pub struct InvalidServiceRunId;

/// The `/SERVICE` manifest value and key of the expanded source tree.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ServiceMark(pub Md5);

impl ServiceMark {
    /// Returns the lowercase manifest checksum.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Display for ServiceMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.0, f)
    }
}

impl FromStr for ServiceMark {
    type Err = crate::types::NameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.parse().map(Self)
    }
}

/// A syntactically valid service name, not an authorization to execute it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ServiceName(String);

impl ServiceName {
    /// Returns the service name as used in the XML and generated file prefix.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ServiceName {
    type Error = InvalidServiceName;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        check_service_name(&value)?;
        Ok(Self(value))
    }
}

impl FromStr for ServiceName {
    type Err = InvalidServiceName;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        check_service_name(value)?;
        Ok(Self(value.to_owned()))
    }
}

impl Display for ServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn check_service_name(name: &str) -> Result<(), InvalidServiceName> {
    if name.len() > 200
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(InvalidServiceName);
    }
    Ok(())
}

/// A service name is empty or not a simple executable name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid source service name")]
pub struct InvalidServiceName;

/// OBS service mode. The default is expressed by omitting the attribute.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceMode {
    /// Run on the server and during normal local runs.
    #[default]
    #[serde(skip)]
    Default,
    /// Run on the server and locally, including before a commit.
    TryLocal,
    /// Run locally, including before a commit.
    LocalOnly,
    /// Run on the server, or explicitly with `localrun` or `runall`.
    ServerOnly,
    /// Run locally only with `manualrun` or `runall`.
    Manual,
    /// Legacy explicit mode selected with `disabledrun` or `runall`.
    Disabled,
    /// Retained for the build environment; not a source-queue step.
    BuildTime,
}

impl ServiceMode {
    /// Returns the attribute value, or `None` if the attribute must be omitted.
    #[must_use]
    pub const fn as_attribute(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::TryLocal => Some("trylocal"),
            Self::LocalOnly => Some("localonly"),
            Self::ServerOnly => Some("serveronly"),
            Self::Manual => Some("manual"),
            Self::Disabled => Some("disabled"),
            Self::BuildTime => Some("buildtime"),
        }
    }

    fn is_default(&self) -> bool {
        *self == Self::Default
    }
}

impl FromStr for ServiceMode {
    type Err = InvalidServiceMode;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "trylocal" => Ok(Self::TryLocal),
            "localonly" => Ok(Self::LocalOnly),
            "serveronly" => Ok(Self::ServerOnly),
            "manual" => Ok(Self::Manual),
            "disabled" => Ok(Self::Disabled),
            "buildtime" => Ok(Self::BuildTime),
            "default" => Err(InvalidServiceMode::ExplicitDefault),
            _ => Err(InvalidServiceMode::Unknown),
        }
    }
}

/// A mode attribute did not match the OBS wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum InvalidServiceMode {
    /// Default mode must be represented by omitting the attribute.
    #[error("omit the mode attribute to use the default source service mode")]
    ExplicitDefault,
    /// The attribute contains an unknown mode.
    #[error("unknown source service mode")]
    Unknown,
}

/// Which source service command selects from a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceSelection {
    /// Normal submission and explicit remote runs.
    Server,
    /// Normal local service run and pre-build source preparation.
    Local,
    /// Local execution before committing sources.
    PreCommit,
    /// Explicit `manualrun`.
    ManualRun,
    /// Explicit `disabledrun`.
    DisabledRun,
    /// Explicit `localrun`, including otherwise server-only steps.
    LocalRun,
    /// Explicit `runall`, including build-time definitions.
    RunAll,
}

impl ServiceSelection {
    /// Whether a step in the given mode is selected by this command.
    #[must_use]
    pub const fn includes(self, mode: ServiceMode) -> bool {
        use ServiceMode::{Default, Disabled, LocalOnly, Manual, ServerOnly, TryLocal};
        match self {
            Self::Server => matches!(mode, Default | TryLocal | ServerOnly),
            Self::Local => matches!(mode, Default | TryLocal | LocalOnly),
            Self::PreCommit => matches!(mode, TryLocal | LocalOnly),
            Self::ManualRun => matches!(mode, Manual),
            Self::DisabledRun => matches!(mode, Disabled),
            Self::LocalRun => matches!(mode, Default | TryLocal | LocalOnly | ServerOnly),
            Self::RunAll => true,
        }
    }
}

/// One parameter occurrence, in the order it was declared.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceParam {
    /// Parameter name, without the argument's `--` prefix.
    pub name: String,
    /// Decoded text, passed as one argument rather than shell input.
    pub value: String,
}

impl fmt::Debug for ServiceParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceParam").finish_non_exhaustive()
    }
}

/// One service invocation, before whole-plan validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceStep {
    /// Executable name.
    pub name: ServiceName,
    /// Selection mode, omitted from the wire representation for default mode.
    #[serde(default, skip_serializing_if = "ServiceMode::is_default")]
    pub mode: ServiceMode,
    /// Ordered parameters. Repeatable parameters appear as separate entries.
    #[serde(default)]
    pub params: Vec<ServiceParam>,
}

/// An immutable, bounded plan validated against the source service definition contracts.
///
/// Its JSON representation is an array in execution order, not a map keyed by service
/// names. All steps are checked, even when not selected by a particular command.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ServicePlan(Vec<ServiceStep>);

impl ServicePlan {
    /// Validates an ordered plan, including combined plans built from multiple definitions.
    ///
    /// # Errors
    ///
    /// Rejects plans exceeding the structural bounds or containing unsupported services
    /// or invalid parameters.
    pub fn new(steps: Vec<ServiceStep>) -> Result<Self, ServicePlanError> {
        Self::validate(steps, ServiceStep::validate_definition)
    }

    pub(crate) fn from_project_steps(steps: Vec<ServiceStep>) -> Result<Self, ServicePlanError> {
        Self::validate(steps, |step| step.validate_program().map(|_| ()))
    }

    fn validate(
        steps: Vec<ServiceStep>,
        validate_step: impl Fn(&ServiceStep) -> Result<(), ServiceParameterError>,
    ) -> Result<Self, ServicePlanError> {
        if steps.len() > MAX_SERVICE_STEPS {
            return Err(ServicePlanError::TooManySteps);
        }

        let mut param_count = 0;
        let mut text_bytes = 0;
        for (index, step) in steps.iter().enumerate() {
            param_count += step.params.len();
            if param_count > MAX_SERVICE_PARAMS {
                return Err(ServicePlanError::TooManyParameters);
            }
            text_bytes += step.name.as_str().len() + step.mode.as_attribute().map_or(0, str::len);
            text_bytes += step
                .params
                .iter()
                .map(|p| p.name.len() + p.value.len())
                .sum::<usize>();
            if text_bytes > MAX_SERVICE_BYTES {
                return Err(ServicePlanError::TooMuchText);
            }
            if let Err(source) = validate_step(step) {
                return Err(ServicePlanError::Step {
                    position: index + 1,
                    service: step.name.clone(),
                    source,
                });
            }
        }
        Ok(Self(steps))
    }

    /// Returns all steps in declaration order, including unselected or build-time steps.
    #[must_use]
    pub fn steps(&self) -> &[ServiceStep] {
        &self.0
    }

    /// Consumes the validated plan so callers can combine it with other definitions.
    #[must_use]
    pub fn into_steps(self) -> Vec<ServiceStep> {
        self.0
    }

    /// Iterates over the selected steps without changing their relative order.
    pub fn selected(&self, selection: ServiceSelection) -> impl Iterator<Item = &ServiceStep> {
        self.steps()
            .iter()
            .filter(move |step| selection.includes(step.mode))
    }
}

impl TryFrom<Vec<ServiceStep>> for ServicePlan {
    type Error = ServicePlanError;

    fn try_from(steps: Vec<ServiceStep>) -> Result<Self, Self::Error> {
        Self::new(steps)
    }
}

impl<'de> Deserialize<'de> for ServicePlan {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Serde's shape errors can include submitted data, such as wrong-type values.
        let steps = Vec::<ServiceStep>::deserialize(deserializer)
            .map_err(|_| D::Error::custom("invalid source service plan shape"))?;
        Self::new(steps).map_err(D::Error::custom)
    }
}

/// A plan could not be frozen under the shared source service contract.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ServicePlanError {
    /// The plan exceeds the limit on total steps.
    #[error("source service plan exceeds {MAX_SERVICE_STEPS} steps")]
    TooManySteps,
    /// The plan exceeds the limit on total parameter occurrences.
    #[error("source service plan exceeds {MAX_SERVICE_PARAMS} parameters")]
    TooManyParameters,
    /// The combined decoded text exceeds the plan byte limit.
    #[error("source service plan text exceeds {MAX_SERVICE_BYTES} bytes")]
    TooMuchText,
    /// One step violated its definition contract.
    #[error("source service {position} ({service}): {source}")]
    Step {
        /// One-based position of the step.
        position: usize,
        /// Service executable name.
        service: ServiceName,
        /// A reason that does not expose parameter values.
        source: ServiceParameterError,
    },
}
