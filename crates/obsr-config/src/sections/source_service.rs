use std::{fmt, net::IpAddr};

use obsr_model::service::{
    ServiceParameterError, ServicePlan, ServiceProgram, ServiceSelection, ServiceStep,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{Duration, names};
use crate::{Validate, ValidationIssues};

const MAX_LIMITS: SourceServiceLimits = SourceServiceLimits {
    step_cpu_millis: 1_000,
    step_memory_bytes: 1 << 30,
    step_pids: 128,
    step_timeout: Duration::from_secs(300),
    max_steps: 16,
    run_timeout: Duration::from_secs(900),
    scratch_bytes: 2 << 30,
    output_bytes: 1 << 30,
    output_files: 4_096,
};

/// Execution ceilings that an installation may lower, but cannot raise.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct SourceServiceLimits {
    /// Per-step CPU limit in millicores, at most 1000 (one CPU).
    #[schemars(range(min = 1, max = MAX_LIMITS.step_cpu_millis))]
    pub step_cpu_millis: u16,
    /// Per-step memory limit in bytes, at most 1 GiB.
    #[schemars(range(min = 1, max = MAX_LIMITS.step_memory_bytes))]
    pub step_memory_bytes: u64,
    /// Per-step process limit, at most 128.
    #[schemars(range(min = 1, max = MAX_LIMITS.step_pids))]
    pub step_pids: u16,
    /// Per-step wall-clock limit, positive and at most 300s.
    pub step_timeout: Duration,
    /// Maximum selected steps per run, at most 16.
    #[schemars(range(min = 1, max = MAX_LIMITS.max_steps))]
    pub max_steps: u8,
    /// Total run wall-clock limit, positive and at most 900s.
    pub run_timeout: Duration,
    /// Temporary workspace limit per run in bytes, at most 2 GiB.
    #[schemars(range(min = 1, max = MAX_LIMITS.scratch_bytes))]
    pub scratch_bytes: u64,
    /// Total output limit per run in bytes, at most 1 GiB.
    #[schemars(range(min = 1, max = MAX_LIMITS.output_bytes))]
    pub output_bytes: u64,
    /// Maximum output files per run, at most 4096.
    #[schemars(range(min = 1, max = MAX_LIMITS.output_files))]
    pub output_files: u16,
}

impl Default for SourceServiceLimits {
    fn default() -> Self {
        MAX_LIMITS
    }
}

impl SourceServiceLimits {
    fn validate(&self, issues: &mut ValidationIssues) {
        for (field, value, max) in [
            (
                "step_cpu_millis",
                u64::from(self.step_cpu_millis),
                u64::from(MAX_LIMITS.step_cpu_millis),
            ),
            (
                "step_memory_bytes",
                self.step_memory_bytes,
                MAX_LIMITS.step_memory_bytes,
            ),
            (
                "step_pids",
                u64::from(self.step_pids),
                u64::from(MAX_LIMITS.step_pids),
            ),
            (
                "max_steps",
                u64::from(self.max_steps),
                u64::from(MAX_LIMITS.max_steps),
            ),
            (
                "scratch_bytes",
                self.scratch_bytes,
                MAX_LIMITS.scratch_bytes,
            ),
            ("output_bytes", self.output_bytes, MAX_LIMITS.output_bytes),
            (
                "output_files",
                u64::from(self.output_files),
                u64::from(MAX_LIMITS.output_files),
            ),
        ] {
            if value == 0 || value > max {
                issues.add(
                    format!("source_service.limits.{field}"),
                    "must be positive and no greater than the platform limit",
                );
            }
        }
        for (field, value, max) in [
            ("step_timeout", self.step_timeout, MAX_LIMITS.step_timeout),
            ("run_timeout", self.run_timeout, MAX_LIMITS.run_timeout),
        ] {
            if value.as_std().is_zero() || value > max {
                issues.add(
                    format!("source_service.limits.{field}"),
                    "must be positive and no greater than the platform limit",
                );
            }
        }
    }
}

/// Explicit, proxy-only external network policy for `download_files`.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceServiceEgress {
    /// HTTPS address of the deployment's dedicated egress proxy, with no path or credentials.
    proxy_url: HttpsOrigin,
    /// Exact HTTPS origin allowlist, including ports; no patterns or IP literals.
    #[schemars(length(min = 1))]
    allowed_origins: Vec<HttpsOrigin>,
}

impl SourceServiceEgress {
    /// The only outbound proxy a download step may use.
    #[must_use]
    pub fn proxy_url(&self) -> &Url {
        &self.proxy_url.0
    }

    /// Approved origins; the proxy must still check redirects and actual destination addresses.
    pub fn allowed_origins(&self) -> impl ExactSizeIterator<Item = &Url> {
        self.allowed_origins.iter().map(|origin| &origin.0)
    }

    fn validate(&self, issues: &mut ValidationIssues) {
        const FIELD: &str = "source_service.download_egress.allowed_origins";
        if self.allowed_origins.is_empty() {
            issues.add(FIELD, "must contain at least one allowed HTTPS origin");
        }
        for (index, origin) in self.allowed_origins().enumerate() {
            if !origin.host_str().is_some_and(|host| {
                host.contains('.')
                    && names::is_dns_subdomain(host)
                    && host.parse::<IpAddr>().is_err()
            }) {
                issues.add(
                    format!("{FIELD}[{index}]"),
                    "must use an exact DNS hostname, not an IP address or wildcard",
                );
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(try_from = "String")]
struct HttpsOrigin(Url);

impl TryFrom<String> for HttpsOrigin {
    type Error = &'static str;

    fn try_from(input: String) -> Result<Self, Self::Error> {
        const REASON: &str =
            "must be an HTTPS origin without a path, credentials, query, or fragment";
        let (scheme, rest) = input.split_once("://").ok_or(REASON)?;
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        // Check the raw authority before URL normalization can hide empty userinfo or paths.
        if !scheme.eq_ignore_ascii_case("https")
            || authority.is_empty()
            || authority.contains(['@', '/', '\\', '?', '#'])
            || authority
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(REASON);
        }
        let url = Url::parse(&input).map_err(|_| REASON)?;
        if url.port() == Some(0) {
            return Err("port must be nonzero");
        }
        Ok(Self(url))
    }
}

/// Installation policy for the fixed source service programs.
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceServicePolicy {
    /// Programs disabled in all modes, including modes that would not run on the server.
    #[serde(default)]
    #[schemars(
        with = "Vec<String>",
        extend("items" = {"type": "string", "enum": ServiceProgram::ALL.map(ServiceProgram::name)})
    )]
    disabled_programs: Vec<ServiceProgram>,
    /// Resource ceilings applied to isolated steps and to the run as a whole.
    #[serde(default)]
    limits: SourceServiceLimits,
    /// No download egress is authorized when this setting is absent.
    download_egress: Option<SourceServiceEgress>,
}

impl Validate for SourceServicePolicy {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.limits.validate(issues);
        if let Some(egress) = &self.download_egress {
            egress.validate(issues);
        }
    }
}

impl SourceServicePolicy {
    /// Resource ceilings that the executor must enforce in the sandbox.
    #[must_use]
    pub fn limits(&self) -> &SourceServiceLimits {
        &self.limits
    }

    /// Check every step against the installation policy before selecting server steps in order.
    ///
    /// Policy disables apply to known programs even when not selected. Selected steps must
    /// satisfy the fixed execution contracts. Egress approval is required only for steps
    /// that would actually start a server-side download.
    ///
    /// # Errors
    ///
    /// Rejects disabled programs, invalid selected steps, selected downloads without proxy
    /// policy, and oversized runs.
    pub fn select_server_steps<'a>(
        &'a self,
        plan: &'a ServicePlan,
    ) -> Result<impl Iterator<Item = ApprovedSourceServiceStep<'a>> + 'a, SourceServicePolicyError>
    {
        let selection = ServiceSelection::Server;
        let mut approved = Vec::new();
        let mut unauthorized_download = None;
        for (index, step) in plan.steps().iter().enumerate() {
            let position = index + 1;
            let selected = selection.includes(step.mode);
            let program = if selected {
                Some(step.validate_program().map_err(|source| {
                    SourceServicePolicyError::InvalidSelectedStep { position, source }
                })?)
            } else {
                step.program()
            };
            let Some(program) = program else {
                // Only unselected definitions can lack a fixed program.
                continue;
            };
            if self.disabled_programs.contains(&program) {
                return Err(SourceServicePolicyError::DisabledProgram { position, program });
            }
            if selected {
                let download_egress = if program == ServiceProgram::DownloadFiles {
                    if self.download_egress.is_none() {
                        unauthorized_download.get_or_insert(position);
                    }
                    self.download_egress.as_ref()
                } else {
                    None
                };
                approved.push(ApprovedSourceServiceStep {
                    step,
                    program,
                    download_egress,
                });
            }
        }

        if approved.len() > usize::from(self.limits.max_steps) {
            return Err(SourceServicePolicyError::StepLimit {
                limit: self.limits.max_steps,
            });
        }
        if let Some(position) = unauthorized_download {
            return Err(SourceServicePolicyError::DownloadEgressRequired { position });
        }
        Ok(approved.into_iter())
    }
}

/// One approved step, bound to a fixed program and its own capabilities.
#[derive(Clone, Copy)]
pub struct ApprovedSourceServiceStep<'a> {
    step: &'a ServiceStep,
    program: ServiceProgram,
    download_egress: Option<&'a SourceServiceEgress>,
}

impl fmt::Debug for ApprovedSourceServiceStep<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovedSourceServiceStep")
            .field("program", &self.program)
            .field("mode", &self.step.mode)
            .finish_non_exhaustive()
    }
}

impl<'a> ApprovedSourceServiceStep<'a> {
    /// Original program, mode, and ordered parameters.
    #[must_use]
    pub fn step(&self) -> &'a ServiceStep {
        self.step
    }

    /// Fixed executable path in the approved source service image, not on the host.
    #[must_use]
    pub fn executable(&self) -> &'static str {
        match self.program {
            ServiceProgram::DownloadFiles => "/usr/lib/obs/service/download_files",
            ServiceProgram::VerifyFile => "/usr/lib/obs/service/verify_file",
            ServiceProgram::Recompress => "/usr/lib/obs/service/recompress",
            ServiceProgram::SetVersion => "/usr/lib/obs/service/set_version",
            ServiceProgram::ExtractFile => "/usr/lib/obs/service/extract_file",
        }
    }

    /// The proxy authorization for `download_files` only; all other steps are offline.
    #[must_use]
    pub fn download_egress(&self) -> Option<&'a SourceServiceEgress> {
        self.download_egress
    }
}

/// A rejected plan; no submitted parameter names or values are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SourceServicePolicyError {
    /// A program was disabled by the installation.
    DisabledProgram {
        /// One-based position in the original plan.
        position: usize,
        /// Fixed program name.
        program: ServiceProgram,
    },
    /// A selected step does not meet a fixed execution contract.
    InvalidSelectedStep {
        /// One-based position in the original plan.
        position: usize,
        /// Redacted reason the step cannot run.
        source: ServiceParameterError,
    },
    /// A selected `download_files` step has no proxy policy.
    DownloadEgressRequired {
        /// One-based position in the original plan.
        position: usize,
    },
    /// Too many steps were selected for one run.
    StepLimit {
        /// Configured maximum number of selected steps.
        limit: u8,
    },
}

impl fmt::Display for SourceServicePolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisabledProgram { position, program } => {
                write!(f, "service {position} ({program}) is disabled by policy")
            }
            Self::InvalidSelectedStep { position, source } => {
                write!(f, "service {position} cannot run: {source}")
            }
            Self::DownloadEgressRequired { position } => {
                write!(
                    f,
                    "service {position} (download_files) requires approved proxy egress"
                )
            }
            Self::StepLimit { limit } => {
                write!(f, "run exceeds the limit of {limit} selected steps")
            }
        }
    }
}

impl std::error::Error for SourceServicePolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSelectedStep { source, .. } => Some(source),
            _ => None,
        }
    }
}
