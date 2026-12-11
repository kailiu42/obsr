//! Package build requirements described by upstream `constraints.rng`.

use serde::{Deserialize, Serialize};

use crate::types::Arch;

use super::serde_helpers::{UnknownXmlElement, booltf};

/// Worker requirements and architecture/package-specific overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "constraints")]
#[non_exhaustive]
pub struct Constraints {
    /// Generic requirements in document order.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::serde_helpers::without_unknown"
    )]
    pub rules: Vec<Constraint>,
    /// Overrides applied in document order.
    #[serde(rename = "overwrite", default, skip_serializing_if = "Vec::is_empty")]
    pub overwrites: Vec<ConstraintOverwrite>,
}

/// One worker requirement, valid at the root or under an `<overwrite>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Constraint {
    /// Match or exclude a worker label.
    HostLabel(ConstraintText),
    /// Match or exclude a sandbox.
    Sandbox(SandboxConstraint),
    /// Match a Linux kernel version or flavor.
    Linux(LinuxConstraint),
    /// Match physical hardware or available build resources.
    Hardware(HardwareConstraints),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for Constraint {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// A set of replacement requirements scoped to specific jobs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConstraintOverwrite {
    /// Architectures and/or package names to which this override applies.
    pub conditions: ConstraintConditions,
    /// Replacement requirements in document order.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::serde_helpers::without_unknown"
    )]
    pub rules: Vec<Constraint>,
}

/// Filters for an override; an empty list does not restrict that dimension.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConstraintConditions {
    /// Match any of these architectures.
    #[serde(rename = "arch", default, skip_serializing_if = "Vec::is_empty")]
    pub arches: Vec<Arch>,
    /// Match any of these package container names.
    #[serde(rename = "package", default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
}

/// A text requirement, optionally negated, for a host label or CPU flag.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConstraintText {
    /// Whether a match should exclude rather than admit the worker.
    #[serde(
        rename = "@exclude",
        default,
        skip_serializing_if = "Option::is_none",
        with = "booltf"
    )]
    pub exclude: Option<bool>,
    /// Host label or CPU flag to match.
    #[serde(rename = "$text", default)]
    pub name: String,
}

/// The sandbox available to a worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Sandbox {
    /// `chroot` sandbox.
    Chroot,
    /// Linux container.
    Lxc,
    /// KVM virtual machine.
    Kvm,
    /// Xen virtual machine.
    Xen,
    /// Any worker sandbox accepted as secure.
    Secure,
}

/// Match or exclude a sandbox kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SandboxConstraint {
    /// Whether workers using this sandbox are excluded.
    #[serde(
        rename = "@exclude",
        default,
        skip_serializing_if = "Option::is_none",
        with = "booltf"
    )]
    pub exclude: Option<bool>,
    /// Sandbox kind to match.
    #[serde(rename = "$text")]
    pub kind: Sandbox,
}

impl SandboxConstraint {
    /// Requires the given sandbox, with no explicit exclusion flag.
    #[must_use]
    pub fn new(kind: Sandbox) -> Self {
        Self {
            exclude: None,
            kind,
        }
    }
}

/// Linux kernel requirements.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LinuxConstraint {
    /// Optional lower and upper kernel version bounds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<KernelVersionConstraint>,
    /// Required kernel flavor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flavor: Option<String>,
}

/// Textual kernel version bounds compared according to OBS version semantics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct KernelVersionConstraint {
    /// Inclusive upper bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<String>,
    /// Inclusive lower bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min: Option<String>,
}

/// Hardware requirements, retaining the schema's interleaved child order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HardwareConstraints {
    /// Hardware requirements in document order.
    #[serde(
        rename = "$value",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::serde_helpers::without_unknown"
    )]
    pub rules: Vec<HardwareConstraint>,
}

/// One worker hardware requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum HardwareConstraint {
    /// Required or excluded CPU flags.
    Cpu(CpuConstraint),
    /// Minimum processor count, in the schema's unbounded integer notation.
    Processors(String),
    /// Minimum job slots, in the schema's unbounded integer notation.
    Jobs(String),
    /// Minimum disk space.
    Disk(ResourceSize),
    /// Minimum RAM plus swap.
    Memory(ResourceSize),
    /// Minimum RAM plus swap per job slot.
    #[serde(rename = "memoryperjob")]
    MemoryPerJob(ResourceSize),
    /// Minimum physical RAM.
    #[serde(rename = "physicalmemory")]
    PhysicalMemory(ResourceSize),
    #[doc(hidden)]
    #[serde(other, skip_serializing)]
    Unknown,
}

impl UnknownXmlElement for HardwareConstraint {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// CPU features required by the build, including synthetic architecture levels.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CpuConstraint {
    /// Feature names and their exclusion flags.
    #[serde(rename = "flag", default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<ConstraintText>,
}

/// Size wrapper used for disk, memory, memory per job, and physical memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ResourceSize {
    /// Magnitude and unit in the nested `<size>` element.
    pub size: ConstraintSize,
}

impl From<ConstraintSize> for ResourceSize {
    fn from(size: ConstraintSize) -> Self {
        Self { size }
    }
}

/// A resource magnitude and its binary unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConstraintSize {
    /// Binary unit in which the resource size is expressed.
    #[serde(rename = "@unit")]
    pub unit: ConstraintSizeUnit,
    /// XML Schema float notation, retained without rounding or rewriting.
    #[serde(rename = "$text")]
    pub magnitude: String,
}

impl ConstraintSize {
    /// Creates a resource size from its unit and XML Schema float notation.
    #[must_use]
    pub fn new(unit: ConstraintSizeUnit, magnitude: String) -> Self {
        Self { unit, magnitude }
    }
}

/// Binary size units accepted by `obs.rng`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ConstraintSizeUnit {
    /// Kibibytes.
    #[serde(rename = "K")]
    KiB,
    /// Mebibytes.
    #[serde(rename = "M")]
    MiB,
    /// Gibibytes.
    #[serde(rename = "G")]
    GiB,
    /// Tebibytes.
    #[serde(rename = "T")]
    TiB,
}
