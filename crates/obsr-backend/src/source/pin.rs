use obsr_model::types::{PackageName, ProjectName, Sha256, SrcMd5};
use obsr_storage_client::v1 as wire;
use serde::{Deserialize, Serialize};

/// Replay identity for a pure source directory. A pin is not an authorization grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourcePin {
    /// An immutable tree already stored for the root package.
    Stored(StoredTreePin),
    /// A tree resolved by the pure expansion engine.
    Expanded(ExpansionPin),
}

/// Identity of a stored tree within a particular root package instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredTreePin {
    /// Stable root package ID.
    pub package_id: i64,
    /// Immutable tree digest, including when the directory reports `upload`.
    pub srcmd5: SrcMd5,
}

/// Identity of an immutable source expansion. A pin is not an authorization grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpansionPin {
    /// Raw digest of the selected root revision.
    pub srcmd5: SrcMd5,
    /// Stable root package ID.
    pub package_id: i64,
    /// Expanded digest, suitable as the directory ETag.
    pub xsrcmd5: SrcMd5,
    /// Visibility observations used to detect changes at replay.
    pub authorization: Sha256,
    /// Resolved hops from root to leaf.
    pub hops: Vec<HopPin>,
}

/// Immutable tree selected on a single link hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HopPin {
    /// Project owning the selected target.
    pub project: ProjectName,
    /// Target package name.
    pub package: PackageName,
    /// Stable target package ID, absent if the link permits a missing target.
    pub package_id: Option<i64>,
    /// Target source digest used in the expansion.
    pub tree: SrcMd5,
}

impl From<wire::ExpansionPin> for ExpansionPin {
    fn from(pin: wire::ExpansionPin) -> Self {
        Self {
            srcmd5: pin.srcmd5,
            package_id: pin.package_id,
            xsrcmd5: pin.xsrcmd5,
            authorization: pin.authorization,
            hops: pin
                .hops
                .into_iter()
                .map(|hop| HopPin {
                    project: hop.project,
                    package: hop.package,
                    package_id: hop.package_id,
                    tree: hop.tree,
                })
                .collect(),
        }
    }
}

impl ExpansionPin {
    pub(super) fn wire(&self) -> wire::ExpansionPin {
        wire::ExpansionPin {
            srcmd5: self.srcmd5.clone(),
            package_id: self.package_id,
            xsrcmd5: self.xsrcmd5.clone(),
            authorization: self.authorization.clone(),
            hops: self
                .hops
                .iter()
                .map(|hop| wire::HopPin {
                    project: hop.project.clone(),
                    package: hop.package.clone(),
                    package_id: hop.package_id,
                    tree: hop.tree.clone(),
                })
                .collect(),
        }
    }
}
