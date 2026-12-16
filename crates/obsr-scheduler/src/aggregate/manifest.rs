use anyhow::{Result, bail, ensure};
use obsr_model::{
    types::{Arch, FileName, MultibuildName, ProjectName, RepoName},
    xml,
};
use serde::{Deserialize, Serialize};

pub(crate) const MAX_BYTES: usize = 64 * 1024;
const MAX_ITEMS: usize = 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename = "aggregatelist")]
pub(super) struct Manifest {
    #[serde(rename = "@resign", skip_serializing_if = "Option::is_none")]
    resign: Option<String>,
    #[serde(default)]
    pub(super) aggregate: Vec<Entry>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct Entry {
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    pub(super) project: Option<ProjectName>,
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    pub(super) arch: Option<Arch>,
    #[serde(rename = "@sourcearch", skip_serializing_if = "Option::is_none")]
    pub(super) source_arch: Option<Arch>,
    #[serde(default, rename = "package")]
    pub(super) packages: Vec<MultibuildName>,
    #[serde(default, rename = "repository")]
    pub(super) repositories: Vec<RepositoryMap>,
    #[serde(default, rename = "binary")]
    pub(super) binaries: Vec<FileName>,
    #[serde(default, rename = "binaryarch")]
    pub(super) binary_arches: Vec<Arch>,
    #[serde(rename = "nosources", skip_serializing_if = "Option::is_none")]
    pub(super) no_sources: Option<String>,
    #[serde(rename = "noupdateinfo", skip_serializing_if = "Option::is_none")]
    pub(super) no_updateinfo: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct RepositoryMap {
    #[serde(rename = "@source", skip_serializing_if = "Option::is_none")]
    pub(super) source: Option<RepoName>,
    #[serde(rename = "@target", skip_serializing_if = "Option::is_none")]
    pub(super) target: Option<RepoName>,
}

#[derive(Debug)]
pub(crate) struct Definition {
    pub(super) entries: Vec<Entry>,
    pub(super) resign: Option<bool>,
}

impl Definition {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_BYTES,
            "_aggregate exceeds {MAX_BYTES} bytes"
        );
        let manifest: Manifest = xml::from_str_strict(str::from_utf8(bytes)?)?;
        ensure!(
            !manifest.aggregate.is_empty(),
            "_aggregate contains no entries"
        );
        let resign = match manifest.resign.as_deref() {
            None => None,
            Some("true" | "1") => Some(true),
            Some("false" | "0") => Some(false),
            Some(_) => bail!("_aggregate resign must be a boolean"),
        };
        let mut total = 0;
        for entry in &manifest.aggregate {
            total += 1
                + entry.packages.len()
                + entry.repositories.len()
                + entry.binaries.len()
                + entry.binary_arches.len();
            ensure!(total <= MAX_ITEMS, "_aggregate contains too many items");
            ensure!(
                entry.packages.iter().all(|p| p.as_str() != "_repository"),
                "_aggregate does not accept a volatile repository upload"
            );
        }
        Ok(Self {
            entries: manifest.aggregate,
            resign,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_entry_mapping_and_selector_order() -> Result<()> {
        let definition = Definition::parse(
            br#"<aggregatelist resign="false">
              <aggregate project="Upstream" sourcearch="aarch64" arch="x86_64">
                <package>p:tools</package><binary>tool</binary><package>p</package>
                <repository source="primary" target="standard"/>
                <repository source="secondary" target="standard"/>
                <nosources/><binaryarch>noarch</binaryarch><noupdateinfo/>
              </aggregate><aggregate project="Other"/>
            </aggregatelist>"#,
        )?;
        let first = &definition.entries[0];
        assert_eq!(
            first
                .packages
                .iter()
                .map(MultibuildName::as_str)
                .collect::<Vec<_>>(),
            ["p:tools", "p"]
        );
        assert_eq!(
            first
                .repositories
                .iter()
                .map(|m| m.source.as_ref().map(RepoName::as_str))
                .collect::<Vec<_>>(),
            [Some("primary"), Some("secondary")]
        );
        assert_eq!(
            definition.entries[1]
                .project
                .as_ref()
                .map(ProjectName::as_str),
            Some("Other")
        );
        assert_eq!(definition.resign, Some(false));
        assert!(first.no_sources.is_some() && first.no_updateinfo.is_some());
        Ok(())
    }

    #[test]
    fn rejects_unknown_markup_and_oversized_input() {
        for xml in [
            "<aggregatelist/>",
            "<list><aggregate/></list>",
            "<!DOCTYPE aggregatelist><aggregatelist><aggregate/></aggregatelist>",
            "<aggregatelist><aggregate surprise='true'/></aggregatelist>",
            "<aggregatelist><aggregate><package>p<flavor>f</flavor></package></aggregate></aggregatelist>",
            "<aggregatelist><aggregate><nosources/><nosources/></aggregate></aggregatelist>",
        ] {
            assert!(Definition::parse(xml.as_bytes()).is_err(), "{xml}");
        }
        let mut large = vec![b' '; MAX_BYTES];
        large.extend_from_slice(b"<aggregatelist><aggregate/></aggregatelist>");
        assert!(Definition::parse(&large).is_err());
    }
}
