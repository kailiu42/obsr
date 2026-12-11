use std::collections::HashSet;
use std::fs;

use serde::Deserialize;

use super::{
    SOURCES_DIR, STORE_DIR, Store, StoreError, StoreKind, VERSION_FILE, io_error, optional,
};

// The pinned osc Package.REQ_STOREFILES and OPT_STOREFILES are migration exceptions,
// even if an entry with the same name appears in _files.
const PACKAGE_METADATA: &[&str] = &[
    "_project",
    "_package",
    "_apiurl",
    "_files",
    VERSION_FILE,
    "_to_be_added",
    "_to_be_deleted",
    "_in_conflict",
    "_in_update",
    "_in_commit",
    "_meta",
    "_meta_mode",
    "_frozenlink",
    "_pulled",
    "_linkrepair",
    "_size_limit",
    "_commit_msg",
    "_last_buildroot",
];

const VERSION_0_X: &[&str] = &[
    "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "0.95", "0.96", "0.97", "0.98", "0.99",
];

impl Store {
    pub(super) fn check_version(&self) -> Result<(), StoreError> {
        let path = self.path(VERSION_FILE)?;
        let version = optional(&path, fs::read_to_string(&path))?;
        match version.as_deref().map(str::trim) {
            Some(Self::VERSION) => Ok(()),
            Some("1.0") => self.migrate_v1(),
            Some(v) if VERSION_0_X.contains(&v) => {
                self.write_string(VERSION_FILE, Some("1.0"))?;
                self.migrate_v1()
            }
            None if self.kind()? == Some(StoreKind::Project) => self.migrate_v1(),
            None | Some("") => Err(self.no_working_copy("")),
            Some(version) => Err(StoreError::WorkingCopyWrongVersion {
                path: self.root.clone(),
                version: version.to_owned(),
            }),
        }
    }

    fn migrate_v1(&self) -> Result<(), StoreError> {
        let store = self.root.join(STORE_DIR);
        let sources = store.join(SOURCES_DIR);
        let staging = if sources.is_file() {
            store.join("_sources")
        } else {
            sources.clone()
        };
        fs::create_dir_all(&staging).map_err(|source| io_error(&staging, source))?;

        if self.kind()? == Some(StoreKind::Package)
            && self.scmurl()?.is_none_or(|url| url.is_empty())
        {
            let raw = self.files_raw()?;
            // Migration only uses names and must accept legacy file records with checksums
            // that are opaque to osc but would not validate against the wire Directory DTO.
            let listing: LegacyDirectory = self.decode_xml("_files", "directory", &raw, false)?;
            let tracked: HashSet<&str> = listing
                .entries
                .iter()
                .filter_map(|e| e.name.as_deref())
                .collect();

            // Take a snapshot before renaming entries out of this directory.
            let entries = fs::read_dir(&store)
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|source| io_error(&store, source))?;
            for entry in entries {
                let file = entry.file_name();
                let name = file.to_str();
                if name.is_some_and(|name| {
                    PACKAGE_METADATA.contains(&name)
                        || (name.starts_with('_') && !tracked.contains(name))
                }) || (name.is_none() && file.as_encoded_bytes().starts_with(b"_"))
                {
                    continue;
                }
                let old_path = entry.path();
                if old_path.is_file() {
                    fs::rename(&old_path, staging.join(&file))
                        .map_err(|source| io_error(&old_path, source))?;
                }
            }
        }

        if sources != staging {
            fs::rename(&staging, &sources).map_err(|source| io_error(&sources, source))?;
        }
        self.write_string(VERSION_FILE, Some(Self::VERSION))
    }
}

#[derive(Deserialize)]
struct LegacyDirectory {
    #[serde(rename = "entry", default)]
    entries: Vec<LegacyEntry>,
}

#[derive(Deserialize)]
struct LegacyEntry {
    #[serde(rename = "@name")]
    name: Option<String>,
    // Like upstream File.from_xml_node, require both numeric fields.
    #[serde(rename = "@size")]
    _size: i64,
    #[serde(rename = "@mtime")]
    _mtime: i64,
}
