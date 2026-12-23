// SPDX-License-Identifier: GPL-2.0-or-later

use anyhow::{Context as _, Result, ensure};
use rpm::{
    Header, IndexTag,
    IndexTag::{
        RPMTAG_BASENAMES, RPMTAG_DIRINDEXES, RPMTAG_DIRNAMES, RPMTAG_FILECAPS, RPMTAG_FILEGIDS,
        RPMTAG_FILEGROUPNAME, RPMTAG_FILEMODES, RPMTAG_FILEUIDS, RPMTAG_FILEUSERNAME,
        RPMTAG_OLDFILENAMES,
    },
};
use rustix::fs::FileType;

use super::super::{BUILD_GID, BUILD_UID};

pub(super) fn validate(header: &Header<IndexTag>) -> Result<()> {
    let strings = |tag| optional(header.get_entry_data_as_string_array(tag));
    let legacy = strings(RPMTAG_OLDFILENAMES)?;
    let basenames = strings(RPMTAG_BASENAMES)?;
    let dirs = strings(RPMTAG_DIRNAMES)?;
    let indices = optional(header.get_entry_data_as_u32_array(RPMTAG_DIRINDEXES))?;
    let files = match (&basenames, &dirs, &indices) {
        (Some(names), Some(dirs), Some(indices)) => {
            ensure!(
                names.len() == indices.len()
                    && indices.iter().all(|&index| (index as usize) < dirs.len())
                    && legacy
                        .as_ref()
                        .is_none_or(|paths| paths.len() == names.len()),
                "inconsistent RPM file paths"
            );
            names.as_slice()
        }
        (None, None, None) => legacy.as_deref().unwrap_or_default(),
        _ => anyhow::bail!("incomplete RPM file paths"),
    };

    // RPM installs modes, owner names and capabilities from the header. CPIO
    // does not carry file capabilities, and an absent FILECAPS tag means none.
    let count = files.len();
    let modes = file_array(
        optional(header.get_entry_data_as_u16_array(RPMTAG_FILEMODES))?,
        RPMTAG_FILEMODES,
        count,
        true,
    )?;
    let users = file_array(
        strings(RPMTAG_FILEUSERNAME)?,
        RPMTAG_FILEUSERNAME,
        count,
        true,
    )?;
    let groups = file_array(
        strings(RPMTAG_FILEGROUPNAME)?,
        RPMTAG_FILEGROUPNAME,
        count,
        true,
    )?;
    let caps = file_array(strings(RPMTAG_FILECAPS)?, RPMTAG_FILECAPS, count, false)?;
    let uids = file_array(
        optional(header.get_entry_data_as_u32_array(RPMTAG_FILEUIDS))?,
        RPMTAG_FILEUIDS,
        count,
        false,
    )?;
    let gids = file_array(
        optional(header.get_entry_data_as_u32_array(RPMTAG_FILEGIDS))?,
        RPMTAG_FILEGIDS,
        count,
        false,
    )?;
    for (index, name) in files.iter().enumerate() {
        let mode = modes[index];
        let kind = FileType::from_raw_mode(mode.into());
        ensure!(
            kind != FileType::Unknown,
            "invalid RPM file mode {mode:o} for {name}"
        );
        let user = users[index];
        let group = groups[index];
        ensure!(
            !user.is_empty() && !group.is_empty(),
            "empty RPM file owner for {name}"
        );
        ensure!(
            !build_owner(user, BUILD_UID)
                && !build_owner(group, BUILD_GID)
                && uids.get(index) != Some(&BUILD_UID)
                && gids.get(index) != Some(&BUILD_GID),
            "build user or group owns RPM file {name}"
        );
        if let Some(&cap) = caps.get(index).filter(|cap| !cap.is_empty()) {
            ensure!(
                kind == FileType::RegularFile,
                "RPM file capabilities on non-regular file {name}"
            );
            rpm::validate_caps_text(cap)
                .with_context(|| format!("invalid RPM file capabilities for {name}"))?;
        }
    }
    Ok(())
}

fn optional<T>(result: Result<T, rpm::Error>) -> Result<Option<T>, rpm::Error> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(rpm::Error::TagNotFound(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn file_array<T>(
    values: Option<Vec<T>>,
    tag: IndexTag,
    count: usize,
    required: bool,
) -> Result<Vec<T>> {
    if let Some(values) = values {
        ensure!(values.len() == count, "inconsistent RPM {tag} count");
        Ok(values)
    } else {
        ensure!(!required || count == 0, "missing RPM {tag}");
        Ok(Vec::new())
    }
}

fn build_owner(name: &str, id: u32) -> bool {
    matches!(name, "abuild" | "obsrbuild") || name.parse() == Ok(id)
}

#[cfg(test)]
mod tests {
    use rpm::{HeaderEntry, IndexData, IndexTag::RPMTAG_HEADERIMMUTABLE};

    use super::{
        BUILD_GID, BUILD_UID, Header, IndexTag, RPMTAG_BASENAMES, RPMTAG_DIRINDEXES,
        RPMTAG_DIRNAMES, RPMTAG_FILECAPS, RPMTAG_FILEGIDS, RPMTAG_FILEGROUPNAME, RPMTAG_FILEMODES,
        RPMTAG_FILEUIDS, RPMTAG_FILEUSERNAME,
    };

    fn files(attrs: impl IntoIterator<Item = (IndexTag, IndexData)>) -> Header<IndexTag> {
        Header::from_entries(
            [
                (
                    RPMTAG_BASENAMES,
                    IndexData::StringArray(vec!["sample".into()]),
                ),
                (
                    RPMTAG_DIRNAMES,
                    IndexData::StringArray(vec!["/usr/bin/".into()]),
                ),
                (RPMTAG_DIRINDEXES, IndexData::Int32(vec![0])),
                (
                    RPMTAG_FILEUSERNAME,
                    IndexData::StringArray(vec!["root".into()]),
                ),
                (
                    RPMTAG_FILEGROUPNAME,
                    IndexData::StringArray(vec!["root".into()]),
                ),
            ]
            .into_iter()
            .chain(attrs)
            .map(|(tag, data)| HeaderEntry::new(tag as u32, data)),
            RPMTAG_HEADERIMMUTABLE,
        )
    }

    #[test]
    fn binary_files_need_modes_but_not_capabilities() -> anyhow::Result<()> {
        let missing = super::validate(&files([])).expect_err("file has no mode");
        assert!(missing.to_string().contains("RPMTAG_FILEMODES"));
        super::validate(&files([(
            RPMTAG_FILEMODES,
            IndexData::Int16(vec![0o100640]),
        )]))
    }

    #[test]
    fn file_capabilities_need_a_regular_file_and_valid_text() {
        for (mode, caps, diagnostic) in [
            (0o040755, "cap_net_bind_service=ep", "non-regular file"),
            (
                0o100751,
                "invalid-capability=ep",
                "invalid RPM file capabilities",
            ),
        ] {
            let error = super::validate(&files([
                (RPMTAG_FILEMODES, IndexData::Int16(vec![mode])),
                (RPMTAG_FILECAPS, IndexData::StringArray(vec![caps.into()])),
            ]))
            .expect_err("invalid file capabilities");
            assert!(error.to_string().contains(diagnostic), "{error:#}");
        }
    }

    #[test]
    fn numeric_build_owners_are_rejected() {
        for (tag, id) in [(RPMTAG_FILEUIDS, BUILD_UID), (RPMTAG_FILEGIDS, BUILD_GID)] {
            let error = super::validate(&files([
                (RPMTAG_FILEMODES, IndexData::Int16(vec![0o100644])),
                (tag, IndexData::Int32(vec![id])),
            ]))
            .expect_err("build account ID owns the file");
            assert!(
                error.to_string().contains("build user or group owns"),
                "{error:#}"
            );
        }
    }
}
