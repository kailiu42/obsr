use axum::http::StatusCode;
use obsr_backend::source::{BlobRead, ReadOptions};
use obsr_model::types::{FileName, Md5, PackageName, ProjectName};
use obsr_model::xml::{
    Directory, Link,
    directory::{DirectoryItem, DirectorySource, LinkInfo},
    link::LinkPatch,
};

use crate::{
    app::AppState,
    authz::{Denial, ModifyPackage, Subject},
    error::ApiError,
};

use super::{
    PROJECT_PACKAGE, parse_xml, read_error, revision::EMPTY_SRCMD5, validation_failed, xml_input,
};

const MAX_LINK_DEPTH: usize = 64;

pub(super) fn can_select_expansion(package: &PackageName, options: &ReadOptions) -> bool {
    !options.meta && package.as_str() != PROJECT_PACKAGE && (options.expand || pinned(options))
}

fn pinned(options: &ReadOptions) -> bool {
    options.rev.as_ref().is_some_and(|rev| {
        matches!(rev.as_str().len(), 32 | 40)
            && rev.as_str().bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum LinkTarget {
    Authorized,
    Missing,
}

enum TargetAccess {
    Readable,
    Absent(Denial),
}

fn absent_target(info: &LinkInfo, root: bool) -> Option<LinkTarget> {
    if info.missingok == Some(true)
        && (info.srcmd5.is_none()
            || matches!(&info.srcmd5, Some(DirectorySource::Digest(d)) if d.as_str() == EMPTY_SRCMD5))
    {
        return Some(LinkTarget::Authorized);
    }
    // Only a failed local listing is safe. A pinned hop or a successful
    // expansion may still describe the target as it was before deletion.
    (root && info.error.is_some() && info.srcmd5.is_none() && info.lsrcmd5.is_none())
        .then_some(LinkTarget::Missing)
}

pub(super) async fn authorize(
    state: &AppState,
    subject: &Subject,
    directory: &Directory,
    options: &ReadOptions,
) -> Result<LinkTarget, ApiError> {
    let mut target_listing = None;
    let mut pinned_tree = pinned(options);
    for _ in 0..=MAX_LINK_DEPTH {
        let current = target_listing.as_ref().unwrap_or(directory);
        let Some(info) = current.items.iter().find_map(|item| match item {
            DirectoryItem::LinkInfo(info) => Some(info),
            _ => None,
        }) else {
            // The facade does not attach a chain to a pinned expansion
            // diagnostic. Do not expose an error from an unauthorized target.
            if pinned_tree
                && matches!(
                    current.items.as_slice(),
                    [DirectoryItem::Entry(entry)] if entry.name.as_deref() == Some("_linkerror")
                )
            {
                return Err(Denial::SourceAccess.into());
            }
            return Ok(LinkTarget::Authorized);
        };
        let Some((project, package)) = info.project.as_ref().zip(info.package.as_ref()) else {
            return if info.lsrcmd5.is_some() || info.srcmd5.is_some() {
                Err(Denial::SourceAccess.into())
            } else {
                Ok(LinkTarget::Authorized)
            };
        };
        let package = PackageName::try_from(package.as_str())
            .map_err(|_| validation_failed("Invalid source link target package"))?;
        if let TargetAccess::Absent(denial) =
            target_access(state, subject, project, &package).await?
        {
            return absent_target(info, target_listing.is_none()).ok_or_else(|| denial.into());
        }
        let Some(DirectorySource::Digest(digest)) = &info.srcmd5 else {
            return Ok(LinkTarget::Authorized);
        };
        if digest.as_str() == EMPTY_SRCMD5 {
            return Ok(LinkTarget::Authorized);
        }
        let options = ReadOptions {
            rev: Some(digest.as_str().parse().map_err(ApiError::internal)?),
            ..ReadOptions::default()
        };
        target_listing = Some(
            state
                .sources
                .list_files(project, &package, &options)
                .await
                .map_err(read_error)?,
        );
        pinned_tree = true;
    }
    Err(ApiError::new(
        StatusCode::BAD_REQUEST,
        "broken_link",
        "Source link chain is too deep",
    ))
}

pub(super) async fn authorize_staged_link(
    state: &AppState,
    subject: &Subject,
    target: &ModifyPackage,
) -> Result<(), ApiError> {
    let read = ReadOptions {
        rev: Some("upload".parse().map_err(ApiError::internal)?),
        ..ReadOptions::default()
    };
    let directory = state
        .sources
        .list_files(&target.project, &target.package, &read)
        .await
        .map_err(read_error)?;
    // Without a staged tree, rev=upload can fall back to the checked-in tree.
    if directory.srcmd5 == Some(DirectorySource::Upload) {
        for item in directory.items {
            if let DirectoryItem::Entry(entry) = item
                && let Some(name) = entry.name
                && name == "_link"
            {
                let name = FileName::try_from(name).map_err(ApiError::internal)?;
                let md5 = entry
                    .md5
                    .ok_or_else(|| validation_failed("Missing file checksum"))?;
                authorize_stored_link(state, subject, target, &name, &md5).await?;
            }
        }
    }
    Ok(())
}

/// Check a stored link's XML and target; return false if the blob is absent.
pub(crate) async fn authorize_stored_link(
    state: &AppState,
    subject: &Subject,
    target: &ModifyPackage,
    name: &FileName,
    md5: &Md5,
) -> Result<bool, ApiError> {
    let request = BlobRead {
        name,
        md5,
        max_len: state.max_body_size as u64,
    };
    match state
        .sources
        .read_blob(&target.project, &target.package, request)
        .await
    {
        Ok(Some(bytes)) => {
            authorize_link_xml(state, subject, target, &bytes).await?;
            Ok(true)
        }
        // Storage negotiates missing files with osc before accepting the tree.
        Ok(None) => Ok(false),
        Err(error) if error.code == "blob_too_large" => {
            Err(validation_failed("Source link is too large"))
        }
        Err(error) => Err(read_error(error)),
    }
}

pub(super) async fn authorize_link_xml(
    state: &AppState,
    subject: &Subject,
    source: &ModifyPackage,
    bytes: &[u8],
) -> Result<(), ApiError> {
    let link: Link = parse_xml(xml_input(bytes)?)?;
    if link.project.is_none() && link.package.is_none() && link.rev.is_none() {
        return Err(validation_failed("Source link has no target description"));
    }
    let operations = link.patches.iter().flat_map(|patches| &patches.operations);
    if operations
        .clone()
        .any(|patch| matches!(patch, LinkPatch::Branch))
        && (link.baserev.is_none() || operations.count() != 1)
    {
        return Err(validation_failed(
            "A branch link requires a base revision and no other patches",
        ));
    }
    let target_project = link.project.as_ref().unwrap_or(&source.project);
    let target = link
        .package
        .as_ref()
        .map(|name| PackageName::try_from(name.as_str()))
        .transpose()
        .map_err(|_| validation_failed("Invalid source link target package"))?;
    let access = target_access(
        state,
        subject,
        target_project,
        target.as_ref().unwrap_or(&source.package),
    )
    .await?;
    if let TargetAccess::Absent(denial) = access
        && link.missingok.is_none()
    {
        return Err(denial.into());
    }
    Ok(())
}

async fn target_access(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
) -> Result<TargetAccess, ApiError> {
    match state.authz.package(subject, project, package).await {
        Ok(scope) => {
            scope.source_access()?;
            Ok(TargetAccess::Readable)
        }
        Err(denial @ Denial::UnknownPackage { .. }) => Ok(TargetAccess::Absent(denial)),
        Err(denial) => Err(denial.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_failed_root_listing_can_report_a_missing_target() {
        let mut info = LinkInfo::default();
        assert_eq!(absent_target(&info, true), None);
        info.error = Some("missing".into());
        assert_eq!(absent_target(&info, true), Some(LinkTarget::Missing));
        assert_eq!(absent_target(&info, false), None);

        info.srcmd5 = Some(DirectorySource::Digest(
            EMPTY_SRCMD5.parse().expect("empty digest"),
        ));
        assert_eq!(absent_target(&info, true), None);
        info.srcmd5 = None;
        info.lsrcmd5 = Some(EMPTY_SRCMD5.parse().expect("empty digest"));
        assert_eq!(absent_target(&info, true), None);
    }

    #[test]
    fn missingok_only_accepts_an_empty_target() {
        let mut info = LinkInfo {
            missingok: Some(true),
            ..LinkInfo::default()
        };
        assert_eq!(absent_target(&info, false), Some(LinkTarget::Authorized));
        info.srcmd5 = Some(DirectorySource::Digest(
            EMPTY_SRCMD5.parse().expect("empty digest"),
        ));
        assert_eq!(absent_target(&info, false), Some(LinkTarget::Authorized));
        info.srcmd5 = Some(DirectorySource::Digest(
            "126dc33482dfd74890a58ecee86aefb3"
                .parse()
                .expect("target digest"),
        ));
        assert_eq!(absent_target(&info, true), None);
    }
}
