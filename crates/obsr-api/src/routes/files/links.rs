use axum::http::StatusCode;
use obsr_backend::source::ReadOptions;
use obsr_model::types::{PackageName, ProjectName};
use obsr_model::xml::{
    Directory, Link,
    directory::{DirectoryItem, DirectorySource},
    link::LinkPatch,
};

use crate::{
    app::AppState,
    authz::{Denial, Subject},
    error::ApiError,
};

use super::{PROJECT_PACKAGE, read_error, revision::EMPTY_SRCMD5, validation_failed};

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

pub(super) async fn authorize(
    state: &AppState,
    subject: &Subject,
    directory: &Directory,
    options: &ReadOptions,
) -> Result<(), ApiError> {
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
            return Ok(());
        };
        let Some((project, package)) = info.project.as_ref().zip(info.package.as_ref()) else {
            return if info.lsrcmd5.is_some() || info.srcmd5.is_some() {
                Err(Denial::SourceAccess.into())
            } else {
                Ok(())
            };
        };
        let package = PackageName::try_from(package.as_str())
            .map_err(|_| validation_failed("Invalid source link target package"))?;
        let target = match &info.srcmd5 {
            Some(DirectorySource::Digest(digest)) => Some(digest.as_str()),
            _ => None,
        };
        if !authorize_target(
            state,
            subject,
            project,
            &package,
            info.missingok == Some(true) && matches!(target, None | Some(EMPTY_SRCMD5)),
        )
        .await?
        {
            return Ok(());
        }
        let Some(digest) = target else {
            return Ok(());
        };
        if digest == EMPTY_SRCMD5 {
            return Ok(());
        }
        let options = ReadOptions {
            rev: Some(digest.parse().map_err(ApiError::internal)?),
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

pub(super) async fn authorize_upload(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
    link: Link,
) -> Result<(), ApiError> {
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
    let target_project = link.project.as_ref().unwrap_or(project);
    let target = link
        .package
        .as_ref()
        .map(|name| PackageName::try_from(name.as_str()))
        .transpose()
        .map_err(|_| validation_failed("Invalid source link target package"))?;
    authorize_target(
        state,
        subject,
        target_project,
        target.as_ref().unwrap_or(package),
        link.missingok.is_some(),
    )
    .await?;
    Ok(())
}

async fn authorize_target(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    package: &PackageName,
    missingok: bool,
) -> Result<bool, ApiError> {
    match state.authz.package(subject, project, package).await {
        Ok(scope) => {
            scope.source_access()?;
            Ok(true)
        }
        Err(Denial::UnknownPackage(_)) if missingok => Ok(false),
        Err(denial) => Err(denial.into()),
    }
}
