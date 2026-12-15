//! Validation of the base source manifest before publication.

use axum::http::StatusCode;
use obsr_db::source::revisions::TreeEntry;
use obsr_model::{
    types::{MultibuildName, PackageName},
    xml,
};
use obsr_storage_client::server::response::ApiError;
use serde::{Deserialize, Serialize};

use super::{SrcstoreState, expand};

pub(super) const FILE_NAME: &str = "_multibuild";
pub(super) const MAX_BYTES: usize = 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(rename = "multibuild")]
struct Manifest {
    #[serde(rename = "@buildemptyflavor", skip_serializing_if = "Option::is_none")]
    build_empty: Option<String>,
    #[serde(default)]
    flavor: Vec<String>,
    #[serde(default)]
    package: Vec<String>,
}

/// Validates an authored manifest without normalizing its bytes or flavor order.
pub(super) fn validate_manifest(package: &PackageName, bytes: &[u8]) -> Result<(), ApiError> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid(
            "_multibuild exceeds the source manifest size limit",
        ));
    }
    let text = str::from_utf8(bytes).map_err(|_| invalid("_multibuild must be UTF-8"))?;
    let manifest: Manifest =
        xml::from_str_strict(text).map_err(|_| invalid("Invalid _multibuild XML"))?;
    if !matches!(
        manifest.build_empty.as_deref(),
        None | Some("true" | "false" | "1" | "0")
    ) {
        return Err(invalid("_multibuild buildemptyflavor must be a boolean"));
    }
    if !manifest.flavor.is_empty() && !manifest.package.is_empty() {
        return Err(invalid(
            "_multibuild cannot contain both flavor and package elements",
        ));
    }
    // Duplicate declarations are valid; the scheduler deduplicates them in order.
    for flavor in manifest.flavor.into_iter().chain(manifest.package) {
        MultibuildName::try_from(format!("{package}:{flavor}"))
            .map_err(|_| invalid("Invalid _multibuild flavor name"))?;
    }
    Ok(())
}

/// Validates the immutable base manifest, if present, under its registered checksum.
pub(super) async fn validate_tree(
    state: &SrcstoreState,
    package: &PackageName,
    entries: &[TreeEntry],
) -> Result<(), ApiError> {
    let Some(entry) = entries.iter().find(|entry| entry.name() == FILE_NAME) else {
        return Ok(());
    };
    let bytes = expand::read_plan_blob(state, package, entry, MAX_BYTES as u64)
        .await?
        .ok_or_else(|| invalid("_multibuild exceeds the source manifest size limit"))?;
    validate_manifest(package, &bytes)
}

fn invalid(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "validation_failed", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_manifests_with_validation_failed() {
        let base = "pkg".parse().expect("valid package");
        for input in [
            b"<multibuild><flavor>a</flavor>".as_slice(),
            b"<multibuild><flavor>a</flavor><package>b</package></multibuild>",
            b"<multibuild><flavor></flavor></multibuild>",
            b"<multibuild buildemptyflavor=\"yes\"><flavor>a</flavor></multibuild>",
        ] {
            let (status, body) = validate_manifest(&base, input)
                .expect_err("invalid manifest")
                .into_parts();
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body.error, "validation_failed");
        }
    }

    #[test]
    fn accepts_duplicate_flavors_and_explicit_empty_build_policy() {
        let base = "pkg".parse().expect("valid package");
        for input in [
            b"<multibuild buildemptyflavor=\"false\"><flavor>z</flavor><flavor>a</flavor><flavor>z</flavor></multibuild>".as_slice(),
            b"<multibuild buildemptyflavor=\"true\"><package>a</package></multibuild>",
        ] {
            validate_manifest(&base, input).expect("valid manifest");
        }
    }
}
