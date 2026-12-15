//! Detached Arch signatures must travel with the package they cover.

use std::collections::HashMap;

use super::{Conflict, InvalidInput, OutputFile, Receipt, TransferError};
use crate::{build::binaries::BinaryFile, sign::SignedFormat};

/// Rejects missing or orphaned signatures in the target's complete output.
pub(super) fn validate(files: &[OutputFile]) -> Result<(), TransferError> {
    visit_pairs(files, |_, _| Ok(()))
}

/// Checks the provenance of copied pairs against the locked source binaries.
pub(super) fn check_origins(
    receipt: &Receipt,
    originals: &HashMap<i64, BinaryFile>,
) -> Result<(), TransferError> {
    visit_pairs(&receipt.files, |package, signature| {
        // A new signature refers directly to the input package it signs.
        if package.binary_id != signature.binary_id {
            let package = originals.get(&package.binary_id).ok_or(Conflict)?;
            let signature = originals.get(&signature.binary_id).ok_or(Conflict)?;
            if package.origin != signature.origin {
                return Err(Conflict);
            }
        }
        Ok(())
    })
}

fn visit_pairs(
    files: &[OutputFile],
    mut visit: impl FnMut(&OutputFile, &OutputFile) -> Result<(), TransferError>,
) -> Result<(), TransferError> {
    let mut signatures: HashMap<_, _> = files
        .iter()
        .filter_map(|file| {
            let package = file.filename.as_str().strip_suffix(".sig")?;
            is_arch_package(package).then_some((package, file))
        })
        .collect();
    for package in files
        .iter()
        .filter(|file| is_arch_package(file.filename.as_str()))
    {
        let signature = signatures
            .remove(package.filename.as_str())
            .ok_or(InvalidInput)?;
        visit(package, signature)?;
    }
    if !signatures.is_empty() {
        return Err(InvalidInput);
    }
    Ok(())
}

fn is_arch_package(name: &str) -> bool {
    SignedFormat::for_name(name) == Some(SignedFormat::Arch)
}
