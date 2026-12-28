//! OBS directives read from the verified recipe, not from buildinfo.

pub(crate) const MAX_RECIPE_BYTES: u64 = 16 * 1024 * 1024;

/// A fixed diagnostic that can be shown without exposing recipe contents.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct RecipeError(pub(crate) &'static str);

impl RecipeError {
    pub(super) fn check(condition: bool, reason: &'static str) -> Result<(), Self> {
        condition.then_some(()).ok_or(Self(reason))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RecipeFeatures {
    pub(crate) needs_binaries: bool,
    pub(crate) needs_obspackage: bool,
    pub(crate) needs_project_certificate: bool,
    pub(crate) needs_project_public_key: bool,
}

impl RecipeFeatures {
    pub(crate) fn inspect(recipe: &[u8]) -> Result<Self, RecipeError> {
        let mut features = Self::default();
        for line in recipe.split(|byte| *byte == b'\n') {
            features.inspect_line(line)?;
        }
        Ok(features)
    }

    pub(crate) fn inspect_line(&mut self, line: &[u8]) -> Result<(), RecipeError> {
        const OBS_PACKAGE: &[u8] = b"@OBS_PACKAGE@";
        let trimmed = line.trim_ascii();
        if let Some(marker) = trimmed
            .strip_prefix(b"#")
            .or_else(|| trimmed.strip_prefix(b"Obs:"))
        {
            match marker.trim_ascii() {
                b"needsbinariesforbuild" if line.starts_with(b"#") => {
                    self.needs_binaries = true;
                }
                b"needspubkeyforbuild" if trimmed.starts_with(b"#") => {
                    self.needs_project_public_key = true;
                }
                b"needssslcertforbuild" => self.needs_project_certificate = true,
                b"needsappxsslcertforbuild" => {
                    return Err(RecipeError("needsappxsslcertforbuild is not supported"));
                }
                _ => {}
            }
        }
        if !self.needs_obspackage {
            self.needs_obspackage = line
                .windows(OBS_PACKAGE.len())
                .any(|window| window == OBS_PACKAGE);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::RecipeFeatures;

    #[test]
    fn project_public_key_requires_a_whole_hash_directive_line() -> anyhow::Result<()> {
        let mixed = RecipeFeatures::inspect(
            b"Name: demo\n \t#\tneedspubkeyforbuild \r\n# needssslcertforbuild\n# needspubkeyforbuild",
        )?;
        assert!(mixed.needs_project_public_key);
        assert!(mixed.needs_project_certificate);
        for recipe in [
            &b"Name: demo # needspubkeyforbuild\n"[..],
            b"# needspubkeyforbuild extra",
            b"Obs: needspubkeyforbuild",
            b"## needspubkeyforbuild",
        ] {
            assert!(!RecipeFeatures::inspect(recipe)?.needs_project_public_key);
        }
        Ok(())
    }

    #[test]
    fn project_certificate_requires_a_whole_directive_line() -> anyhow::Result<()> {
        for recipe in [
            &b"Name: demo\n \t#\tneedssslcertforbuild \r\n"[..],
            b"\tObs: needssslcertforbuild\r\n",
            b"# needssslcertforbuild\nObs: needssslcertforbuild",
        ] {
            assert!(RecipeFeatures::inspect(recipe)?.needs_project_certificate);
        }
        for recipe in [
            &b"Name: demo # needssslcertforbuild\n"[..],
            b"# needssslcertforbuild extra",
            b"Obs: prefix needssslcertforbuild",
            b"## needssslcertforbuild",
        ] {
            assert!(!RecipeFeatures::inspect(recipe)?.needs_project_certificate);
        }
        Ok(())
    }
}
