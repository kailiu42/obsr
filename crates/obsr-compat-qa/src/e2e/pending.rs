use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};

use super::steps::STEPS;

pub(super) type Pending = BTreeMap<String, String>;

pub(super) fn load(path: &Path) -> Result<Pending> {
    parse(&fs::read_to_string(path).with_context(|| path.display().to_string())?)
}

fn parse(text: &str) -> Result<Pending> {
    let entries: Pending = toml::from_str(text)?;
    for (id, issues) in &entries {
        ensure!(
            STEPS.iter().any(|(name, _)| name == id),
            "unknown pending step: {id}"
        );
        for issue in issues.split(',') {
            ensure!(
                issue
                    .trim()
                    .strip_prefix("OBSR-")
                    .and_then(|s| s.parse::<u32>().ok())
                    .is_some_and(|n| n > 0),
                "invalid issue for {id}: {issue}"
            );
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_requires_known_steps_and_tracking_issues() -> Result<()> {
        parse(include_str!("../../e2e/pending.toml"))?;
        assert!(parse("'build.wiat' = 'OBSR-27'").is_err());
        assert!(parse("'build.wait' = 'OBSR-27, missing'").is_err());
        Ok(())
    }
}
