use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::checksum::lowercase_hex;

const OSC_COMMIT: &str = "5471c710af05139f9e39b2fad3b43e425629e69f";
const OSC_VERSION: &str = "1.28.0";
const OBSERVATIONS: (&str, &str) = (
    "modes-osc.json",
    "a2f09a9e87b6ad27af975773187134729472a4ff32c3a0bcfb1c8be9ca3b6dc6",
);
const DEFINITION: (&str, &str) = (
    "modes-osc.xml",
    "4b94c3be2a9bdc00affc29ad4edfa13f723590be96de7d89823cf06ef129b3ad",
);
const WORKING_COPY: (&str, &str) = (
    "working-copy-osc.json",
    "39c2410889cb5d168ed57b2fe091153e203b4518177976dac579f9b03e6ccfd6",
);
#[cfg(test)]
const INPUTS: [(&str, &str); 3] = [OBSERVATIONS, DEFINITION, WORKING_COPY];
const COMMANDS: &[&[&str]] = &[
    &["service", "run"],
    &["service", "precommit"],
    &["service", "localrun"],
    &["service", "manualrun"],
    &["service", "disabledrun"],
    &["service", "runall"],
    &["service", "run", "mode-buildtime"],
];
const WC_COMMANDS: &[(&str, &[&str])] = &[
    ("checkout-local", &["co", "-s", "@origin@", "service-flags"]),
    (
        "checkout-server",
        &["co", "-S", "@origin@", "service-flags"],
    ),
    ("update-local", &["up", "-s"]),
    ("update-server", &["up", "-S"]),
    ("ci-ordinary", &["ci", "-m", "Run local service"]),
    (
        "ci-noservice",
        &["ci", "--noservice", "-m", "Skip local service"],
    ),
    ("ci-unknown-local", &["ci", "-m", "Run local service"]),
    (
        "ci-unknown-local-noservice",
        &["ci", "--noservice", "-m", "Skip local service"],
    ),
];

pub(super) struct Basis {
    pub(super) samples: Vec<Sample>,
    pub(super) definition: Vec<u8>,
    pub(super) working_copy: BTreeMap<String, WorkingCopy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observations<T> {
    osc_commit: String,
    osc_version: String,
    samples: Vec<T>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sample {
    pub(super) args: Vec<String>,
    pub(super) exit: i32,
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) outputs: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WorkingCopy {
    id: String,
    pub(super) args: Vec<String>,
    pub(super) exit: i32,
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) files: BTreeMap<String, String>,
}

impl Basis {
    pub(super) fn load(root: &Path) -> Result<Self> {
        let observations = read_pinned(root, OBSERVATIONS)?;
        let definition = read_pinned(root, DEFINITION)?;
        let samples = parse_observations(&observations)?;
        let working_copy: Vec<WorkingCopy> = parse_pin(&read_pinned(root, WORKING_COPY)?)?;
        ensure!(
            working_copy.len() == WC_COMMANDS.len()
                && working_copy
                    .iter()
                    .zip(WC_COMMANDS)
                    .all(|(sample, (id, args))| {
                        sample.id == *id
                            && sample
                                .args
                                .iter()
                                .map(String::as_str)
                                .eq(args.iter().copied())
                    }),
            "frozen osc working-copy observations do not cover the required commands"
        );
        Ok(Self {
            samples,
            definition,
            working_copy: working_copy
                .into_iter()
                .map(|sample| (sample.id.clone(), sample))
                .collect(),
        })
    }
}

fn read_pinned(root: &Path, (name, digest): (&str, &str)) -> Result<Vec<u8>> {
    let path = root.join(name);
    let bytes =
        fs::read(&path).with_context(|| format!("reading frozen osc basis {}", path.display()))?;
    ensure!(
        lowercase_hex(&Sha256::digest(&bytes)) == digest,
        "frozen osc basis {} does not match its pinned SHA-256",
        path.display()
    );
    Ok(bytes)
}

fn parse_pin<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<Vec<T>> {
    let observed: Observations<T> =
        serde_json::from_slice(data).context("invalid frozen osc observations")?;
    ensure!(
        observed.osc_commit == OSC_COMMIT && observed.osc_version == OSC_VERSION,
        "frozen CLI observations require osc {OSC_VERSION} at {OSC_COMMIT}"
    );
    Ok(observed.samples)
}

fn parse_observations(data: &[u8]) -> Result<Vec<Sample>> {
    let samples: Vec<Sample> = parse_pin(data)?;
    ensure!(
        samples
            .iter()
            .map(|sample| sample.args.iter().map(String::as_str))
            .zip(COMMANDS)
            .all(|(args, expected)| args.eq(expected.iter().copied()))
            && samples.len() == COMMANDS.len(),
        "frozen osc mode observations do not cover the required command matrix"
    );
    Ok(samples)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn original() -> &'static Path {
        Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/p2-source"
        ))
    }

    #[test]
    fn missing_or_modified_mode_basis_is_rejected() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for (name, _) in INPUTS {
            fs::copy(original().join(name), dir.path().join(name))?;
        }
        for (name, _) in INPUTS {
            let path = dir.path().join(name);
            let original = fs::read(&path)?;
            fs::remove_file(&path)?;
            let Err(error) = Basis::load(dir.path()) else {
                anyhow::bail!("accepted missing {name}");
            };
            assert!(
                error
                    .to_string()
                    .contains(&format!("reading frozen osc basis {}", path.display()))
            );
            fs::write(&path, [&original[..], b"\n"].concat())?;
            let Err(error) = Basis::load(dir.path()) else {
                anyhow::bail!("accepted a modified {name}");
            };
            let error = error.to_string();
            assert!(error.contains(name) && error.contains("pinned SHA-256"));
            fs::write(path, original)?;
        }
        let basis = Basis::load(dir.path())?;
        assert_eq!(
            basis.samples[4].stderr.lines().next(),
            Some("WARNING: Command 'disabledrun' is obsolete,")
        );
        Ok(())
    }

    #[test]
    fn wrong_pin_and_incomplete_mode_matrix_are_not_valid_observations() -> Result<()> {
        let source = fs::read(original().join(OBSERVATIONS.0))?;
        let mut data: serde_json::Value = serde_json::from_slice(&source)?;
        data["osc_version"] = "1.29.0".into();
        let Err(error) = parse_observations(&serde_json::to_vec(&data)?) else {
            anyhow::bail!("accepted wrong osc version");
        };
        assert!(error.to_string().contains(OSC_COMMIT));
        data["osc_version"] = OSC_VERSION.into();
        data["samples"]
            .as_array_mut()
            .context("mode samples")?
            .swap(0, 1);
        let Err(error) = parse_observations(&serde_json::to_vec(&data)?) else {
            anyhow::bail!("accepted shuffled commands");
        };
        assert!(error.to_string().contains("required command matrix"));
        Ok(())
    }
}
