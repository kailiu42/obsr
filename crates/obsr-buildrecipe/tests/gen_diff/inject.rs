//! Known differences injected into the Rust output, to show that the harness
//! reports and minimizes a real one. The library code is never changed.

use obsr_buildrecipe::version::{self, VersionMode};
use serde_json::Value;

use crate::common::Kind;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Injection {
    /// Compare RPM versions as if `~` were an ordinary separator.
    RpmTilde,
    /// Reverse the `Prefer:` list of a project config.
    PrjconfPreferOrder,
}

/// Perturbs the Rust output for `input` in place.
pub(crate) fn apply(injection: Injection, kind: Kind, input: &[u8], rust: &mut Value) {
    let Some(arches) = rust.as_object_mut() else {
        return;
    };
    for value in arches.values_mut() {
        match (injection, kind) {
            (Injection::RpmTilde, Kind::Version) => {
                let lines = input
                    .split_inclusive(|&b| b == b'\n')
                    .map(|line| line.strip_suffix(b"\n").unwrap_or(line));
                let Some(comparisons) = value.get_mut("comparisons").and_then(Value::as_array_mut)
                else {
                    continue;
                };
                for (line, comparison) in lines.zip(comparisons) {
                    let Some(tab) = line.iter().position(|&b| b == b'\t') else {
                        continue;
                    };
                    let strip = |text: &[u8]| -> Vec<u8> {
                        text.iter().copied().filter(|&b| b != b'~').collect()
                    };
                    let (left, right) = (strip(&line[..tab]), strip(&line[tab + 1..]));
                    comparison["rpm"] =
                        (version::rpm(&left, &right, VersionMode::Full) as i8).into();
                }
            }
            (Injection::PrjconfPreferOrder, Kind::Prjconf) => {
                if let Some(prefer) = value
                    .pointer_mut("/config/prefer")
                    .and_then(Value::as_array_mut)
                {
                    prefer.reverse();
                }
            }
            _ => {}
        }
    }
}
