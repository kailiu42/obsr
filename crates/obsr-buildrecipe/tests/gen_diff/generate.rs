//! Reproducible inputs: each one depends only on the run seed, its kind and
//! its index, never on `PROPTEST_*` variables or on other inputs.

use anyhow::{Result, anyhow};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::common::{Case, Kind};
use crate::strategies;

/// The kinds that have a generator, in run order.
pub(crate) const KINDS: [Kind; 4] = [Kind::Prjconf, Kind::Macros, Kind::Version, Kind::Rich];

/// One generated case, in the same shape as a case directory.
#[derive(Clone, Debug)]
pub(crate) struct Generated {
    pub(crate) case: Case,
    pub(crate) input: Vec<u8>,
    pub(crate) layers: Vec<Vec<u8>>,
}

impl Generated {
    fn new(arch: &str, input: Vec<u8>) -> Self {
        Self {
            case: Case {
                arches: vec![arch.to_owned()],
                ..Case::default()
            },
            input,
            layers: Vec::new(),
        }
    }

    /// Total length of the main input and all layers.
    pub(crate) fn len(&self) -> usize {
        self.input.len() + self.layers.iter().map(Vec::len).sum::<usize>()
    }
}

pub(crate) type Tree = Box<dyn ValueTree<Value = Generated>>;

/// A stable small number for a kind, used in seeds and record ids.
pub(crate) fn tag(kind: Kind) -> u64 {
    match kind {
        Kind::Prjconf => 1,
        Kind::Macros => 2,
        Kind::Expand => 3,
        Kind::Version => 4,
        Kind::Rich => 5,
        Kind::Spec => 6,
        Kind::Recipe => 7,
    }
}

/// The record id of a generated input.
pub(crate) fn record_id(kind: Kind, index: u64) -> u64 {
    tag(kind) << 48 | index
}

fn strategy(kind: Kind) -> Result<BoxedStrategy<Generated>> {
    Ok(match kind {
        Kind::Prjconf => (
            prop::collection::vec(strategies::prjconf::layer(), 0..3),
            prop_oneof![
                3 => strategies::prjconf::config_text().prop_map(String::into_bytes),
                1 => strategies::prjconf::config_bytes(),
            ],
            prop::bool::weighted(0.25),
        )
            .prop_map(|(layers, input, probe_macros)| {
                let mut generated = Generated::new("x86_64", input);
                generated.case.probe_macros = probe_macros;
                generated.case.configs = (0..layers.len())
                    .map(|index| format!("layer{index}.conf"))
                    .collect();
                generated.layers = layers
                    .iter()
                    .map(|layer| layer.render().into_bytes())
                    .collect();
                generated
            })
            .boxed(),
        Kind::Macros => strategies::macros::spec_macro_document()
            .prop_map(|document| Generated::new("x86_64", document.into_bytes()))
            .boxed(),
        Kind::Version => strategies::version::version_pair()
            .prop_map(|(mut left, right)| {
                left.push(b'\t');
                left.extend_from_slice(&right);
                left.push(b'\n');
                Generated::new("noarch", left)
            })
            .boxed(),
        Kind::Rich => strategies::rich::rich_text()
            .prop_map(|mut text| {
                text.push(b'\n');
                Generated::new("noarch", text)
            })
            .boxed(),
        Kind::Expand | Kind::Spec | Kind::Recipe => {
            return Err(anyhow!("no generator for {} cases", kind.name()));
        }
    })
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn item_seed(run_seed: u64, kind: Kind, index: u64) -> [u8; 32] {
    let mut state = run_seed;
    for part in [tag(kind), index] {
        state = splitmix(&mut state) ^ part;
    }
    let mut seed = [0; 32];
    for chunk in seed.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&splitmix(&mut state).to_le_bytes());
    }
    seed
}

/// Generates input `index` of `kind`, with its shrinking state.
pub(crate) fn tree(kind: Kind, run_seed: u64, index: u64) -> Result<Tree> {
    let config = Config {
        max_default_size_range: 100,
        max_local_rejects: 65_536,
        max_global_rejects: 1024,
        max_flat_map_regens: 1_000_000,
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &item_seed(run_seed, kind, index));
    let mut runner = TestRunner::new_with_rng(config, rng);
    let tree = strategy(kind)?
        .new_tree(&mut runner)
        .map_err(|reason| anyhow!("cannot generate {kind:?} {index}: {reason}"))?;
    Ok(Box::new(tree))
}
