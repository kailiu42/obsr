//! Reproducible inputs: each one depends only on the run seed, its target and
//! its index, never on `PROPTEST_*` variables or on other inputs.

use anyhow::{Result, anyhow};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde::Serialize;

use crate::common::{Case, Kind, SpecRequest};
use crate::strategies;
use crate::strategies::{apk, arch, deb, preprocess, shell, spec};

/// An independently generated and reported input format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, clap::ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Target {
    Prjconf,
    Macros,
    Version,
    Rich,
    Spec,
    Dsc,
    Pkgbuild,
    Apkbuild,
}

impl Target {
    /// The corresponding oracle protocol kind.
    pub(crate) fn kind(self) -> Kind {
        match self {
            Self::Prjconf => Kind::Prjconf,
            Self::Macros => Kind::Macros,
            Self::Version => Kind::Version,
            Self::Rich => Kind::Rich,
            Self::Spec => Kind::Spec,
            Self::Dsc | Self::Pkgbuild | Self::Apkbuild => Kind::Recipe,
        }
    }

    /// The target name used in reports and replay commands.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Prjconf => "prjconf",
            Self::Macros => "macros",
            Self::Version => "version",
            Self::Rich => "rich",
            Self::Spec => "spec",
            Self::Dsc => "dsc",
            Self::Pkgbuild => "pkgbuild",
            Self::Apkbuild => "apkbuild",
        }
    }
}

/// The generated formats in default run order.
pub(crate) const TARGETS: [Target; 8] = [
    Target::Prjconf,
    Target::Macros,
    Target::Version,
    Target::Rich,
    Target::Spec,
    Target::Dsc,
    Target::Pkgbuild,
    Target::Apkbuild,
];

/// One generated case, in the same shape as a case directory.
#[derive(Clone, Debug)]
pub(crate) struct Generated {
    pub(crate) case: Case,
    pub(crate) input: Vec<u8>,
    pub(crate) layers: Vec<Vec<u8>>,
}

impl Generated {
    fn new(arch: &str, input: Vec<u8>) -> Self {
        Self::with_arches(vec![arch.to_owned()], input)
    }

    fn with_arches(arches: Vec<String>, input: Vec<u8>) -> Self {
        Self {
            case: Case {
                arches,
                ..Case::default()
            },
            input,
            layers: Vec::new(),
        }
    }

    fn recipe(arch: &str, path: &str, input: Vec<u8>) -> Self {
        let mut generated = Self::new(arch, input);
        generated.case.recipe_path = Some(path.to_owned());
        generated
    }

    /// Total length of the main input and all layers.
    pub(crate) fn len(&self) -> usize {
        self.input.len() + self.layers.iter().map(Vec::len).sum::<usize>()
    }
}

pub(crate) type Tree = Box<dyn ValueTree<Value = Generated>>;

/// A stable small number for a target, used in seeds and record ids.
pub(crate) fn tag(target: Target) -> u64 {
    match target {
        Target::Prjconf => 1,
        Target::Macros => 2,
        // 3 is reserved for expand.
        Target::Version => 4,
        Target::Rich => 5,
        Target::Spec => 6,
        Target::Dsc => 7,
        Target::Pkgbuild => 8,
        Target::Apkbuild => 9,
    }
}

/// The record id of a generated input.
pub(crate) fn record_id(target: Target, index: u64) -> u64 {
    tag(target) << 48 | index
}

fn strategy(target: Target) -> BoxedStrategy<Generated> {
    match target {
        Target::Prjconf => (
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
        Target::Macros => strategies::macros::spec_macro_document()
            .prop_map(|document| Generated::new("x86_64", document.into_bytes()))
            .boxed(),
        Target::Version => strategies::version::version_pair()
            .prop_map(|(mut left, right)| {
                left.push(b'\t');
                left.extend_from_slice(&right);
                left.push(b'\n');
                Generated::new("noarch", left)
            })
            .boxed(),
        Target::Rich => strategies::rich::rich_text()
            .prop_map(|mut text| {
                text.push(b'\n');
                Generated::new("noarch", text)
            })
            .boxed(),
        Target::Spec => spec_strategy().boxed(),
        Target::Dsc => dsc_strategy().boxed(),
        Target::Pkgbuild => pkgbuild_strategy().boxed(),
        Target::Apkbuild => apkbuild_strategy().boxed(),
    }
}

fn spec_strategy() -> impl Strategy<Value = Generated> {
    // Shrink toward simple BuildRequires lines before trying a full document.
    let input = prop_oneof![
        preprocess::block().prop_map(|block| spec::render_conditionals(&block).0.into_bytes()),
        spec::input(),
        spec::package_metadata()
            .prop_map(|model| model.render_with_ignored_arch_tags().into_bytes()),
    ];
    (
        input,
        prop::collection::vec(spec::target_arch(), 1..=2),
        any::<bool>(),
    )
        .prop_map(|(input, mut arches, fallback)| {
            // With at most two entries, all duplicates are adjacent.
            arches.dedup();
            let mut generated =
                Generated::with_arches(arches.into_iter().map(str::to_owned).collect(), input);
            generated.case.spec = Some(SpecRequest {
                profiles: vec!["default".to_owned(), "backend".to_owned()],
                recipe_name: fallback.then(|| "fallback.spec".to_owned()),
                ..SpecRequest::default()
            });
            generated
        })
}

fn dsc_strategy() -> impl Strategy<Value = Generated> {
    #[derive(Clone, Copy, Debug)]
    enum Envelope {
        Plain,
        Signed,
        Control,
    }

    let document_and_layer = prop_oneof![
        2 => (deb::input(), deb::profiles())
            .prop_map(|(input, profiles)| (input, deb::profile_config(&profiles))),
        1 => (deb::architecture(), deb::version()).prop_map(|(arch, (version, _))| (
            arch.render(&version).into_bytes(),
            deb::target_os_config(arch.os),
        )),
    ];
    let envelope =
        prop::sample::select(&[Envelope::Plain, Envelope::Signed, Envelope::Control][..]);
    (document_and_layer, envelope).prop_map(|((input, layer), envelope)| {
        let (path, input) = match envelope {
            Envelope::Plain => ("source.dsc", input),
            Envelope::Signed => ("source.dsc", deb::signed(&input)),
            Envelope::Control => ("debian.control", deb::control(input)),
        };
        let mut generated = Generated::recipe("x86_64", path, input);
        generated.case.configs.push("layer0.conf".to_owned());
        generated.layers.push(layer);
        generated
    })
}

fn pkgbuild_strategy() -> impl Strategy<Value = Generated> {
    let target_arch = || prop::sample::select(arch::TARGETS).prop_map(|(target, _)| target);
    let input_and_arch = prop_oneof![
        (arch::bytes(), target_arch()),
        (shell::conditional(), target_arch()).prop_map(|(item, arch)| (
            shell::render_conditional(&item, shell::Format::Pkgbuild)
                .0
                .into_bytes(),
            arch,
        )),
        arch::arrays().prop_map(|model| (model.render().into_bytes(), model.target)),
        (arch::packages(), target_arch())
            .prop_map(|(model, arch)| (model.render().into_bytes(), arch)),
    ];
    input_and_arch.prop_map(|(input, arch)| Generated::recipe(arch, "PKGBUILD", input))
}

fn apkbuild_strategy() -> impl Strategy<Value = Generated> {
    let input = prop_oneof![
        apk::bytes(),
        shell::conditional().prop_map(|item| shell::render_conditional(
            &item,
            shell::Format::Apkbuild
        )
        .0
        .into_bytes()),
        apk::dependency_document().prop_map(|model| model.render().into_bytes()),
        apk::subpackage_document().prop_map(|model| model.render().into_bytes()),
    ];
    (input, prop::sample::select(&["x86_64", "aarch64"][..]))
        .prop_map(|(input, arch)| Generated::recipe(arch, "APKBUILD", input))
}

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn item_seed(run_seed: u64, target: Target, index: u64) -> [u8; 32] {
    let mut state = run_seed;
    for part in [tag(target), index] {
        state = splitmix(&mut state) ^ part;
    }
    let mut seed = [0; 32];
    for chunk in seed.as_chunks_mut::<8>().0 {
        chunk.copy_from_slice(&splitmix(&mut state).to_le_bytes());
    }
    seed
}

/// Generates input `index` of `target`, with its shrinking state.
pub(crate) fn tree(target: Target, run_seed: u64, index: u64) -> Result<Tree> {
    let config = Config {
        max_default_size_range: 100,
        max_local_rejects: 65_536,
        max_global_rejects: 1024,
        max_flat_map_regens: 1_000_000,
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &item_seed(run_seed, target, index));
    let mut runner = TestRunner::new_with_rng(config, rng);
    let tree = strategy(target)
        .new_tree(&mut runner)
        .map_err(|reason| anyhow!("cannot generate {} {index}: {reason}", target.name()))?;
    Ok(Box::new(tree))
}
