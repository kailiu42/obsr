//! Project config parsing and composition.

use bstr::BString;
use obsr_buildrecipe::prjconf::{
    BuildConfig, RepositoryFormat, combine_configs, effective_format, read_config,
};
use proptest::prelude::*;

use crate::strategies::{
    prjconf::{
        Layer, Model, Projection, config_bytes, config_text, layer, project, render_projection,
    },
    scaled_config,
};

const ARCH: &[u8] = b"x86_64";

fn read(text: &[u8]) -> BuildConfig {
    read_config(ARCH, text)
}

fn strings(list: &[BString]) -> Vec<String> {
    list.iter().map(ToString::to_string).collect()
}

fn check_model(model: &Model, actual: &Projection) -> Result<(), TestCaseError> {
    for (name, list) in &actual.lists {
        let expected = model.lists.get(name).cloned().unwrap_or_default();
        prop_assert_eq!(strings(list), expected, "list {}", name);
    }
    if let (Some(recipe_type), Some(binarytype)) = (&model.recipe_type, &model.binarytype) {
        prop_assert_eq!(actual.recipe_type.to_string(), recipe_type.clone());
        prop_assert_eq!(actual.binarytype.to_string(), binarytype.clone());
    }
    let default_release = Some("<CI_CNT>.<B_CNT>".to_owned());
    prop_assert_eq!(
        actual.release.as_ref().map(ToString::to_string),
        model.release.clone().unwrap_or(default_release)
    );
    prop_assert_eq!(
        actual.buildengine.as_ref().map(ToString::to_string),
        model.buildengine.clone()
    );
    for (key, values) in &model.substitute {
        let mut seen = std::collections::HashSet::new();
        let expected: Vec<(String, bool)> = values
            .iter()
            .filter(|value| seen.insert((*value).clone()))
            .map(|value| match value.strip_suffix('=') {
                Some(name) => (name.to_owned(), true),
                None => (value.clone(), false),
            })
            .collect();
        let actual: Vec<(String, bool)> = actual
            .substitute_vers
            .get(key.as_bytes())
            .map(|values| values.iter().map(|(n, v)| (n.to_string(), *v)).collect())
            .unwrap_or_default();
        prop_assert_eq!(actual, expected, "substitute {}", key);
    }
    let generated: usize = actual
        .substitute_vers
        .keys()
        .filter(|key| key.as_slice() != b"system-packages:repo-creation")
        .count();
    prop_assert_eq!(generated, model.substitute.len());
    Ok(())
}

proptest! {
    #![proptest_config(scaled_config(4))]

    /// P1: rendering the parsed fields and parsing again is a fixed point.
    #[test]
    fn canonical_rendering_is_idempotent(text in config_text()) {
        let first = project(&read(text.as_bytes()));
        let rendered = render_projection(&first);
        let second = project(&read(rendered.as_bytes()));
        prop_assert_eq!(&first, &second, "{}", rendered);
        prop_assert_eq!(render_projection(&second), rendered);
    }

    /// P2: combined layers apply in order, and `FromScratch:` discards earlier layers.
    #[test]
    fn combine_applies_layers_in_order(layers in prop::collection::vec(layer(), 1..=4)) {
        let texts: Vec<String> = layers.iter().map(Layer::render).collect();
        let configs: Vec<&[u8]> = texts.iter().map(String::as_bytes).collect();
        let combined = combine_configs(&configs);
        let config = read(&combined);
        prop_assert!(config.parse_error.is_none(), "{:?}", config.parse_error);
        check_model(&Model::from_layers(&layers), &project(&config))?;
    }

    /// P3: combining is semantically idempotent.
    #[test]
    fn combine_is_semantically_idempotent(
        texts in prop::collection::vec(config_text(), 1..=3),
    ) {
        let configs: Vec<&[u8]> = texts.iter().map(String::as_bytes).collect();
        let once = combine_configs(&configs);
        let twice = combine_configs(&[once.as_slice()]);
        prop_assert_eq!(read(&twice), read(&once));
        prop_assert_eq!(read(&combine_configs(&[texts[0].as_bytes()])), read(texts[0].as_bytes()));
    }

    /// P4: arbitrary input never panics the combiner or the reader.
    #[test]
    fn config_input_does_not_panic(inputs in prop::collection::vec(config_bytes(), 0..=3)) {
        let configs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
        let combined = combine_configs(&configs);
        let _ = read(&combined);
        for input in &inputs {
            let _ = read(input);
        }
    }

    /// An APK Repotype list must contain only APK entries, even with options.
    #[test]
    fn inferred_apk_requires_only_apk_repository_entries(
        repositories in prop::collection::vec(
            (
                prop::sample::select(&["apk", "arch", "debian", "rpm-md-legacy", "unknown"][..]),
                any::<bool>(),
            ),
            0..=3,
        ),
    ) {
        let mut text = String::from("Preinstall: apk-tools\nRepotype:");
        for &(name, has_options) in &repositories {
            text.push(' ');
            text.push_str(name);
            if has_options {
                text.push_str(":other:option");
            }
        }
        let result = effective_format(&read(text.as_bytes()));
        let expected =
            !repositories.is_empty() && repositories.iter().all(|&(name, _)| name == "apk");
        prop_assert_eq!(result.ok(), expected.then_some(RepositoryFormat::Apk), "{}", text);
    }
}
