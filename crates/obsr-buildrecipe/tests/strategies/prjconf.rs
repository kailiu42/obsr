//! Project config directives, a canonical renderer, and a layer-override model.

use std::collections::BTreeMap;

use bstr::BString;
use obsr_buildrecipe::prjconf::BuildConfig;
use proptest::prelude::*;

/// List directives that `read_config` deduplicates after parsing.
pub const UNIFIED_LISTS: [&str; 2] = ["Preinstall", "Required"];
/// List directives that keep duplicates.
pub const PLAIN_LISTS: [&str; 2] = ["Prefer", "Ignore"];

/// One config directive, rendered on its own line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Directive {
    /// A list directive with `!name`/`!*` edits mixed into its words.
    List(&'static str, Vec<String>),
    Type(String),
    BinaryType(String),
    Release(Vec<String>),
    BuildEngine(Option<String>),
    /// `Substitute: key values...`, `!key` or `!*`.
    Substitute(String, Vec<String>),
}

impl Directive {
    pub fn render(&self) -> String {
        match self {
            Self::List(field, words) => line(field, words),
            Self::Type(value) => format!("Type: {value}"),
            Self::BinaryType(value) => format!("BinaryType: {value}"),
            Self::Release(templates) => line("Release", templates),
            Self::BuildEngine(engine) => line("BuildEngine", engine.as_slice()),
            Self::Substitute(key, values) => {
                let mut words = vec![key.clone()];
                words.extend(values.iter().cloned());
                line("Substitute", &words)
            }
        }
    }
}

fn line(keyword: &str, words: &[String]) -> String {
    let mut out = format!("{keyword}:");
    for word in words {
        out.push(' ');
        out.push_str(word);
    }
    out
}

fn list_word() -> impl Strategy<Value = String> {
    prop_oneof![
        6 => super::token(),
        2 => super::token().prop_map(|token| format!("!{token}")),
        1 => Just("!*".to_owned()),
    ]
}

/// A small token pool so removals and overrides hit earlier values.
fn pooled() -> impl Strategy<Value = String> {
    prop::sample::select(&["a", "b", "c", "rpm", "gcc", "make"][..]).prop_map(str::to_owned)
}

fn pooled_word() -> impl Strategy<Value = String> {
    prop_oneof![
        6 => pooled(),
        2 => pooled().prop_map(|token| format!("!{token}")),
        1 => Just("!*".to_owned()),
    ]
}

/// A directive whose values come from a small pool, or `wide` arbitrary tokens.
pub fn directive(wide: bool) -> impl Strategy<Value = Directive> {
    let word = if wide {
        list_word().boxed()
    } else {
        pooled_word().boxed()
    };
    let lists: Vec<&'static str> = UNIFIED_LISTS.iter().chain(&PLAIN_LISTS).copied().collect();
    prop_oneof![
        6 => (prop::sample::select(lists), prop::collection::vec(word, 0..5))
            .prop_map(|(field, words)| Directive::List(field, words)),
        1 => prop::sample::select(&["spec", "dsc", "kiwi"][..])
            .prop_map(|value| Directive::Type(value.to_owned())),
        1 => prop::sample::select(&["rpm", "deb"][..])
            .prop_map(|value| Directive::BinaryType(value.to_owned())),
        1 => prop::collection::vec("[a-z0-9<>_.]{1,6}", 0..3).prop_map(Directive::Release),
        1 => prop::option::of(prop::sample::select(&["podman", "mock"][..]).prop_map(str::to_owned))
            .prop_map(Directive::BuildEngine),
        2 => (
            prop_oneof![3 => pooled(), 1 => pooled().prop_map(|k| format!("!{k}")), 1 => Just("!*".to_owned())],
            prop::collection::vec(prop_oneof![pooled(), pooled().prop_map(|v| format!("{v}="))], 0..3),
        )
            .prop_map(|(key, values)| Directive::Substitute(key, values)),
    ]
}

/// One config layer: directives, optionally preceded by `FromScratch:`.
#[derive(Debug, Clone)]
pub struct Layer {
    pub from_scratch: bool,
    pub directives: Vec<Directive>,
}

impl Layer {
    pub fn render(&self) -> String {
        let mut out = String::new();
        if self.from_scratch {
            out.push_str("FromScratch:\n");
        }
        for directive in &self.directives {
            out.push_str(&directive.render());
            out.push('\n');
        }
        out
    }
}

pub fn layer() -> impl Strategy<Value = Layer> {
    (
        prop::bool::weighted(0.2),
        prop::collection::vec(directive(false), 0..6),
    )
        .prop_map(|(from_scratch, directives)| Layer {
            from_scratch,
            directives,
        })
}

/// The fields that the round-trip and layering properties compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Projection {
    pub lists: BTreeMap<&'static str, Vec<BString>>,
    pub recipe_type: BString,
    pub binarytype: BString,
    pub release: Option<BString>,
    pub buildengine: Option<BString>,
    pub substitute: BTreeMap<BString, Vec<BString>>,
    pub substitute_vers: BTreeMap<BString, Vec<(BString, bool)>>,
}

pub fn project(config: &BuildConfig) -> Projection {
    let lists = [
        ("Preinstall", &config.preinstall),
        ("Required", &config.required),
        ("Prefer", &config.prefer),
        ("Ignore", &config.ignore),
        ("Vminstall", &config.vminstall),
        ("Support", &config.support),
        ("Keep", &config.keep),
        ("Conflict", &config.conflict),
        ("Runscripts", &config.runscripts),
        ("Expandflags", &config.expandflags),
        ("Buildflags", &config.buildflags),
        ("Repourl", &config.repourl),
    ]
    .into_iter()
    .map(|(name, list)| (name, list.clone()))
    .collect();
    Projection {
        lists,
        recipe_type: config.recipe_type.clone(),
        binarytype: config.binarytype.clone(),
        release: config.release.clone(),
        buildengine: config.buildengine.clone(),
        substitute: config.substitute.clone(),
        substitute_vers: config.substitute_vers.clone(),
    }
}

/// Renders the projected fields of a parsed config as config text.
pub fn render_projection(projection: &Projection) -> String {
    let mut out = String::new();
    let words = |list: &[BString]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
    for (name, list) in &projection.lists {
        if !list.is_empty() {
            out.push_str(&line(name, &words(list)));
            out.push('\n');
        }
    }
    out.push_str(&format!("Type: {}\n", projection.recipe_type));
    out.push_str(&format!("BinaryType: {}\n", projection.binarytype));
    let release: Vec<String> = projection.release.iter().map(ToString::to_string).collect();
    out.push_str(&line("Release", &release));
    out.push('\n');
    if let Some(engine) = &projection.buildengine {
        out.push_str(&format!("BuildEngine: {engine}\n"));
    }
    for (key, values) in &projection.substitute_vers {
        let mut words = vec![key.to_string()];
        words.extend(
            values
                .iter()
                .map(|(name, inherit)| format!("{name}{}", if *inherit { "=" } else { "" })),
        );
        out.push_str(&line("Substitute", &words));
        out.push('\n');
    }
    out
}

/// Reference semantics of layered directives, independent of the parser.
#[derive(Debug, Default)]
pub struct Model {
    pub lists: BTreeMap<&'static str, Vec<String>>,
    pub recipe_type: Option<String>,
    pub binarytype: Option<String>,
    pub release: Option<Option<String>>,
    pub buildengine: Option<String>,
    pub substitute: BTreeMap<String, Vec<String>>,
}

impl Model {
    pub fn from_layers(layers: &[Layer]) -> Self {
        let mut model = Self::default();
        for layer in layers {
            if layer.from_scratch {
                model = Self::default();
            }
            for directive in &layer.directives {
                model.apply(directive);
            }
        }
        for name in UNIFIED_LISTS {
            if let Some(list) = model.lists.get_mut(name) {
                let mut seen = std::collections::HashSet::new();
                list.retain(|item| seen.insert(item.clone()));
            }
        }
        model
    }

    fn apply(&mut self, directive: &Directive) {
        match directive {
            Directive::List(field, words) => {
                let list = self.lists.entry(field).or_default();
                for word in words {
                    if word == "!*" {
                        list.clear();
                    } else if let Some(name) = word.strip_prefix('!') {
                        list.retain(|item| item != name);
                    } else {
                        list.push(word.clone());
                    }
                }
            }
            Directive::Type(value) => self.recipe_type = Some(value.clone()),
            Directive::BinaryType(value) => self.binarytype = Some(value.clone()),
            Directive::Release(templates) => self.release = Some(templates.first().cloned()),
            Directive::BuildEngine(engine) => self.buildengine = engine.clone(),
            Directive::Substitute(key, values) => {
                if key == "!*" {
                    self.substitute.clear();
                } else if let Some(key) = key.strip_prefix('!') {
                    self.substitute.remove(key);
                } else {
                    self.substitute.insert(key.clone(), values.clone());
                }
            }
        }
    }
}

/// Config text that mixes directives, conditionals, macro blocks and multiline joins.
pub fn config_text() -> impl Strategy<Value = String> {
    let join = (
        prop::sample::select(
            &[
                ("%{?_target_cpu:", "", "}"),
                ("%{!?_target_cpu:", "", "}"),
                ("%define obsr_join x \\", " \\", "last"),
            ][..],
        ),
        prop::collection::vec(directive(true), 0..3),
        any::<bool>(),
    )
        .prop_map(|((opener, continuation, closer), body, close)| {
            let mut text = opener.to_owned();
            for directive in body {
                text.push('\n');
                text.push_str(&directive.render());
                text.push_str(continuation);
            }
            if close {
                text.push('\n');
                text.push_str(closer);
            }
            text
        });
    let item = prop_oneof![
        6 => directive(true).prop_map(|d| d.render()),
        1 => (0_u8..2, prop::collection::vec(directive(true), 0..3)).prop_map(|(c, body)| {
            let body: Vec<_> = body.iter().map(Directive::render).collect();
            format!("%if {c}\n{}\n%endif", body.join("\n"))
        }),
        1 => (super::name(), "[a-z0-9]{0,4}")
            .prop_map(|(name, body)| format!("Macros:\n%define {name} {body}\n:Macros")),
        1 => join,
        1 => Just("# comment".to_owned()),
        1 => Just(String::new()),
    ];
    (
        prop::collection::vec(item, 0..8),
        prop::option::of((super::name(), "[a-z0-9]{0,4}")),
    )
        .prop_map(|(items, open_macros)| {
            let mut text = items.join("\n");
            if let Some((name, body)) = open_macros {
                text.push_str(&format!("\nMacros:\n%define {name} {body}\n"));
            }
            text
        })
}

const PRJCONF_BYTES: &[u8] = b"abcPrefer:Macros:%if %endif !*\n\t #FromScratch:{}";

/// Bytes that are likely to exercise the config reader and combiner.
pub fn config_bytes() -> impl Strategy<Value = Vec<u8>> {
    super::bytes_from(PRJCONF_BYTES, 200)
}
