use std::collections::BTreeMap;
use std::sync::LazyLock;

use obsr_db::source::packages::{PackageFields, PackageMetaSpec};
use obsr_db::source::scm::issues::{ScmSyncIssue, ScmSyncIssueCode};
use obsr_model::types::PackageName;
use obsr_model::xml;
use obsr_storage_client::v1::scmsync::{ScmsyncOutput, ScmsyncRejection};
use quick_xml::se::{QuoteLevel, Serializer};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::link::spec;

// Limits are on decoded bytes, matching the upstream project output limits.
const META_LIMIT: usize = 1_000_000;
const CONFIG_LIMIT: usize = 1_000_000;
const LINK_LIMIT: usize = 100_000;
const INFO_LIMIT: usize = 100_000;

type Outputs<'a> = BTreeMap<(&'a str, Option<&'a str>), &'a ScmsyncOutput>;

/// A parsed project projection, retaining names with unapplied metadata.
#[derive(Debug)]
pub(super) struct ProjectPlan {
    pub(super) packages: BTreeMap<PackageName, PackagePlan>,
    pub(super) config: ConfigPlan,
    pub(super) issues: Vec<ScmSyncIssue>,
}

/// An incoming package; absent metadata means leave the entire package unchanged.
#[derive(Debug, Default)]
pub(super) struct PackagePlan {
    pub(super) meta: Option<PackageMetaSpec>,
    pub(super) link: Option<Vec<u8>>,
    pub(super) info: Option<String>,
}

/// The effect of the project output on `_config`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ConfigPlan {
    Delete,
    Set(String),
    Preserve,
}

/// Parses a complete projection; duplicate names and excessive package counts reject it outright.
pub(super) fn parse_project(
    files: Vec<ScmsyncOutput>,
    max_packages: usize,
) -> Result<ProjectPlan, ScmsyncRejection> {
    let mut by_name = BTreeMap::new();
    let mut count = 0;
    for file in &files {
        let name = file.name.as_str();
        // The last suffix is part of the key; foo and foo. remain distinct.
        let key = name
            .rsplit_once('.')
            .map_or((name, None), |(stem, suffix)| (stem, Some(suffix)));
        if by_name.insert(key, file).is_some() {
            return Err(ScmsyncRejection::InvalidResult);
        }
        count += usize::from(key.1 == Some("xml"));
    }
    if count > max_packages {
        return Err(ScmsyncRejection::LimitExceeded);
    }

    let mut issues = Vec::new();
    let mut packages = BTreeMap::new();
    for (&(name, suffix), &file) in &by_name {
        if suffix != Some("xml") {
            continue;
        }
        let name = match PackageName::try_from(name) {
            Ok(name) if managed_package(&name) => name,
            _ => {
                issues.push(issue(name, ScmSyncIssueCode::InvalidName));
                continue;
            }
        };
        let package = match parse_package(&name, file, &by_name, &mut issues) {
            Ok(package) => package,
            Err(code) => {
                issues.push(issue(name.as_str(), code));
                PackagePlan::default()
            }
        };
        packages.insert(name, package);
    }
    let config = match parse_config(by_name.get(&("_config", None)).copied()) {
        Ok(config) => config,
        Err(code) => {
            issues.push(issue("_config", code));
            ConfigPlan::Preserve
        }
    };
    Ok(ProjectPlan {
        packages,
        config,
        issues,
    })
}

/// Reports whether a package is eligible for sync projection and removal.
pub(super) fn managed_package(name: &PackageName) -> bool {
    !matches!(name.as_str(), "_project" | "_product" | "_pattern")
}

fn parse_package(
    name: &PackageName,
    file: &ScmsyncOutput,
    by_name: &Outputs<'_>,
    issues: &mut Vec<ScmSyncIssue>,
) -> Result<PackagePlan, ScmSyncIssueCode> {
    let meta = parse_meta(&decode(file, META_LIMIT, ScmSyncIssueCode::InvalidMeta)?)?;
    let link = if meta.scmsync.is_some() {
        None
    } else {
        by_name
            .get(&(name.as_str(), Some("link")))
            .map(|file| {
                let bytes = decode(file, LINK_LIMIT, ScmSyncIssueCode::InvalidLink)?;
                parse_link(&bytes)
            })
            .transpose()?
    };
    let info = by_name
        .get(&(name.as_str(), Some("info")))
        .and_then(|file| match file.decode(INFO_LIMIT) {
            Ok(bytes) => parse_info(bytes),
            Err(ScmsyncRejection::LimitExceeded) => {
                issues.push(issue(name.as_str(), ScmSyncIssueCode::TooLarge));
                None
            }
            Err(_) => None,
        });
    Ok(PackagePlan {
        meta: Some(meta),
        link,
        info,
    })
}

fn parse_config(file: Option<&ScmsyncOutput>) -> Result<ConfigPlan, ScmSyncIssueCode> {
    let Some(file) = file else {
        return Ok(ConfigPlan::Delete);
    };
    let bytes = decode(file, CONFIG_LIMIT, ScmSyncIssueCode::InvalidConfig)?;
    if bytes.is_empty() {
        return Ok(ConfigPlan::Delete);
    }
    if bytes.contains(&0) {
        return Err(ScmSyncIssueCode::InvalidConfig);
    }
    String::from_utf8(bytes)
        .map(ConfigPlan::Set)
        .map_err(|_| ScmSyncIssueCode::InvalidConfig)
}

fn decode(
    file: &ScmsyncOutput,
    limit: usize,
    invalid: ScmSyncIssueCode,
) -> Result<Vec<u8>, ScmSyncIssueCode> {
    file.decode(limit).map_err(|rejection| match rejection {
        ScmsyncRejection::LimitExceeded => ScmSyncIssueCode::TooLarge,
        _ => invalid,
    })
}

#[derive(Deserialize, Serialize)]
#[serde(rename = "package")]
struct MetaXml {
    // The filename and the claim supply the authoritative names.
    #[serde(rename = "@name", skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    releasename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bcntsynctag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scmsync: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    person: Vec<IgnoredPerson>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    group: Vec<IgnoredGroup>,
}

#[derive(Deserialize, Serialize)]
struct IgnoredPerson {
    #[serde(rename = "@userid", skip_serializing_if = "Option::is_none")]
    userid: Option<String>,
    #[serde(rename = "@role", skip_serializing_if = "Option::is_none")]
    role: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct IgnoredGroup {
    #[serde(rename = "@groupid", skip_serializing_if = "Option::is_none")]
    groupid: Option<String>,
    #[serde(rename = "@role", skip_serializing_if = "Option::is_none")]
    role: Option<String>,
}

fn parse_meta(input: &[u8]) -> Result<PackageMetaSpec, ScmSyncIssueCode> {
    let invalid = ScmSyncIssueCode::InvalidMeta;
    let input = str::from_utf8(input).map_err(|_| invalid)?;
    let meta: MetaXml = xml::from_str_strict(input).map_err(|_| invalid)?;
    let scmsync = meta
        .scmsync
        .filter(|url| !url.is_empty())
        .map(|url| url.parse())
        .transpose()
        .map_err(|_| invalid)?;
    Ok(PackageMetaSpec {
        fields: PackageFields {
            title: meta.title.unwrap_or_default(),
            description: meta.description.unwrap_or_default(),
            releasename: meta.releasename,
            url: meta.url,
            bcntsynctag: meta.bcntsynctag,
            ..PackageFields::default()
        },
        scmsync,
        ..PackageMetaSpec::default()
    })
}

fn parse_link(input: &[u8]) -> Result<Vec<u8>, ScmSyncIssueCode> {
    static OBS_XML: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"&apos;|<topadd/>|\r|[\x7f-\u{009f}]")
            .expect("the fixed OBS XML serialization pattern must compile")
    });

    let invalid = ScmSyncIssueCode::InvalidLink;
    let link = spec::parse(input).map_err(|_| invalid)?;
    // The upstream writer recognizes a single patch group.
    if link.project.is_some() || link.patches.len() > 1 {
        return Err(invalid);
    }
    let mut output = String::new();
    let mut serializer = Serializer::new(&mut output);
    serializer.indent(' ', 2).set_quote_level(QuoteLevel::Full);
    link.serialize(serializer).map_err(|_| invalid)?;
    output.push('\n');
    // OBS leaves apostrophes literal, expands empty text elements, and filters
    // C1 controls and normalizes carriage returns before writing the tree.
    let canonical =
        OBS_XML.replace_all(&output, |captures: &regex::Captures<'_>| {
            match &captures[0] {
                "&apos;" => "'",
                "<topadd/>" => "<topadd></topadd>",
                "\r" => "\n",
                _ => "",
            }
        });
    Ok(match canonical {
        std::borrow::Cow::Borrowed(_) => output.into_bytes(),
        std::borrow::Cow::Owned(output) => output.into_bytes(),
    })
}

fn parse_info(bytes: Vec<u8>) -> Option<String> {
    let mut info = String::from_utf8(bytes).ok()?;
    if info.ends_with('\n') {
        info.pop();
        if info.ends_with('\r') {
            info.pop();
        }
    }
    (!info.is_empty() && !info.chars().any(char::is_control)).then_some(info)
}

/// Compares incoming info with a trailing revision marker using either length as a prefix.
pub(super) fn info_changed(comment: &str, incoming: &str) -> bool {
    let previous = comment
        .strip_suffix(']')
        .and_then(|comment| comment.rsplit_once("[info="))
        .map(|(_, info)| info)
        .filter(|info| {
            (1..=128).contains(&info.len())
                && info
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        });
    !previous
        .is_some_and(|previous| incoming.starts_with(previous) || previous.starts_with(incoming))
}

fn issue(name: &str, code: ScmSyncIssueCode) -> ScmSyncIssue {
    let name = if name.is_empty() { ".xml" } else { name };
    if let Ok(issue) = ScmSyncIssue::new(name, code) {
        return issue;
    }
    let mut sanitized = String::with_capacity(name.len().min(255));
    for ch in name.chars() {
        let ch = if ch.is_control() { '?' } else { ch };
        if sanitized.len() + ch.len_utf8() > 255 {
            break;
        }
        sanitized.push(ch);
    }
    ScmSyncIssue::new(sanitized, code).expect("sanitized diagnostic names fit in 1–255 bytes")
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use proptest::prelude::*;

    use super::*;

    fn file(name: &str, data: impl AsRef<[u8]>) -> ScmsyncOutput {
        ScmsyncOutput {
            name: name.to_owned(),
            data: STANDARD.encode(data),
        }
    }

    #[test]
    fn invalid_package_names_and_xml_do_not_erase_valid_presence() {
        let invalid_names = [
            "",
            "bad\0name",
            "_project",
            "_product",
            "_pattern",
            "ordinary:flavor",
            "_product:",
            "_patchinfo:x:y",
        ];
        let mut files: Vec<_> = invalid_names
            .iter()
            .map(|name| file(&format!("{name}.xml"), "<package/>"))
            .collect();
        files.extend([
            file("valid.xml", "<package><lock/></package>"),
            file("_product:x.xml", "<package/>"),
            file("_patchinfo:x.xml", "<package/>"),
            file("_patchinfo.xml", "<package/>"),
            file("orphan.link", "not XML"),
        ]);
        let plan = parse_project(files, 100).unwrap();
        assert!(plan.packages["valid"].meta.is_none());
        for name in ["_product:x", "_patchinfo:x", "_patchinfo"] {
            assert!(plan.packages[name].meta.is_some(), "{name}");
        }
        assert_eq!(plan.packages.len(), 4);
        for name in [
            ".xml",
            "bad?name",
            "_project",
            "_product",
            "_pattern",
            "ordinary:flavor",
            "_product:",
            "_patchinfo:x:y",
        ] {
            assert!(
                plan.issues
                    .contains(&issue(name, ScmSyncIssueCode::InvalidName)),
                "{name}"
            );
        }
        assert!(
            plan.issues
                .contains(&issue("valid", ScmSyncIssueCode::InvalidMeta))
        );
    }

    #[test]
    fn limits_and_duplicate_names_reject_the_whole_projection() {
        let duplicate = parse_project(vec![file("unknown", ""), file("unknown", "bad")], 1);
        assert!(matches!(duplicate, Err(ScmsyncRejection::InvalidResult)));
        let files = vec![file("one.xml", ""), file("two.xml", "")];
        assert!(matches!(
            parse_project(files, 1),
            Err(ScmsyncRejection::LimitExceeded)
        ));
        assert!(
            parse_project(
                vec![
                    file("one.xml", "<package/>"),
                    file("unknown", ""),
                    file("unknown.", ""),
                ],
                1,
            )
            .is_ok()
        );
    }

    #[test]
    fn metadata_uses_the_server_identity_and_ignores_role_values() {
        let meta = parse_meta(
            br#"<package name="../other" project="not a project">
                <title>Title &amp; text</title>
                <person userid="unknown" role="unsupported"/>
                <description>  <![CDATA[<details>]]>  </description>
                <group groupid="unknown" role="maintainer"/>
                <releasename>release</releasename>
                <url>https://example.test/pkg</url>
                <bcntsynctag>shared</bcntsynctag>
                <scmsync>https://example.test/repo</scmsync>
                <person userid="another" role="maintainer"/>
            </package>"#,
        )
        .unwrap();
        assert_eq!(meta.fields.title, "Title & text");
        assert_eq!(meta.fields.description, "  <details>  ");
        assert_eq!(meta.fields.releasename.as_deref(), Some("release"));
        assert_eq!(meta.fields.url.as_deref(), Some("https://example.test/pkg"));
        assert_eq!(meta.fields.bcntsynctag.as_deref(), Some("shared"));
        assert_eq!(
            meta.scmsync,
            Some("https://example.test/repo".parse().unwrap())
        );
        assert!(meta.children.people.is_empty());
        assert!(meta.children.groups.is_empty());
    }

    #[test]
    fn metadata_rejects_unexpected_structure_and_invalid_urls() {
        for input in [
            "",
            "<other/>",
            "<package/><package/>",
            "<package><title>a</title><title>b</title></package>",
            "<package access='hidden'/>",
            "<package><title lang='en'>hi</title></package>",
            "<package><title><b>hi</b></title></package>",
            "<package><person userid='x' grant='yes'/></package>",
            "<package><group><title>ignored?</title></group></package>",
            "<package><devel project='upstream'/></package>",
            "<package>stray text</package>",
            "<package><description>&unknown;</description></package>",
            "<!DOCTYPE package><package/>",
            "<package><scmsync>file:///local</scmsync></package>",
        ] {
            assert_eq!(
                parse_meta(input.as_bytes()),
                Err(ScmSyncIssueCode::InvalidMeta),
                "{input}"
            );
        }
    }

    #[test]
    fn canonical_local_link_matches_the_obs_backend_writer() {
        // Captured with BSUtil::toxml(BSUtil::fromxml(input, $BSXML::link), $BSXML::link)
        // in the upstream OBS oracle backend image.
        let input = br#"<link rev="7" package="base"><patches><apply name="fix.patch"/><topadd>first &lt; &quot; &apos; &amp; &gt; last</topadd><delete name="old.txt"/><add dir="a&lt;b'c&amp;d&gt;e&quot;f" name="new.txt"/></patches></link>"#;
        let expected = concat!(
            "<link package=\"base\" rev=\"7\">\n",
            "  <patches>\n",
            "    <apply name=\"fix.patch\"/>\n",
            "    <topadd>first &lt; &quot; ' &amp; &gt; last</topadd>\n",
            "    <delete name=\"old.txt\"/>\n",
            "    <add name=\"new.txt\" dir=\"a&lt;b'c&amp;d&gt;e&quot;f\"/>\n",
            "  </patches>\n",
            "</link>\n",
        );
        let link = parse_link(input).unwrap();
        assert_eq!(link, expected.as_bytes());
        assert_eq!(parse_link(&link).unwrap(), link);
        assert_eq!(
            parse_link(br#"<link rev="7" package="base"/>"#).unwrap(),
            b"<link package=\"base\" rev=\"7\"/>\n"
        );
    }

    #[test]
    fn applicable_bad_link_preserves_only_its_package_and_scm_ignores_links() {
        let files = vec![
            file("one.xml", "<package/>"),
            file(
                "one.link",
                "<link project='same-project' package='target'/>",
            ),
            file("two.xml", "<package/>"),
            file("two.link", "<link package='target'/>"),
            file(
                "scm.xml",
                "<package><scmsync>https://example.test/pkg</scmsync></package>",
            ),
            file("scm.link", "not XML"),
            file("scm.info", "abcd\r\n"),
        ];
        let plan = parse_project(files, 3).unwrap();
        assert!(plan.packages["one"].meta.is_none());
        assert_eq!(plan.issues, [issue("one", ScmSyncIssueCode::InvalidLink)]);
        assert_eq!(
            plan.packages["two"].link.as_deref(),
            Some(b"<link package=\"target\"/>\n".as_slice())
        );
        assert!(
            plan.packages["scm"]
                .meta
                .as_ref()
                .unwrap()
                .scmsync
                .is_some()
        );
        assert_eq!(plan.packages["scm"].info.as_deref(), Some("abcd"));
        assert!(plan.packages["scm"].link.is_none());
    }

    #[test]
    fn config_deletes_on_absence_and_preserves_on_invalid_input() {
        assert_eq!(parse_project(vec![], 1).unwrap().config, ConfigPlan::Delete);
        for (data, expected, code) in [
            (b"".to_vec(), ConfigPlan::Delete, None),
            (b"\n".to_vec(), ConfigPlan::Set("\n".to_owned()), None),
            (
                b"x\0y".to_vec(),
                ConfigPlan::Preserve,
                Some(ScmSyncIssueCode::InvalidConfig),
            ),
            (
                vec![0xff],
                ConfigPlan::Preserve,
                Some(ScmSyncIssueCode::InvalidConfig),
            ),
            (
                vec![b'x'; CONFIG_LIMIT + 1],
                ConfigPlan::Preserve,
                Some(ScmSyncIssueCode::TooLarge),
            ),
        ] {
            let plan = parse_project(vec![file("_config", data)], 1).unwrap();
            assert_eq!(plan.config, expected);
            assert_eq!(plan.issues.first().map(ScmSyncIssue::code), code);
        }
    }

    #[test]
    fn malformed_base64_is_not_treated_as_missing() {
        let bad = |name: &str| ScmsyncOutput {
            name: name.to_owned(),
            data: "not/base64!".to_owned(),
        };
        let files = vec![
            bad("invalid.xml"),
            bad("_config"),
            bad("unknown"),
            file("valid.xml", "<package/>"),
        ];
        let plan = parse_project(files, 2).unwrap();
        assert!(plan.packages["valid"].meta.is_some());
        assert!(plan.packages["invalid"].meta.is_none());
        assert_eq!(plan.config, ConfigPlan::Preserve);
        assert_eq!(
            plan.issues,
            [
                issue("invalid", ScmSyncIssueCode::InvalidMeta),
                issue("_config", ScmSyncIssueCode::InvalidConfig),
            ]
        );
    }

    #[test]
    fn decoded_size_limits_do_not_remove_other_packages() {
        let mut allowed_meta = b"<package/>".to_vec();
        allowed_meta.resize(META_LIMIT, b' ');
        let files = vec![
            file("meta.xml", vec![b'x'; META_LIMIT + 1]),
            file("link.xml", "<package/>"),
            file("link.link", vec![b'x'; LINK_LIMIT + 1]),
            file(
                "info.xml",
                "<package><scmsync>https://example.test/pkg</scmsync></package>",
            ),
            file("info.info", vec![b'x'; INFO_LIMIT + 1]),
            file("good.xml", allowed_meta),
        ];
        let plan = parse_project(files, 4).unwrap();
        assert!(plan.packages["meta"].meta.is_none());
        assert!(plan.packages["link"].meta.is_none());
        assert!(plan.packages["info"].meta.is_some());
        assert!(plan.packages["info"].info.is_none());
        assert!(plan.packages["good"].meta.is_some());
        for name in ["meta", "link", "info"] {
            assert!(
                plan.issues
                    .contains(&issue(name, ScmSyncIssueCode::TooLarge)),
                "{name}"
            );
        }
    }

    #[test]
    fn info_is_optional_but_a_present_value_compares_both_prefix_lengths() {
        assert_eq!(parse_info(b"abcdef\n".to_vec()).as_deref(), Some("abcdef"));
        for invalid in [b"".as_slice(), b"\n", b"a\tb", b"a\n\n", b"a\x7f", b"\xff"] {
            assert_eq!(parse_info(invalid.to_vec()), None, "{invalid:?}");
        }
        for (previous, incoming, changed) in [
            ("", "ab", true),
            ("updated [info=abcd]", "abcd", false),
            ("updated [info=abcd]", "ab", false),
            ("updated [info=ab]", "abcd", false),
            ("updated [info=abcd]", "abc0", true),
            ("updated [info=abcd]", "é", true),
            ("updated [info=ABCD]", "ab", true),
            ("updated [info=ab] then text", "ab", true),
            ("updated [info=ab] [info=cd]", "cd", false),
        ] {
            assert_eq!(
                info_changed(previous, incoming),
                changed,
                "{previous:?} {incoming:?}"
            );
        }
        assert!(info_changed(&format!("[info={}]", "a".repeat(129)), "a"));
    }

    proptest! {
        #[test]
        fn untrusted_bytes_are_isolated(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
            let files = vec![
                file("untrusted.xml", &bytes),
                file("known.xml", "<package/>"),
                file("linked.xml", "<package/>"),
                file("linked.link", &bytes),
                file("_config", bytes),
            ];
            let plan = parse_project(files, 3).unwrap();
            prop_assert!(plan.packages["known"].meta.is_some());
            prop_assert!(plan.packages.contains_key("untrusted"));
            prop_assert!(plan.packages.contains_key("linked"));
        }

        #[test]
        fn arbitrary_names_fit_diagnostics(name in ".{0,350}") {
            let issue = issue(&name, ScmSyncIssueCode::InvalidName);
            let diagnostic = issue.package_name();
            prop_assert!((1..=255).contains(&diagnostic.len()));
            prop_assert!(!diagnostic.chars().any(char::is_control));
        }
    }
}
