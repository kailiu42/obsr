use std::env;
use std::fs;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use roxmltree::Document;
use tempfile::NamedTempFile;

use super::{Normalized, Options, capture, normalize, validate_selector};
use crate::rewrite::Rewrites;

fn plain(source: &str) -> Normalized {
    normalize(source.as_bytes(), &Options::default(), &Rewrites::default()).unwrap()
}

#[test]
fn c14n_preserves_prefix_aliases_bindings_and_xml_escaping() {
    let input = concat!(
        "<?xml version='1.0'?>\r\n<!-- outside --><?preroot one?>",
        "<r xmlns:y='urn:a' y:q='1&#x9;&#xA;&#xD;&quot;",
        "&lt;&amp;&gt;' xmlns='urn:def' xmlns:z='urn:z' xmlns:x='urn:a'",
        " a='space\there\r\nnext' z:a='last' x:z='first'>\r\n",
        " <y:child xmlns:z='urn:z' xmlns:y='urn:b' y:one='2' />",
        " <flat xmlns=''><n xmlns='' xml:lang='en' /></flat>",
        " <x:child xmlns:u='urn:unused'>&gt;<![CDATA[<]]>&amp;&#13;",
        "<!-- inline --><?drop here?>é</x:child>\r\n",
        "</r><?postroot two?>"
    );
    let expected = concat!(
        r#"<r xmlns="urn:def" xmlns:x="urn:a" xmlns:y="urn:a" xmlns:z="urn:z""#,
        r#" a="space here next" y:q="1&#x9;&#xA;&#xD;&quot;&lt;&amp;>" x:z="first" z:a="last">"#,
        r#"<y:child xmlns:y="urn:b" y:one="2"></y:child>"#,
        r#"<flat xmlns=""><n xml:lang="en"></n></flat>"#,
        r#"<x:child xmlns:u="urn:unused">&gt;&lt;&amp;&#xD;é</x:child></r>"#
    );
    assert_eq!(plain(input).canonical, expected);
    assert_eq!(plain(expected).canonical, expected);
    assert_eq!(plain("<r>&#13;\r<b/>\r\n</r>").canonical, "<r><b></b></r>");
    assert_eq!(
        plain("<r>x&#13;\r<b/>\r\n</r>").canonical,
        "<r>x&#xD;\n<b></b>\n</r>"
    );
}

#[test]
fn formatting_does_not_remove_mixed_text_or_xml_space() {
    let input = "<r>\n <p>before <b/> \n <b/> after</p>\n \
                 <pad> \t </pad>\n <x xml:space='preserve'>\n <y xml:space='default'>\n \
                 <z/>\n </y>\n </x>\n <nb><i/>\u{a0}</nb>\n </r>";
    assert_eq!(
        plain(input).canonical,
        "<r><p>before <b></b> \n <b></b> after</p><pad> \t </pad>\
         <x xml:space=\"preserve\">\n <y xml:space=\"default\"><z></z></y>\n </x>\
         <nb><i></i>\u{a0}</nb></r>"
    );
    assert_eq!(
        capture(input.as_bytes(), "/r/x/y").unwrap(),
        "\n \n ",
        "capture must not remove whitespace even if xml:space resets"
    );
}

#[test]
fn xml_rejects_unsafe_or_noncanonical_inputs() {
    for input in [
        "<!DOCTYPE r SYSTEM 'urn:external'><r/>",
        "<!DOCTYPE r [<!ENTITY e 'expanded'>]><r>&e;</r>",
        "<r xmlns='relative'/>",
        "<r><unclosed></r>",
    ] {
        assert!(
            normalize(input.as_bytes(), &Options::default(), &Rewrites::default()).is_err(),
            "{input}"
        );
    }
    let too_deep = format!("{}{}", "<r>".repeat(257), "</r>".repeat(257));
    assert!(
        normalize(
            too_deep.as_bytes(),
            &Options::default(),
            &Rewrites::default()
        )
        .is_err()
    );
}

#[test]
fn selector_captures_use_absolute_paths_descendants_predicates_and_wildcards() {
    let input = r#"<r><entry name="x/y]s" time="1 &amp; 2">A<q>B</q>C</entry>
                   <p><entry name="x/y]s" time="3"/><entry name="é"/></p></r>"#
        .as_bytes();
    assert_eq!(
        capture(input, "/r/entry[@name='x/y]s']/@time").unwrap(),
        "1 & 2"
    );
    assert_eq!(capture(input, "/r/entry").unwrap(), "ABC");
    assert_eq!(capture(input, "//p/*[2]/@name").unwrap(), "é");
    assert!(capture(input, "//entry").is_err());
    assert!(capture(input, "/entry").is_err());
    for invalid in [
        "",
        "/",
        "entry",
        "/a/",
        "/a//b",
        "/a/@",
        "//a/@b/c",
        "/@",
        "/a[0]",
        "/a[-1]",
        "/a[@name=x]",
        "/a[@name='x' or @name='y']",
        "/a[@name='x'][2]",
        "/a[(foo)]",
        "/a[@*='x']",
        "/a::b",
        "/a[b='x']",
        "/a/../b",
        "/a | /b",
    ] {
        assert!(validate_selector(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn mask_and_rewrite_preserve_shape_and_require_strict_values() {
    let options: Options = toml::from_str(
        r#"
        mask = [
            "//entry/@mtime",
            "/r/entry[@name='x']",
            { selector = "//missing", optional = true },
            "//entry/@name",
            "//entry[@name='x']/@version",
        ]
        "#,
    )
    .unwrap();
    let result = normalize(
        b"<r server='http://oracle/admin' userid='Admin'><entry name='x' version='123' mtime='7'>\
          volatile <detail>Administrator</detail> mixed</entry><md5>Admin</md5><src xsrcmd5='Admin'/></r>",
        &options,
        &Rewrites {
            base_url: Some("http://oracle/admin".to_owned()),
            logins: [("admin".to_owned(), "Admin".to_owned())].into(),
        },
    )
    .unwrap();
    assert_eq!(result.hits, [1, 1, 0, 1, 1]);
    assert_eq!(
        result.canonical,
        "<r server=\"{{base_url}}\" userid=\"{{login:admin}}\"><entry mtime=\"{{masked}}\" \
         name=\"{{masked}}\" version=\"{{masked}}\">{{masked}}<detail>Administrator</detail>\
         {{masked}}</entry><md5>Admin</md5><src xsrcmd5=\"Admin\"></src></r>"
    );
    assert!(toml::from_str::<Options>("unorderd = []").is_err());
    assert!(toml::from_str::<Options>("mask = [{selector = '/a', optinal = true}]").is_err());
    assert!(
        toml::from_str::<Options>("unordered = ['/a/@time']")
            .unwrap()
            .validate()
            .is_err()
    );
}

#[test]
fn protection_error_prose_is_equal_across_admin_login_rewrites() {
    let body = r#"<status code="change_package_protection_level">
  <summary>admin rights are required to raise the protection level of a package</summary>
</status>"#;
    let options = Options::default();
    let normalize_with_login = |body: &str, login: &str| {
        normalize(
            body.as_bytes(),
            &options,
            &Rewrites {
                logins: [("admin".to_owned(), login.to_owned())].into(),
                ..Rewrites::default()
            },
        )
        .unwrap()
    };
    let upstream = normalize_with_login(body, "Admin");
    let target = normalize_with_login(body, "admin");
    let differences = upstream.diff(&target);
    assert!(differences.is_empty(), "{differences:?}");
    let differences = target.diff(&upstream);
    assert!(differences.is_empty(), "{differences:?}");

    let changed = normalize_with_login(&body.replace("raise", "lower"), "admin");
    let differences = upstream.diff(&changed);
    assert_eq!(differences.len(), 1, "{differences:?}");
    assert_eq!(differences[0].kind, "text-changed");
    assert_eq!(differences[0].path, "/status/summary");
}

#[test]
fn identical_original_values_cannot_bypass_masks() {
    let body = b"<event actor='admin'>admin</event>";
    let options: Options = toml::from_str("mask = ['/event', '/event/@actor']").unwrap();
    let rewrites = Rewrites {
        logins: [("admin".to_owned(), "admin".to_owned())].into(),
        ..Rewrites::default()
    };
    let masked = normalize(body, &options, &rewrites).unwrap();
    let unmasked = normalize(body, &Options::default(), &rewrites).unwrap();

    let differences = masked.diff(&unmasked);
    assert_eq!(differences.len(), 2, "{differences:?}");
    let expected = [
        ("/event/@actor", "attribute-changed"),
        ("/event", "text-changed"),
    ];
    for (difference, (path, kind)) in differences.iter().zip(expected) {
        assert_eq!(difference.path, path);
        assert_eq!(difference.kind, kind);
        assert_eq!(difference.before.as_deref(), Some("{{masked}}"));
    }
}

#[test]
fn masks_cannot_touch_checksums_via_wildcards_or_child_text() {
    let input = b"<r xmlns:s='urn:sum'><s:srcmd5><part>1</part></s:srcmd5>\
                  <sibling s:md5='2'/></r>";
    for selector in ["/r/@srcmd5", "//s:srcmd5", "/r/*", "//sibling/@*", "//part"] {
        let options: Options = toml::from_str(&format!("mask = [{selector:?}]")).unwrap();
        let error = normalize(input, &options, &Rewrites::default()).unwrap_err();
        assert!(
            error.to_string().contains("strict checksum"),
            "{selector}: {error}"
        );
    }
    let masked_parent: Options = toml::from_str("mask = ['/r']").unwrap();
    let normalized = normalize(input, &masked_parent, &Rewrites::default()).unwrap();
    assert!(
        normalized
            .canonical
            .contains("<s:srcmd5><part>1</part></s:srcmd5>")
    );
}

#[test]
fn unordered_children_use_canonical_subtree_order_without_flattening() {
    let a = "<r><entries><z/><entry n='2'/><entry n='1'/></entries></r>";
    let b = "<r><entries><entry n='1'/><z/><entry n='2'/></entries></r>";
    let differences = plain(a).diff(&plain(b));
    assert_eq!(differences.len(), 1);
    assert_eq!(differences[0].path, "/r/entries");
    assert_eq!(differences[0].kind, "order");
    assert!(!differences[0].checksum);
    let options: Options = toml::from_str("unordered = ['/r/entries']").unwrap();
    let normalize_order =
        |input: &str| normalize(input.as_bytes(), &options, &Rewrites::default()).unwrap();
    assert_eq!(normalize_order(a).canonical, normalize_order(b).canonical);
    let before = normalize_order(
        "<r><entries><e md5='b' name='first'/><e md5='a' name='second'/></entries></r>",
    );
    let after = normalize_order(
        "<r><entries><e md5='0' name='first'/><e md5='a' name='second'/></entries></r>",
    );
    let differences = before.diff(&after);
    assert_eq!(differences.len(), 1, "{differences:?}");
    assert_eq!(differences[0].path, "/r/entries/e[@name='first']/@md5");
    assert!(differences[0].checksum);
    assert!(
        normalize(
            b"<r><entries><e/>text<e/></entries></r>",
            &options,
            &Rewrites::default()
        )
        .unwrap_err()
        .to_string()
        .contains("mixed content")
    );
}

#[test]
fn moving_content_across_text_is_an_order_difference() {
    let before = plain("<r>Hello <b/> world <i/>!</r>");
    let after = plain("<r><b/>Hello <i/> world !</r>");
    let differences = before.diff(&after);
    assert!(
        differences
            .iter()
            .any(|diff| diff.kind == "order" && diff.path == "/r")
    );
    let before = plain("<r>before <b/></r>");
    let after = plain("<r><b/>before </r>");
    let difference = &before.diff(&after)[0];
    assert_eq!(difference.kind, "order");
    assert!(!difference.checksum);
}

#[test]
fn diffs_locate_named_and_positional_nodes_and_bound_value_previews() {
    let old = "é".repeat(200);
    let before = plain(&format!(
        "<r><entry name='x/y' mtime='{old}'/><a>1</a><a>2</a></r>"
    ));
    let after = plain("<r><entry name='x/y' mtime='new'/><a>1</a><a>changed</a></r>");
    let differences = before.diff(&after);
    assert_eq!(differences.len(), 2);
    let time = &differences[0];
    assert_eq!(time.path, "/r/entry[@name='x/y']/@mtime");
    assert_eq!(time.before.as_ref().unwrap().chars().count(), 121);
    assert_eq!(time.after.as_deref(), Some("new"));
    assert!(before.matches("//entry[@name='x/y']/@mtime", time).unwrap());
    assert!(after.matches("//entry[@mtime='new']/@mtime", time).unwrap());
    assert!(
        !before
            .matches("//entry[@mtime='new']/@mtime", time)
            .unwrap()
    );
    assert!(!before.matches("//entry", time).unwrap());
    let duplicate = &differences[1];
    assert_eq!(duplicate.path, "/r/a[2]");
    assert!(after.matches("/r/a[2]", duplicate).unwrap());
    assert!(!after.matches("/r/a[1]", duplicate).unwrap());
}

#[test]
fn optional_fields_can_be_missing_but_checksums_cannot_be_waived() {
    let options: Options = toml::from_str(
        "mask = [{selector = '/r/@mtime', optional = true},
                 {selector = '/r/volatile', optional = true}]",
    )
    .unwrap();
    let normalized =
        |input: &str| normalize(input.as_bytes(), &options, &Rewrites::default()).unwrap();
    let missing = normalized("<r/>");
    let present = normalized("<r mtime='1'><volatile>yesterday</volatile></r>");
    assert!(missing.diff(&present).is_empty());
    assert!(present.diff(&missing).is_empty());

    let protected = normalized(
        "<r mtime='1'><volatile><entry name='x' md5='a'/><lsrcmd5>b</lsrcmd5></volatile></r>",
    );
    let extra = missing.diff(&protected);
    let absent = protected.diff(&missing);
    for differences in [&extra, &absent] {
        assert_eq!(differences.len(), 2);
        assert!(differences.iter().all(|diff| diff.checksum));
        assert_eq!(differences[0].path, "/r/volatile/entry[@name='x']/@md5");
        assert_eq!(differences[1].path, "/r/volatile/lsrcmd5");
        assert!(!protected.matches("//*", &differences[1]).unwrap());
    }
    assert_eq!(extra[0].after.as_deref(), Some("a"));
    assert_eq!(absent[0].before.as_deref(), Some("a"));
    assert_eq!(absent[1].before.as_deref(), Some("b"));

    let changed = normalized(
        "<r mtime='9'><volatile><entry name='x' md5='b'/><lsrcmd5>c</lsrcmd5></volatile></r>",
    );
    let differences = protected.diff(&changed);
    assert_eq!(differences.len(), 2);
    assert!(differences.iter().all(|diff| diff.checksum));
    assert!(!changed.matches("//entry/@md5", &differences[0]).unwrap());
}

#[test]
fn known_selector_never_matches_an_unrelated_sibling_on_the_other_side() {
    let left = plain("<r><a flag='removed'/><a flag='kept'/></r>");
    let right = plain("<r><a flag='kept'/></r>");
    let differences = left.diff(&right);
    assert_eq!(differences.len(), 1);
    assert_eq!(differences[0].path, "/r/a[1]");
    assert!(
        left.matches("//a[@flag='removed']", &differences[0])
            .unwrap()
    );
    assert!(!right.matches("//a[@flag='kept']", &differences[0]).unwrap());
}

#[test]
fn c14n_matches_xmllint_on_upstream_examples() -> Result<()> {
    match Command::new("xmllint").arg("--version").output() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            ensure!(
                env::var("OBSR_REQUIRE_XMLLINT").ok().as_deref() != Some("1"),
                "xmllint is required"
            );
            eprintln!("skipping upstream XML C14N cross-check: xmllint unavailable");
            return Ok(());
        }
        result => ensure!(result?.status.success(), "xmllint --version failed"),
    }
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("upstream/api");
    let mut examples = Vec::new();
    for entry in fs::read_dir(&source).with_context(|| format!("reading {}", source.display()))? {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "xml") {
            examples.push(path);
        }
    }
    assert!(!examples.is_empty(), "upstream XML corpus is empty");
    examples.sort_unstable();
    for path in examples {
        let source = fs::read_to_string(&path)?;
        let mut fixture = NamedTempFile::new()?;
        fixture.write_all(preprocess_for_xmllint(&source)?.as_bytes())?;
        let expected = Command::new("xmllint")
            .args(["--nonet", "--c14n"])
            .arg(fixture.path())
            .output()?;
        assert!(
            expected.status.success(),
            "{}: {}",
            path.display(),
            String::from_utf8_lossy(&expected.stderr)
        );
        let actual = normalize(source.as_bytes(), &Options::default(), &Rewrites::default())
            .with_context(|| format!("normalizing {}", path.display()))?;
        assert_eq!(
            actual.canonical,
            String::from_utf8(expected.stdout)?,
            "{}",
            path.display()
        );
    }
    Ok(())
}

/// Apply only the harness formatting policy to the original source, preserving
/// the raw namespace declarations, attribute order, and escapes for the oracle.
fn preprocess_for_xmllint(source: &str) -> Result<String> {
    use super::tree::{is_checksum, text, xml_whitespace};

    let document = Document::parse(source)?;
    let mut removed = Vec::new();
    for node in document.descendants() {
        if node.is_comment() || node.is_pi() {
            removed.push(node.range());
            continue;
        }
        if !node.is_element() {
            continue;
        }
        let preserve = node
            .ancestors()
            .filter(roxmltree::Node::is_element)
            .find_map(|ancestor| {
                ancestor.attribute(("http://www.w3.org/XML/1998/namespace", "space"))
            })
            == Some("preserve")
            || node
                .ancestors()
                .filter(roxmltree::Node::is_element)
                .any(|ancestor| is_checksum(ancestor.tag_name().name()));
        if preserve
            || node.first_element_child().is_none()
            || !node.children().filter_map(text).all(xml_whitespace)
        {
            continue;
        }
        for blank in node.children().filter(roxmltree::Node::is_text) {
            // A roxmltree text node can merge adjacent CDATA and ordinary text;
            // use its next lexical boundary rather than its first token's end.
            let end = blank.next_sibling().map_or_else(
                || {
                    source[..node.range().end]
                        .rfind("</")
                        .context("missing closing tag")
                },
                |next| Ok(next.range().start),
            )?;
            removed.push(blank.range().start..end);
        }
    }
    removed.sort_unstable_by_key(|range| range.start);
    let mut result = String::new();
    let mut offset = 0;
    for range in removed {
        result.push_str(&source[offset..range.start]);
        offset = range.end;
    }
    result.push_str(&source[offset..]);
    Ok(result)
}
