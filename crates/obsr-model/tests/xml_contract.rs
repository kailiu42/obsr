use obsr_model::xml::{self, XmlError};
use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename = "root")]
struct Document {
    #[serde(rename = "entry", default)]
    entries: Vec<Entry>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Entry {
    #[serde(rename = "@name", default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<String>,
}

#[test]
fn strict_preserves_paths_within_repeated_children() {
    let input =
        r#"<root><entry name="ok"><title>a</title></entry><entry><title>b</title></entry></root>"#;
    assert_eq!(
        xml::from_str::<Document>(input).expect("valid XML"),
        xml::from_str_strict::<Document>(input).expect("valid strict XML")
    );
    for (input, expected) in [
        (r#"<root extra=""><entry/></root>"#, "/root/@extra"),
        ("<root><extra><entry/></extra></root>", "/root/extra"),
        ("<root><entry><extra/></entry></root>", "/root/entry/extra"),
        (
            "<root><entry/><entry wrong=\"\"/></root>",
            "/root/entry[2]/@wrong",
        ),
        (
            "<root><entry>hidden text</entry></root>",
            "/root/entry/text()",
        ),
        ("<not-root><entry/></not-root>", "/not-root"),
    ] {
        xml::from_str::<Document>(input).expect("unknown content is permitted on read");
        let error = xml::from_str_strict::<Document>(input);
        assert!(
            matches!(error, Err(XmlError::Unsupported { ref path }) if path == expected),
            "{input}: {error:?}"
        );
    }
}

#[test]
fn strict_requires_one_xml_document_and_no_dtd() {
    for input in [
        "<root/><root/>",
        "<root/>discarded",
        "<root>",
        "<!DOCTYPE root><root/>",
        "<root><entry><title>\0</title></entry></root>",
        "<root><entry><title>&#xb;</title></entry></root>",
        r#"<root><entry name="&#xb;"/></root>"#,
    ] {
        assert!(xml::from_str_strict::<Document>(input).is_err(), "{input}");
    }
    let text = "<root><entry><title>A&#x20;&amp;<![CDATA[ B]]></title></entry></root>";
    let result = xml::from_str_strict::<Document>(text).expect("equivalent text encodings");
    assert_eq!(result.entries[0].title.as_deref(), Some("A & B"));
}

#[test]
fn output_matches_obs_control_escapes_without_double_escaping() {
    let doc = Document {
        entries: vec![Entry {
            name: Some("a\u{7f}b".into()),
            title: Some("A\0\u{b}\u{fffe} & &#x1; B".into()),
        }],
    };
    let xml = xml::to_string(&doc).expect("OBS XML output");
    assert_eq!(
        xml,
        "<root>\n  <entry name=\"a&amp;#x7f;b\">\n    <title>A&amp;#x0;&amp;#xb;&amp;#xfffe; &amp; &amp;#x1; B</title>\n  </entry>\n</root>\n"
    );
}
