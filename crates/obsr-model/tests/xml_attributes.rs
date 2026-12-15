mod support;

use obsr_model::types::LocalRole;
use obsr_model::xml::attribute::{
    Attribute, Attributes, Definition, Issue, Namespace, Rule, ValueList,
};
use obsr_model::xml::{from_str, from_str_strict, to_string};
use support::{Schema, assert_contract};

#[test]
fn namespace_contract() {
    assert_contract::<Namespace>(
        include_str!("data/upstream/samples/attribute_namespace_meta.xml"),
        Some(Schema::Xsd("attribute_namespace_meta.xsd")),
    );
    let xml =
        r#"<namespace name="TEST"><modifiable_by user="adrian" group="test_group"/></namespace>"#;
    let namespace = from_str_strict::<Namespace>(xml).unwrap();
    assert_eq!(
        namespace.modifiable_by,
        [Rule {
            user: Some("adrian".parse().unwrap()),
            group: Some("test_group".parse().unwrap()),
            role: None,
        }],
    );
}

#[test]
fn definition_contract() {
    let xml = include_str!("data/upstream/samples/attrib_type.xml");
    assert_contract::<Definition>(xml, Some(Schema::Rng("attrib_type.rng")));
    let definition = from_str_strict::<Definition>(xml).unwrap();
    assert_eq!(
        definition.description.as_deref(),
        Some("A long description\nof this attribute.\n"),
    );
    assert_eq!(definition.count, Some(2));
    assert_eq!(definition.allowed.unwrap().values, ["A", "B", "C"]);
    assert_eq!(definition.defaults.unwrap().values, ["A", "B"]);
    assert!(definition.issue_list);
    assert_eq!(definition.modifiable_by[2].role, Some(LocalRole::Bugowner));

    let minimal = r#"<definition namespace="TEST" name="Open"/>"#;
    assert_contract::<Definition>(minimal, Some(Schema::Rng("attrib_type.rng")));
    let open = from_str_strict::<Definition>(minimal).unwrap();
    assert_eq!(open.count, None);
    assert!(!open.issue_list);
    assert_eq!(open.defaults, None);
    assert_eq!(open.allowed, None);

    let zero = r#"<definition namespace="TEST" name="Flag"><count>0</count></definition>"#;
    assert_contract::<Definition>(zero, Some(Schema::Rng("attrib_type.rng")));
    assert_eq!(from_str_strict::<Definition>(zero).unwrap().count, Some(0));
}

#[test]
fn definition_lists_distinguish_empty_containers_from_empty_values() {
    for (xml, expected) in [
        (
            r#"<definition namespace="TEST" name="Empty"><default/><allowed/></definition>"#,
            Some(ValueList::default()),
        ),
        (
            r#"<definition namespace="TEST" name="One"><default><value/></default><allowed><value/></allowed></definition>"#,
            Some(ValueList {
                values: vec![String::new()],
            }),
        ),
    ] {
        assert_contract::<Definition>(xml, Some(Schema::Rng("attrib_type.rng")));
        let definition = from_str_strict::<Definition>(xml).unwrap();
        assert_eq!(definition.defaults, expected, "{xml}");
        assert_eq!(definition.allowed, expected, "{xml}");
    }
}

#[test]
fn definition_lists_preserve_order_and_empty_values() {
    let xml = r#"<definition namespace="TEST" name="Ordered">
      <default><value>b</value><value/><value>a</value><value>b</value></default>
      <allowed><value>a</value><value>b</value><value/></allowed>
    </definition>"#;
    assert_contract::<Definition>(xml, Some(Schema::Rng("attrib_type.rng")));
    let definition = from_str_strict::<Definition>(xml).unwrap();
    assert_eq!(definition.defaults.unwrap().values, ["b", "", "a", "b"]);
    assert_eq!(definition.allowed.unwrap().values, ["a", "b", ""]);
}

#[test]
fn attribute_and_collection_contracts() {
    assert_contract::<Attribute>(
        include_str!("data/upstream/samples/attrib.xml"),
        Some(Schema::Xsd("attrib.xsd")),
    );
    // attrib.xsd describes a single unscoped attribute, not a collection
    // or a binary. HasAttributes and BSXML define these additional forms.
    let xml = include_str!("data/obsr/attributes.xml");
    assert_contract::<Attributes>(xml, None);
    assert_contract::<Attributes>("<attributes/>", None);

    let attributes = from_str_strict::<Attributes>(xml).unwrap().attributes;
    assert_eq!(attributes[0].binary, None);
    assert_eq!(attributes[1].binary.as_deref(), Some("kdelibs-devel"));
    assert!(attributes[1].values.is_empty());
    assert_eq!(
        attributes[2].values,
        [
            "",
            "https://example.test/b.png",
            "https://example.test/a.png",
            "https://example.test/b.png",
        ],
    );
    assert_eq!(
        attributes[2].issues,
        [
            Issue {
                name: "456".into(),
                tracker: "boo".into(),
            },
            Issue {
                name: "123".into(),
                tracker: "bnc".into(),
            },
        ],
    );
}

#[test]
fn rails_issue_first_documents_round_trip_to_backend_order() {
    let xml = r#"<attributes><attribute namespace="TEST" name="Mixed">
      <issue name="321" tracker="bnc"/><issue name="123" tracker="boo"/>
      <value>A &amp; B</value><value/>
    </attribute></attributes>"#;
    let attributes = from_str_strict::<Attributes>(xml).unwrap();
    assert_eq!(attributes.attributes[0].values, ["A & B", ""]);
    assert_eq!(attributes.attributes[0].issues[0].name, "321");
    assert_eq!(attributes.attributes[0].issues[1].name, "123");
    let encoded = to_string(&attributes).unwrap();
    assert_eq!(from_str_strict::<Attributes>(&encoded).unwrap(), attributes);
}

#[test]
fn strict_decoding_rejects_unsupported_content() {
    let input = r#"<attributes><attribute namespace="TEST" name="Flag"><value unit="rpm">x</value></attribute></attributes>"#;
    assert_eq!(
        from_str::<Attributes>(input).unwrap().attributes[0].values,
        ["x"],
    );
    assert!(from_str_strict::<Attributes>(input).is_err());
    assert!(from_str_strict::<Attributes>("<namespace name=\"TEST\"/>").is_err());

    for xml in [
        r#"<definition namespace="TEST" name="Flag"><count>-1</count></definition>"#,
        r#"<definition namespace="TEST" name="Flag"><count>4294967296</count></definition>"#,
        r#"<definition namespace="TEST" name="Flag"><issue_list>true</issue_list></definition>"#,
        r#"<definition namespace="TEST" name="Flag"><issue_list/><issue_list/></definition>"#,
        r#"<definition namespace="TEST" name="Flag"><modifiable_by/></definition>"#,
        r#"<definition namespace="TEST" name="Flag"><modifiable_by role="unknown"/></definition>"#,
    ] {
        assert!(
            from_str_strict::<Definition>(xml).is_err(),
            "accepted {xml}"
        );
    }

    for xml in [
        r#"<namespace name="TEST"><modifiable_by/></namespace>"#,
        r#"<namespace name="TEST"><modifiable_by user="adrian" role="maintainer"/></namespace>"#,
    ] {
        assert!(from_str_strict::<Namespace>(xml).is_err(), "accepted {xml}");
    }

    for xml in [
        r#"<attribute name="Flag"/>"#,
        r#"<attribute namespace="TEST" name="Flag"><issue name="123"/></attribute>"#,
    ] {
        assert!(from_str_strict::<Attribute>(xml).is_err(), "accepted {xml}");
    }
}
