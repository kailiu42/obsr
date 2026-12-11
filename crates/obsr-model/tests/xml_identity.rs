mod support;

use obsr_model::xml::collection::PersonCollection;
use obsr_model::xml::group::Group;
use obsr_model::xml::person::Person;
use obsr_model::xml::{XmlError, from_str, from_str_strict, to_string};
use quick_xml::Reader;
use quick_xml::events::Event;
use support::{Schema, assert_contract, validate};

#[test]
fn person_contract() {
    assert_contract::<Person>(
        include_str!("data/upstream/samples/user.xml"),
        Some(Schema::Rng("user.rng")),
    );
    assert_contract::<Person>(
        include_str!("data/upstream/samples/person_subaccount.xml"),
        Some(Schema::Rng("user.rng")),
    );
}

#[test]
fn person_admin_contract() {
    // Rails emits the auth flag, but the upstream schema does not include it.
    assert_contract::<Person>(include_str!("data/obsr/person_admin.xml"), None);
}

#[test]
fn person_watchlist_preserves_interleaving_and_empty_values() {
    let input = r#"
<person>
  <login>Iggy</login>
  <email/>
  <watchlist>
    <project name="Editors"/>
    <request number="00017"/>
    <package name="emacs" project="Editors"/>
    <project name="Games"/>
  </watchlist>
</person>"#;
    assert_contract::<Person>(input, Some(Schema::Rng("user.rng")));
    assert_contract::<Person>(
        "<person><login>Iggy</login><watchlist/></person>",
        Some(Schema::Rng("user.rng")),
    );
}

#[test]
fn person_watchlist_ignores_extensions_only_in_lenient_mode() {
    let input = r#"
<person>
  <login>Iggy</login>
  <watchlist>
    <future><nested/></future>
    <request number="17"/>
  </watchlist>
</person>"#;
    let person = from_str::<Person>(input).expect("lenient parsing should ignore new entries");
    assert_eq!(
        to_string(&person).expect("known entries should serialize"),
        "<person>\n  <login>Iggy</login>\n  <watchlist>\n    <request number=\"17\"/>\n  </watchlist>\n</person>\n",
    );
    assert!(
        matches!(
            from_str_strict::<Person>(input),
            Err(XmlError::Unsupported { .. })
        ),
        "strict parsing should reject the unknown watchlist entry",
    );
}

#[test]
fn group_contract() {
    assert_contract::<Group>(
        include_str!("data/upstream/samples/group.xml"),
        Some(Schema::Rng("group.rng")),
    );
    assert_contract::<Group>(
        "<group><title>review-team</title><person/></group>",
        Some(Schema::Rng("group.rng")),
    );
}

#[test]
fn person_collection_contract() {
    let input = include_str!("data/obsr/person_collection.xml");
    assert_contract::<PersonCollection>(input, None);
    let collection = from_str::<PersonCollection>(input).expect("valid person collection");
    let output = to_string(&collection).expect("person collection should serialize");
    for document in [input, &output] {
        validate_person_children(document);
    }

    assert_contract::<PersonCollection>(r#"<collection matches="0"/>"#, None);
}

fn validate_person_children(document: &str) {
    let mut reader = Reader::from_str(document);
    loop {
        let start = offset(&reader);
        match reader.read_event().expect("well-formed collection") {
            Event::Start(tag) if tag.name().as_ref() == "person" => {
                reader
                    .read_to_end(tag.name())
                    .expect("person should have a matching closing tag");
            }
            Event::Empty(tag) if tag.name().as_ref() == "person" => {}
            Event::Eof => return,
            _ => continue,
        }
        validate(&document[start..offset(&reader)], Schema::Rng("user.rng"));
    }
}

fn offset(reader: &Reader<&[u8]>) -> usize {
    usize::try_from(reader.buffer_position()).expect("reader position should fit the input slice")
}
