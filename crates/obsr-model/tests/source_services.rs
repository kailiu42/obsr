use std::fmt::Write as _;

use obsr_model::service::{
    MAX_SERVICE_BYTES, MAX_SERVICE_PARAMS, MAX_SERVICE_STEPS, ServiceMark, ServiceMode,
    ServiceParam, ServiceParameterError, ServicePlan, ServicePlanError, ServiceProgram,
    ServiceRunId, ServiceSelection, ServiceStep,
};
use obsr_model::xml::{Services, ServicesError, services::to_xml};
use proptest::{prop_assert_eq, proptest};

fn step(name: &str, mode: ServiceMode, pairs: &[(&str, &str)]) -> ServiceStep {
    ServiceStep {
        name: name.parse().expect("valid test service name"),
        mode,
        params: pairs
            .iter()
            .map(|&(name, value)| ServiceParam {
                name: name.to_owned(),
                value: value.to_owned(),
            })
            .collect(),
    }
}

#[test]
fn preserves_raw_bytes_without_changing_xml_value_semantics() {
    let input = "\u{feff}<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\r\n\
        <services>\r\n<!-- keep this -->\r\n\
        <service mode='trylocal' name='download_files'>\r\n\
        <param name='changesauthor'>A &amp; B <![CDATA[<user>]]>&#x40;example.org</param>\r\n\
        </service>\r\n</services>\r\n";
    let service = Services::parse(input.as_bytes()).expect("valid definition");
    assert_eq!(service.raw(), input.as_bytes());
    assert_eq!(
        service.plan().steps()[0].params[0].value,
        "A & B <user>@example.org"
    );
    assert!(!format!("{service:?}").contains("example.org"));

    let canonical = to_xml(service.plan()).expect("representable document");
    assert_eq!(
        Services::parse(canonical.as_bytes())
            .expect("valid canonical XML")
            .plan(),
        service.plan()
    );
}

#[test]
fn xml_rejects_dtd_unknown_content_and_malformed_markup() {
    for input in [
        "",
        "<other/>",
        "<services unknown='hidden'/>",
        "<services xmlns='urn:source-service'/>",
        "<services/><services/>",
        "<services>text</services>",
        "<services>&#32;</services>",
        "<services><other/></services>",
        "<services><service/></services>",
        "<services><service name='download_files' mode=''/></services>",
        "<services><service name='download_files' mode='server'/></services>",
        "<services><service name='download_files' extra='x'/></services>",
        "<services><service name='download_files' name='set_version'/></services>",
        "<services><service name='download_files'mode='trylocal'/></services>",
        "<services><service name='download_files'>text</service></services>",
        "<services><service name='download_files'><param>no name</param></service></services>",
        "<services><service name='download_files'><param name='changesauthor' extra='x'>author</param></service></services>",
        "<services><service name='download_files'><param name='changesauthor'><a><b><c><d><e><f/></e></d></c></b></a></param></service></services>",
        "<services><service name='download_files'><param name='changesauthor'>&external;</param></service></services>",
        "<services><service name='download_files'><param name='changesauthor'>&#x0;</param></service></services>",
        "<services><service name='download_files'><param name='changesauthor'>bad]]>text</param></service></services>",
        "<services><service name='download_files'></services>",
        "<services><service name='download_files'/><!DOCTYPE services></services>",
        "<!-- comment -- with invalid double dash --><services/>",
        "<!-- comment before declaration --><?xml version='1.0'?><services/>",
        "<?xml version='1.1'?><services/>",
        "<?xml version='1.0' encoding='ISO-8859-1'?><services/>",
        "<?xml version='1.0' strange='value'?><services/>",
    ] {
        assert!(
            Services::parse(input.as_bytes()).is_err(),
            "accepted {input:?}"
        );
    }

    let external = br#"<!DOCTYPE services SYSTEM "file:///private"><services/>"#;
    assert!(matches!(Services::parse(external), Err(ServicesError::Dtd)));
    assert!(matches!(
        Services::parse(b"<services>\xff</services>"),
        Err(ServicesError::InvalidUtf8)
    ));

    let explicit_default = b"<services><service name='download_files' mode='default'/></services>";
    let err = Services::parse(explicit_default).expect_err("default must be omitted");
    assert!(err.to_string().contains("omit the mode attribute"));
}

#[test]
fn validates_the_upstream_program_contract_even_for_unselected_modes() {
    let input = br#"<services>
  <service name="download_files">
    <param name="sslvalidation">enable</param>
    <param name="changeslinesmax">30</param>
  </service>
  <service name="verify_file">
    <param name="checksum">d41d8cd98f00b204e9800998ecf8427e</param>
    <param name="file">empty source</param>
    <param name="verifier">md5</param>
  </service>
  <service name="recompress">
    <param name="file">foo*.tar.gz</param>
    <param name="compression">xz</param>
    <param name="file">bar.tar.gz</param>
  </service>
  <service name="set_version" mode="localonly">
    <param name="file">example.spec</param>
    <param name="version">1.2+git</param>
    <param name="file">example.dsc</param>
  </service>
  <service name="extract_file" mode="buildtime">
    <param name="archive">example-*.tar.gz</param>
    <param name="files">example/config</param>
    <param name="files">example/README</param>
  </service>
</services>"#;
    let plan = Services::parse(input)
        .expect("fixed programs accepted")
        .into_plan();
    let chosen: Vec<_> = plan
        .steps()
        .iter()
        .filter_map(ServiceStep::program)
        .collect();
    assert_eq!(chosen, ServiceProgram::ALL);
    assert_eq!(
        plan.selected(ServiceSelection::Server)
            .map(|step| step.name.as_str())
            .collect::<Vec<_>>(),
        ["download_files", "verify_file", "recompress"]
    );

    for (name, params, reason) in [
        (
            "verify_file",
            vec![("file", "example")],
            ServiceParameterError::Missing { name: "checksum" },
        ),
        (
            "verify_file",
            vec![
                ("checksum", "d41d8cd98f00b204e9800998ecf8427e"),
                ("file", "example"),
            ],
            ServiceParameterError::InvalidValue {
                position: 1,
                name: "checksum",
            },
        ),
        (
            "recompress",
            vec![("compression", "zip")],
            ServiceParameterError::InvalidValue {
                position: 1,
                name: "compression",
            },
        ),
        (
            "set_version",
            vec![("version", "1.0"), ("version", "2.0")],
            ServiceParameterError::Duplicate {
                position: 2,
                name: "version",
            },
        ),
        (
            "extract_file",
            vec![("archive", "archive.tar"), ("files", "../private")],
            ServiceParameterError::InvalidValue {
                position: 2,
                name: "files",
            },
        ),
        (
            "download_files",
            vec![("sslvalidation", "disable")],
            ServiceParameterError::InvalidValue {
                position: 1,
                name: "sslvalidation",
            },
        ),
        (
            "download_files",
            vec![("changeslinesmax", "-1")],
            ServiceParameterError::InvalidValue {
                position: 1,
                name: "changeslinesmax",
            },
        ),
        (
            "download_files",
            vec![("outdir", "private-directory")],
            ServiceParameterError::UnknownParameter { position: 1 },
        ),
    ] {
        let error = ServicePlan::new(vec![
            step("download_files", ServiceMode::Default, &[]),
            step(name, ServiceMode::Disabled, &params),
        ])
        .expect_err("all declared steps must be checked");
        assert!(
            matches!(
                &error,
                ServicePlanError::Step { position: 2, service, source }
                    if service.as_str() == name && *source == reason
            ),
            "{error}"
        );
        assert!(!format!("{error:?} {error}").contains("private"));
    }
}

fn read_frozen_steps(steps: &[ServiceStep]) -> Result<ServicePlan, serde_json::Error> {
    let json = serde_json::to_string(steps).expect("serialize source service steps");
    serde_json::from_str(&json)
}

#[test]
fn mixed_package_plan_survives_merge_and_queue_round_trips() {
    // Build-time sequence from SUSE:SLFO:1.2/glib2, with opaque values
    // exercising references, duplicate parameters, and XML newline handling.
    let xml = br#"<services>
      <service name="obs_scm" mode="manual">
        <param name="versionrewrite-pattern">(.*)\+0</param>
        <param name="versionrewrite-replacement">\1</param>
        <param name="exclude">a &amp; &lt;b&gt;&#13;&#10;&#9;&quot;&apos;</param>
        <param name="exclude"/>
      </service>
      <service name="tar" mode="buildtime"/>
      <service name="recompress" mode="buildtime">
        <param name="file">*.tar</param>
        <param name="compression">zst</param>
      </service>
      <service name="cargo_vendor" mode="disabled"/>
      <service name="format_spec_file" mode="localonly"/>
    </services>"#;
    let parsed = Services::parse(xml).expect("valid package definition");
    assert_eq!(parsed.raw(), xml);
    let package = parsed.into_plan();
    assert_eq!(package.steps()[0].params[2].value, "a & <b>\r\n\t\"'");
    assert_eq!(package.steps()[0].params[3].value, "");
    assert!(package.steps()[1].program().is_none());
    assert!(package.steps()[1].validate_program().is_err());
    assert!(package.steps()[2].validate_program().is_err());

    let mut combined = vec![step("set_version", ServiceMode::Default, &[])];
    combined.extend(package.into_steps());
    let combined = ServicePlan::try_from(combined).expect("valid merged plan");
    let stored = serde_json::to_string(&combined).expect("serializable plan");
    let restored: ServicePlan = serde_json::from_str(&stored).expect("readable queue plan");
    assert_eq!(restored, combined);
    let encoded = to_xml(&restored).expect("representable plan");
    assert_eq!(
        Services::parse(encoded.as_bytes())
            .expect("valid emitted XML")
            .plan(),
        &combined,
    );
    assert!(
        combined
            .selected(ServiceSelection::Server)
            .map(|step| step.name.as_str())
            .eq(["set_version"])
    );
}

#[test]
fn old_queue_array_with_default_and_explicit_modes_is_unchanged() {
    let json = r#"[{"name":"set_version","params":[]},{"name":"download_files","mode":"disabled","params":[]}]"#;
    let plan: ServicePlan = serde_json::from_str(json).expect("existing queue format");
    assert_eq!(plan.steps()[0].mode, ServiceMode::Default);
    assert_eq!(plan.steps()[1].mode, ServiceMode::Disabled);
    assert_eq!(
        serde_json::to_string(&plan).expect("serialize queue plan"),
        json
    );
}

#[test]
fn buildtime_archive_definitions_have_bounded_parameter_contracts() {
    for compression in ["gz", "xz", "zstd", "zst"] {
        let xml = format!(
            "<services><service name='tar' mode='buildtime'>\
             <param name='obsinfo'>source.obsinfo</param><param name='subdir'>src/lib</param>\
             <param name='filename'>custom</param><param name='version'>_none_</param>\
             </service><service name='recompress' mode='buildtime'>\
             <param name='file'>*.tar</param><param name='compression'>{compression}</param>\
             </service></services>"
        );
        let parsed = Services::parse(xml.as_bytes()).expect("build-time archive definition");
        assert_eq!(parsed.plan().steps()[1].params[1].value, compression);
        assert_eq!(parsed.plan().selected(ServiceSelection::Server).count(), 0);
    }
    for (mode, name, params) in [
        ("", "tar", ""),
        (" mode='trylocal'", "tar_scm", ""),
        (" mode='serveronly'", "obs_scm", ""),
        (" mode='buildtime'", "tar_scm", ""),
        (
            " mode='buildtime'",
            "tar",
            "<param name='outdir'>private</param>",
        ),
        (
            " mode='buildtime'",
            "tar",
            "<param name='subdir'>src/../private</param>",
        ),
        (
            " mode='buildtime'",
            "tar",
            "<param name='obsinfo'>/private.obsinfo</param>",
        ),
        (
            " mode='buildtime'",
            "tar",
            "<param name='filename'>--private</param>",
        ),
        (
            " mode='buildtime'",
            "tar",
            "<param name='filename'>one</param><param name='filename'>two</param>",
        ),
        (
            " mode='buildtime'",
            "recompress",
            "<param name='compression'>zst</param>",
        ),
        (
            "",
            "recompress",
            "<param name='file'>*.tar</param><param name='compression'>zst</param>",
        ),
    ] {
        let xml = format!("<services><service name='{name}'{mode}>{params}</service></services>");
        assert!(
            matches!(Services::parse(xml.as_bytes()), Err(ServicesError::Plan(_))),
            "{xml}"
        );
    }
}

#[test]
fn opaque_parameters_reject_unsafe_names_and_invalid_xml_characters() {
    for name in ["", "--flag", "bad=name", "bad name", "bad\"name", "outdir"] {
        let steps = [step("custom", ServiceMode::Manual, &[(name, "private")])];
        let name = name.replace('"', "&quot;");
        let xml = format!(
            "<services><service name='custom' mode='manual'><param name='{name}'>private</param></service></services>"
        );
        let error = ServicePlanError::Step {
            position: 1,
            service: steps[0].name.clone(),
            source: ServiceParameterError::UnknownParameter { position: 1 },
        };
        assert_plan_readers(&xml, Vec::from(steps), Err(error));
    }
    for (value, reference) in [("\0", "&#0;"), ("\u{b}", "&#11;"), ("\u{ffff}", "&#xffff;")] {
        let steps = vec![step("custom", ServiceMode::LocalOnly, &[("key", value)])];
        assert!(read_frozen_steps(&steps).is_err());
        assert!(matches!(
            ServicePlan::new(steps),
            Err(ServicePlanError::Step {
                source: ServiceParameterError::InvalidXmlValue { position: 1 },
                ..
            })
        ));
        let xml = format!(
            "<services><service name='custom' mode='localonly'><param name='key'>{reference}</param></service></services>"
        );
        assert!(matches!(
            Services::parse(xml.as_bytes()),
            Err(ServicesError::Malformed { .. })
        ));
    }
}

#[test]
fn escaped_opaque_parameter_cannot_exceed_xml_byte_limit() {
    let text = "&".repeat(MAX_SERVICE_BYTES / 5);
    let plan = ServicePlan::new(vec![step(
        "custom",
        ServiceMode::Disabled,
        &[("key", &text)],
    )])
    .expect("decoded plan fits");
    assert_eq!(to_xml(&plan), Err(ServicesError::DocumentTooLarge));
}

fn assert_plan_readers(
    document: &str,
    steps: Vec<ServiceStep>,
    expected: Result<(), ServicePlanError>,
) {
    let xml = Services::parse(document.as_bytes()).map(Services::into_plan);
    let frozen = read_frozen_steps(&steps);
    match expected {
        Ok(()) => {
            assert_eq!(xml.expect("readable service XML").steps(), steps);
            assert_eq!(frozen.expect("readable frozen plan").steps(), steps);
        }
        Err(error) => {
            assert_eq!(xml, Err(ServicesError::Plan(error.clone())));
            assert!(frozen.is_err(), "frozen plan accepted despite {error}");
            assert_eq!(ServicePlan::new(steps), Err(error));
        }
    }
}

fn assert_xml_document_byte_limit(author: &str) {
    let plan = ServicePlan::new(vec![step(
        "download_files",
        ServiceMode::Default,
        &[("changesauthor", author)],
    )])
    .expect("valid plan");
    let mut document = to_xml(&plan).expect("valid XML").into_bytes();
    document.reserve_exact(MAX_SERVICE_BYTES + 1 - document.len());
    document.resize(MAX_SERVICE_BYTES - 1, b' ');
    for bytes in [MAX_SERVICE_BYTES - 1, MAX_SERVICE_BYTES] {
        let parsed = Services::parse(&document).expect("readable XML at or below byte limit");
        assert_eq!(parsed.plan(), &plan, "{bytes}-byte document");
        document.push(b' ');
    }
    assert_eq!(
        Services::parse(&document),
        Err(ServicesError::DocumentTooLarge)
    );
}

const EMPTY_DOWNLOAD: &str = "<service name='download_files'/>";

fn assert_service_count_limit(split: usize) {
    for (count, expected) in [
        (MAX_SERVICE_STEPS - 1, Ok(())),
        (MAX_SERVICE_STEPS, Ok(())),
        (MAX_SERVICE_STEPS + 1, Err(ServicePlanError::TooManySteps)),
    ] {
        let document = format!(
            "<services>{}{}</services>",
            EMPTY_DOWNLOAD.repeat(split),
            "<service name='custom' mode='manual'/>".repeat(count - split)
        );
        let mut steps = vec![step("download_files", ServiceMode::Default, &[]); split];
        steps.resize(count, step("custom", ServiceMode::Manual, &[]));
        assert_plan_readers(&document, steps, expected);
    }
}

fn assert_total_parameter_limit(first_count: usize) {
    const START: &str = "<service name='extract_file'><param name='archive'>source.tar</param>";
    const FILE: &str = "<param name='files'>README</param>";
    let first_files = FILE.repeat(first_count - 1);
    for (total, expected) in [
        (MAX_SERVICE_PARAMS - 1, Ok(())),
        (MAX_SERVICE_PARAMS, Ok(())),
        (
            MAX_SERVICE_PARAMS + 1,
            Err(ServicePlanError::TooManyParameters),
        ),
    ] {
        let second_count = total - first_count;
        let document = format!(
            "<services>{START}{first_files}</service>{START}{}</service></services>",
            FILE.repeat(second_count - 1)
        );
        let steps = [first_count, second_count]
            .into_iter()
            .map(|count| {
                let mut service = step(
                    "extract_file",
                    ServiceMode::Default,
                    &[("archive", "source.tar")],
                );
                service.params.resize(
                    count,
                    ServiceParam {
                        name: "files".to_owned(),
                        value: "README".to_owned(),
                    },
                );
                service
            })
            .collect();
        assert_plan_readers(&document, steps, expected);
    }
}

#[test]
fn enforces_combined_plan_text_byte_limit() {
    let mut steps = vec![
        step(
            "download_files",
            ServiceMode::Default,
            &[("changesauthor", "a")],
        );
        2
    ];
    let value_bytes = MAX_SERVICE_BYTES - 2 * ("download_files".len() + "changesauthor".len());
    steps[0].params[0].value = "a".repeat(value_bytes / 2);
    steps[1].params[0].value = "b".repeat(value_bytes - value_bytes / 2 - 1);
    for bytes in [MAX_SERVICE_BYTES - 1, MAX_SERVICE_BYTES] {
        let frozen =
            read_frozen_steps(&steps).expect("readable frozen plan at or below byte limit");
        assert_eq!(frozen.steps(), steps, "{bytes} bytes of combined text");
        steps[1].params[0].value.push('b');
    }
    assert!(
        read_frozen_steps(&steps).is_err(),
        "accepted frozen plan above combined text limit"
    );
    assert_eq!(ServicePlan::new(steps), Err(ServicePlanError::TooMuchText));
}

#[test]
fn json_deserialization_cannot_bypass_plan_validation() {
    for input in [
        r#"[{"name":"download_files","mode":"default"}]"#,
        r#"[{"name":"tar_scm","mode":"serveronly"}]"#,
        r#"[{"name":"tar","mode":"buildtime","params":[{"name":"outdir","value":"hidden"}]}]"#,
        r#"[{"name":"download_files","extra":"hidden"}]"#,
        r#"[{"name":"download_files","params":[{"name":"outdir","value":"hidden"}]}]"#,
        r#"[{"name":"verify_file","mode":"buildtime","params":[{"name":"verifier","value":"hidden"}]}]"#,
        r#"[{"name":"set_version","params":[{"name":"file","value":"test.spec","extra":"hidden"}]}]"#,
        r#"[{"name":"set_version","params":[{"name":"version","value":123456}]}]"#,
    ] {
        let err =
            serde_json::from_str::<ServicePlan>(input).expect_err("reject invalid frozen plan");
        let message = err.to_string();
        assert!(!message.contains("hidden"));
        assert!(!message.contains("123456"));
    }
}

#[test]
fn service_id_and_mark_cannot_deserialize_invalid_wire_values() {
    assert!(ServiceRunId::new(0).is_err());
    assert!(serde_json::from_str::<ServiceRunId>("-1").is_err());
    let run_id = serde_json::from_str::<ServiceRunId>("42").expect("positive database ID");
    assert_eq!(run_id.get(), 42);
    let mark: ServiceMark = "d41d8cd98f00b204e9800998ecf8427e"
        .parse()
        .expect("MD5 mark");
    assert_eq!(
        serde_json::to_string(&mark).expect("mark string"),
        r#""d41d8cd98f00b204e9800998ecf8427e""#
    );
    assert!(
        serde_json::from_str::<ServiceMark>(r#""aabbccddeeff0011223344556677889900112233""#)
            .is_err()
    );
}

const COMMANDS: [ServiceSelection; 7] = [
    ServiceSelection::Server,
    ServiceSelection::Local,
    ServiceSelection::PreCommit,
    ServiceSelection::ManualRun,
    ServiceSelection::DisabledRun,
    ServiceSelection::LocalRun,
    ServiceSelection::RunAll,
];
const MATRIX: [(&str, [bool; 7]); 7] = [
    ("", [true, true, false, false, false, true, true]),
    ("trylocal", [true, true, true, false, false, true, true]),
    ("localonly", [false, true, true, false, false, true, true]),
    ("serveronly", [true, false, false, false, false, true, true]),
    ("manual", [false, false, false, true, false, false, true]),
    ("disabled", [false, false, false, false, true, false, true]),
    (
        "buildtime",
        [false, false, false, false, false, false, true],
    ),
];

// Each case parses two full-size documents. Vary the split between valid
// steps, but always exercise all three points around every limit.
proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(8))]
    #[test]
    fn bounds_apply_to_the_whole_definition(
        author in "Zoë[a-z]{1,24}",
        split in 1..MAX_SERVICE_STEPS - 1,
        first_count in 2..MAX_SERVICE_PARAMS - 2,
    ) {
        assert_xml_document_byte_limit(&author);
        assert_service_count_limit(split);
        assert_total_parameter_limit(first_count);
    }
}

proptest! {
    #[test]
    fn rejects_one_invalid_mutation_of_a_valid_plan(
        before in 0..4usize,
        after in 0..4usize,
        member in "dir/[a-z]{1,8}",
        mutation in 0..5,
    ) {
        let mut steps = vec![step("download_files", ServiceMode::Default, &[]); before + after + 1];
        steps[before] = if mutation == 0 {
            step("download_files", ServiceMode::ServerOnly, &[])
        } else {
            step(
                "extract_file",
                ServiceMode::Disabled,
                &[("archive", "source.tar"), ("files", &member)],
            )
        };
        let mut steps = ServicePlan::new(steps).expect("valid generated plan").into_steps();
        let target = &mut steps[before];
        let source = match mutation {
            0 => {
                target.name = "tar_scm".parse().expect("syntactically valid service name");
                ServiceParameterError::UnsupportedProgram
            }
            1 => {
                target.params.push(ServiceParam {
                    name: "outdir".to_owned(),
                    value: member,
                });
                ServiceParameterError::UnknownParameter { position: 3 }
            }
            2 => {
                target.params[1].value.insert_str(0, "../");
                ServiceParameterError::InvalidValue { position: 2, name: "files" }
            }
            3 => {
                target.params.push(target.params[0].clone());
                ServiceParameterError::Duplicate { position: 3, name: "archive" }
            }
            _ => {
                target.params.remove(0);
                ServiceParameterError::Missing { name: "archive" }
            }
        };
        let error = ServicePlanError::Step {
            position: before + 1,
            service: target.name.clone(),
            source,
        };

        // Encode the mutated invocation directly: to_xml only accepts validated plans.
        let mut document = format!(
            "<services>{}<service name='{}' mode='{}'>",
            EMPTY_DOWNLOAD.repeat(before),
            target.name,
            target.mode.as_attribute().expect("explicit test mode"),
        );
        for param in &target.params {
            write!(document, "<param name='{}'>{}</param>", param.name, param.value)
                .expect("writing to String");
        }
        write!(document, "</service>{}</services>", EMPTY_DOWNLOAD.repeat(after))
            .expect("writing to String");
        assert_plan_readers(&document, steps, Err(error));
    }

    #[test]
    fn selection_preserves_order_across_mixed_mode_plans(
        modes in proptest::collection::vec(0..MATRIX.len(), 0..16),
    ) {
        let mut xml = String::from("<services>");
        for (index, mode) in modes.iter().enumerate() {
            let mode = MATRIX[*mode].0;
            let attr = if mode.is_empty() { String::new() } else { format!(" mode='{mode}'") };
            write!(xml, "<service name='set_version'{attr}><param name='version'>{index}</param></service>")
                .expect("writing to String");
        }
        xml.push_str("</services>");
        let plan = Services::parse(xml.as_bytes()).expect("valid generated plan").into_plan();
        for (index, command) in COMMANDS.into_iter().enumerate() {
            let selected: Vec<_> = plan.selected(command).map(|step| step.params[0].value.as_str()).collect();
            let expected: Vec<_> = modes.iter().enumerate()
                .filter(|&(_, mode)| MATRIX[*mode].1[index])
                .map(|(position, _)| position.to_string())
                .collect();
            prop_assert_eq!(selected, expected, "command {:?}", command);
        }
        let stored = serde_json::to_string(&plan).expect("serializable plan");
        let restored: ServicePlan = serde_json::from_str(&stored).expect("valid plan");
        prop_assert_eq!(restored, plan);
    }

    #[test]
    fn repeatable_archive_members_survive_xml_and_frozen_json(
        files in proptest::collection::vec("dir/[a-z]{1,4}", 1..32),
    ) {
        let mut xml = String::from(
            "<services><service name='extract_file'><param name='archive'>sources.tar</param>",
        );
        for name in &files {
            write!(xml, "<param name='files'>{name}</param>").expect("writing to String");
        }
        xml.push_str("</service></services>");
        let parsed = Services::parse(xml.as_bytes()).expect("valid generated plan");
        let stored = serde_json::to_string(parsed.plan()).expect("serializable plan");
        let restored: ServicePlan = serde_json::from_str(&stored).expect("valid frozen plan");
        let params = &restored.steps()[0].params;
        let members: Vec<_> = params.iter().filter(|p| p.name == "files").map(|p| p.value.as_str()).collect();
        prop_assert_eq!(members, files);
        let emitted = to_xml(&restored).expect("serializable definition");
        let reparsed = Services::parse(emitted.as_bytes()).expect("valid emitted definition");
        prop_assert_eq!(reparsed.plan(), parsed.plan());
    }
}
