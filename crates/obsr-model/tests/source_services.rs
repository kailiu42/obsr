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
        ("obs_scm", vec![], ServiceParameterError::UnsupportedProgram),
        ("tar_scm", vec![], ServiceParameterError::UnsupportedProgram),
        (
            "obs_scm_bridge",
            vec![],
            ServiceParameterError::UnsupportedProgram,
        ),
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

#[test]
fn enforces_document_and_combined_plan_limits() {
    let padding = " ".repeat(MAX_SERVICE_BYTES - "<services/>".len());
    let mut document = format!("<services/>{padding}");
    Services::parse(document.as_bytes()).expect("maximum byte length is allowed");
    document.push(' ');
    assert!(matches!(
        Services::parse(document.as_bytes()),
        Err(ServicesError::DocumentTooLarge)
    ));

    let item = "<service name='download_files'/>";
    let mut entries = item.repeat(MAX_SERVICE_STEPS);
    let document = format!("<services>{entries}</services>");
    let plan = Services::parse(document.as_bytes())
        .expect("maximum steps allowed")
        .into_plan();
    entries.push_str(item);
    assert!(matches!(
        Services::parse(format!("<services>{entries}</services>").as_bytes()),
        Err(ServicesError::Plan(ServicePlanError::TooManySteps))
    ));
    let mut steps = plan.into_steps();
    steps.push(step("download_files", ServiceMode::Default, &[]));
    assert_eq!(ServicePlan::new(steps), Err(ServicePlanError::TooManySteps));

    let first = "<service name='extract_file'><param name='archive'>source.tar</param>";
    let files = "<param name='files'>README</param>".repeat(MAX_SERVICE_PARAMS - 1);
    let document = format!("<services>{first}{files}</service></services>");
    let mut combined = Services::parse(document.as_bytes())
        .expect("maximum parameters allowed")
        .into_plan()
        .into_steps();
    combined.push(step(
        "set_version",
        ServiceMode::BuildTime,
        &[("version", "1")],
    ));
    assert_eq!(
        ServicePlan::new(combined),
        Err(ServicePlanError::TooManyParameters)
    );
    // The overflow case must still be otherwise structurally valid.
    let document = format!(
        "<services>{first}{files}</service>\
        <service name='set_version'><param name='version'>1</param></service></services>"
    );
    assert!(matches!(
        Services::parse(document.as_bytes()),
        Err(ServicesError::Plan(ServicePlanError::TooManyParameters))
    ));
}

#[test]
fn json_deserialization_cannot_bypass_plan_validation() {
    for input in [
        r#"[{"name":"download_files","mode":"default"}]"#,
        r#"[{"name":"tar_scm","mode":"disabled"}]"#,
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
    let oversized_text = "a".repeat(MAX_SERVICE_BYTES);
    let steps = vec![step(
        "download_files",
        ServiceMode::Default,
        &[("changesauthor", &oversized_text)],
    )];
    let json = serde_json::to_string(&steps).expect("JSON encoding");
    assert!(serde_json::from_str::<ServicePlan>(&json).is_err());
    assert_eq!(ServicePlan::new(steps), Err(ServicePlanError::TooMuchText));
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

proptest! {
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
