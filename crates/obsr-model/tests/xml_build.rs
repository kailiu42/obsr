mod support;

use obsr_model::xml;
use obsr_model::xml::binary::BinaryList;
use obsr_model::xml::history::{BuildHistory, JobHistList};
use obsr_model::xml::keyinfo::KeyInfo;
use obsr_model::xml::result::{BuildStatus, ResultEntry, ResultList};
use obsr_model::xml::worker::{IdleWorker, WorkerDaemon, WorkerPartition, WorkerStatus};
use obsr_model::xml::{BuildRepoStatus, PublishedPath, PublishedRepoStatus, WireValue};

use support::{Schema, assert_contract};

const RESULT_SCHEMA: Option<Schema> = Some(Schema::Rng("buildresult.rng"));
const BINARY_LIST: &str = include_str!("data/obsr/binarylist.xml");
const MASKED_WORKER_STATUS: &str = include_str!("data/obsr/workerstatus-hidden.xml");

#[test]
fn build_results() {
    for input in [
        include_str!("data/upstream/samples/buildresult.xml"),
        include_str!("data/upstream/samples/build_result.xml"),
        include_str!("data/upstream/samples/osc-result.xml"),
        include_str!("data/obsr/resultlist-views.xml"),
    ] {
        assert_contract::<ResultList>(input, RESULT_SCHEMA);
    }
    // These inputs use backend fields missing from the older RNG.
    for input in [
        include_str!("data/upstream/samples/osc-result-dirty.xml"),
        include_str!("data/obsr/resultlist-backend.xml"),
    ] {
        assert_contract::<ResultList>(input, None);
    }
}

#[test]
fn package_build_status() {
    assert_contract::<BuildStatus>(
        include_str!("data/upstream/samples/buildstatus.xml"),
        Some(Schema::Rng("buildstatus.rng")),
    );
}

#[test]
fn published_path() {
    for input in [
        include_str!("data/obsr/publishedpath.xml"),
        include_str!("data/obsr/publishedpath-path-only.xml"),
    ] {
        assert_contract::<PublishedPath>(input, None);
    }
}

#[test]
fn published_repo_status() {
    for input in [
        include_str!("data/obsr/published-repo-status.xml"),
        include_str!("data/obsr/published-repo-status-unknown.xml"),
    ] {
        assert_contract::<PublishedRepoStatus>(input, None);
    }
}

#[test]
fn build_repo_status() {
    for input in [
        include_str!("data/obsr/build-repo-status.xml"),
        include_str!("data/obsr/build-repo-status-finished.xml"),
    ] {
        assert_contract::<BuildRepoStatus>(input, None);
    }
}

#[test]
fn binary_list_retains_large_empty_and_missing_metadata() {
    assert_contract::<BinaryList>(BINARY_LIST, None);
    let list = xml::from_str::<BinaryList>(BINARY_LIST).expect("binary metadata must decode");
    let [image, remote, missing] = list.binaries.as_slice() else {
        panic!("expected the image, remote package, and missing package");
    };
    assert_eq!(image.size, Some(WireValue::Value(5_368_709_120)));
    assert_eq!(remote.size, Some(WireValue::Empty));
    assert_eq!(remote.mtime, Some(WireValue::Empty));
    assert_eq!(missing.size, Some(WireValue::Value(0)));
    assert_eq!(missing.mtime, None);
}

#[test]
fn build_history() {
    assert_contract::<BuildHistory>(
        include_str!("data/upstream/samples/buildhistory.xml"),
        Some(Schema::Xsd("buildhistory.xsd")),
    );
    // The backend's duration attribute is not in the older XSD.
    assert_contract::<BuildHistory>(include_str!("data/obsr/buildhistory-duration.xml"), None);
}

#[test]
fn job_history() {
    for input in [
        include_str!("data/upstream/samples/jobhistory.xml"),
        include_str!("data/obsr/jobhistlist-project.xml"),
    ] {
        assert_contract::<JobHistList>(input, None);
    }
}

#[test]
fn worker_status() {
    for input in [
        include_str!("data/upstream/samples/workerstatus.xml"),
        include_str!("data/upstream/samples/worker_status_response.xml"),
        include_str!("data/obsr/workerstatus-backend.xml"),
        MASKED_WORKER_STATUS,
    ] {
        assert_contract::<WorkerStatus>(input, None);
    }
}

#[test]
fn hide_building_worker_matches_upstream_xml() {
    let input = r#"<workerstatus clients="2">
  <building workerid="w:1" hostarch="x86_64" project="private" repository="standard" package="hammer:tests" arch="x86_64" starttime="1"/>
  <building workerid="w:2" hostarch="x86_64" project="tools" repository="standard" package="hammer" arch="aarch64" starttime="2"/>
</workerstatus>"#;
    let mut status: WorkerStatus = xml::from_str(input).expect("visible workers must decode");

    status.building[0].hide();

    assert_eq!(
        xml::to_string(&status).expect("masked worker status must encode"),
        MASKED_WORKER_STATUS
    );
}

#[test]
fn obsr_worker_status_uses_one_unnamed_partition_and_omits_worker_address() {
    let status = WorkerStatus {
        clients: Some(1),
        idle: vec![IdleWorker {
            uri: None,
            worker_id: "worker:1".to_owned(),
            host_arch: "x86_64".parse().expect("x86_64 is a host architecture"),
        }],
        partitions: vec![WorkerPartition {
            name: None,
            daemons: vec![WorkerDaemon {
                kind: "scheduler".to_owned(),
                arch: Some("x86_64".parse().expect("x86_64 is a target architecture")),
                state: "running".to_owned(),
                start_time: None,
                queue: None,
            }],
        }],
        ..WorkerStatus::default()
    };
    assert_eq!(
        xml::to_string(&status).expect("D13/B7 status must encode"),
        concat!(
            "<workerstatus clients=\"1\">\n",
            "  <idle workerid=\"worker:1\" hostarch=\"x86_64\"/>\n",
            "  <partition>\n",
            "    <daemon type=\"scheduler\" arch=\"x86_64\" state=\"running\"/>\n",
            "  </partition>\n",
            "</workerstatus>\n",
        ),
    );
}

#[test]
fn key_info() {
    for input in [
        include_str!("data/upstream/samples/keyinfo.xml"),
        include_str!("data/upstream/samples/keyinfo-empty.xml"),
        include_str!("data/obsr/keyinfo-certificate.xml"),
    ] {
        assert_contract::<KeyInfo>(input, None);
    }
}

#[test]
fn future_result_view_does_not_hide_known_siblings() {
    let input = concat!(
        r#"<resultlist><result project="tools" repository="standard" arch="x86_64">"#,
        r#"<future description="new view"><nested/></future>"#,
        r#"<status package="hammer" code="succeeded"/>"#,
        "</result></resultlist>",
    );
    let loose = xml::from_str::<ResultList>(input).expect("unknown view must be ignored");
    assert!(
        matches!(
            loose.results[0].entries.as_slice(),
            [ResultEntry::Status(_)]
        ),
        "loose parsing must retain the status without exposing unknown views",
    );
    assert!(
        matches!(
            xml::from_str_strict::<ResultList>(input),
            Err(xml::XmlError::Unsupported { .. }),
        ),
        "strict parsing must report an unsupported result view",
    );
}

#[test]
fn build_status_escapes_legacy_controls() {
    let status = BuildStatus {
        legacy_error: Some("first\u{1}second".to_owned()),
        details: vec!["last\u{b}result".to_owned()],
        ..BuildStatus::default()
    };
    let output = xml::to_string(&status).expect("status must encode with OBS control references");
    assert!(
        output.contains(r#"error="first&amp;#x1;second""#),
        "{output}"
    );
    assert!(
        output.contains("<details>last&amp;#xb;result</details>"),
        "{output}"
    );
}
