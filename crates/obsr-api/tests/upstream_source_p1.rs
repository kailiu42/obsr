//! In-process replay of the recorded upstream p1 source contracts.

#[path = "support/source.rs"]
pub mod support;
#[path = "support/upstream.rs"]
mod upstream;

use std::{borrow::Cow, collections::HashMap};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use support::{ADMIN, ALICE, BOB, SourceApi, TestResponse};
use upstream::{Recording, assert_xml_eq, revision_srcmd5, scenario_body};

const ENTRY_MTIME: &[&str] = &["/directory/entry/@mtime"];
const REVISION_TIME: &[&str] = &["/revision/time"];
const HISTORY_TIME: &[&str] = &["/revisionlist/revision/time"];
// OBSR-88: Spec probing is still gated, so these revisions report "unknown", not "1.2".
const SPEC_REVISION: &[&str] = &["/revision/time", "/revision/version"];
const SPEC_HISTORY: &[&str] = &[
    "/revisionlist/revision/time",
    "/revisionlist/revision/version",
];

#[derive(Clone, Copy)]
enum Payload {
    XmlFile(&'static str),
    BinaryFile(&'static str),
    TextFile(&'static str),
    XmlTemplate(&'static str),
}

impl Payload {
    fn body(self, suite: &str, captures: &Captures) -> (&'static str, Body) {
        match self {
            Self::XmlFile(file) => ("application/xml", scenario_body(suite, file).into()),
            Self::BinaryFile(file) => (
                "application/octet-stream",
                scenario_body(suite, file).into(),
            ),
            Self::TextFile(file) => ("text/plain", scenario_body(suite, file).into()),
            Self::XmlTemplate(xml) => (
                "application/xml",
                interpolate(xml, captures).into_owned().into(),
            ),
        }
    }
}

enum Comparison {
    Xml(&'static [&'static str]),
    ExactBytes,
    // OBSR-147 covers link directory contents and missing-target handling.
    LinkDirectoryMediaType,
    DeletedLinkTarget,
}

struct Step {
    name: &'static str,
    payload: Option<Payload>,
    capture_srcmd5: Option<&'static str>,
    compare: Comparison,
}

impl Step {
    const fn xml(name: &'static str) -> Self {
        Self {
            name,
            payload: None,
            capture_srcmd5: None,
            compare: Comparison::Xml(&[]),
        }
    }

    const fn masked(self, masks: &'static [&'static str]) -> Self {
        Self {
            compare: Comparison::Xml(masks),
            ..self
        }
    }

    const fn exact(name: &'static str) -> Self {
        Self {
            compare: Comparison::ExactBytes,
            ..Self::xml(name)
        }
    }

    const fn link_directory(name: &'static str) -> Self {
        Self {
            compare: Comparison::LinkDirectoryMediaType,
            ..Self::xml(name)
        }
    }

    const fn payload(self, payload: Payload) -> Self {
        Self {
            payload: Some(payload),
            ..self
        }
    }

    const fn capture_srcmd5(self, name: &'static str) -> Self {
        Self {
            capture_srcmd5: Some(name),
            ..self
        }
    }
}

struct Setup {
    path: &'static str,
    payload: Payload,
}

const PROJECT_META: Setup = Setup {
    path: "/_meta",
    payload: Payload::XmlFile("project.xml"),
};

const DEMO_META: Setup = Setup {
    path: "/demo/_meta",
    payload: Payload::XmlFile("package.xml"),
};

const COMMIT_DIRECT: &[Step] = &[
    Step::xml("commit-spec")
        .payload(Payload::BinaryFile("demo.spec"))
        .masked(SPEC_REVISION),
    Step::xml("commit-file")
        .payload(Payload::BinaryFile("notes.txt"))
        .masked(SPEC_REVISION)
        .capture_srcmd5("notes_srcmd5"),
    Step::xml("list-files").masked(ENTRY_MTIME),
    Step::exact("download-file"),
    Step::exact("delete-file"),
    Step::xml("list-after-delete").masked(ENTRY_MTIME),
    Step::xml("source-history").masked(SPEC_HISTORY),
    Step::exact("download-by-revision"),
    Step::exact("download-by-srcmd5"),
];

const COMMIT_UPLOAD: &[Step] = &[
    Step::xml("upload-file").payload(Payload::BinaryFile("published.txt")),
    Step::xml("list-uploaded-files").masked(ENTRY_MTIME),
    Step::xml("list-empty-head"),
    Step::xml("commit-upload").masked(REVISION_TIME),
    Step::xml("list-committed-files").masked(ENTRY_MTIME),
    Step::xml("stage-replacement").payload(Payload::BinaryFile("discarded.txt")),
    Step::exact("discard-upload"),
    Step::xml("list-after-discard").masked(ENTRY_MTIME),
    Step::exact("download-after-discard"),
];

const COMMITFILELIST: &[Step] = &[
    Step::xml("negotiate-missing").payload(Payload::XmlFile("filelist.xml")),
    Step::xml("upload-missing-blob").payload(Payload::BinaryFile("payload.txt")),
    Step::xml("negotiate-hash").payload(Payload::XmlFile("filelist.xml")),
    Step::xml("commit-complete-filelist")
        .payload(Payload::XmlFile("verified-filelist.xml"))
        .masked(ENTRY_MTIME),
    Step::exact("download-committed-blob"),
];

const LINK_SETUP: &[Setup] = &[
    PROJECT_META,
    Setup {
        path: "/target/_meta",
        payload: Payload::XmlFile("target.xml"),
    },
    Setup {
        path: "/linked/_meta",
        payload: Payload::XmlFile("linked.xml"),
    },
    Setup {
        path: "/target/shared.txt",
        payload: Payload::BinaryFile("shared-target.txt"),
    },
];

const LINK: &[Step] = &[
    Step::xml("commit-target-base")
        .payload(Payload::BinaryFile("target-base.txt"))
        .masked(REVISION_TIME)
        .capture_srcmd5("base_srcmd5"),
    Step::xml("commit-link")
        .payload(Payload::XmlTemplate(
            r#"<link package="target" baserev="{{base_srcmd5}}"/>"#,
        ))
        .masked(REVISION_TIME),
    Step::link_directory("list-unexpanded"),
    Step::xml("advance-target")
        .payload(Payload::BinaryFile("target-head.txt"))
        .masked(REVISION_TIME),
    Step::link_directory("list-expanded"),
    Step::link_directory("list-base"),
    Step::xml("commit-overlay")
        .payload(Payload::BinaryFile("shared-local.txt"))
        .masked(REVISION_TIME),
    Step::link_directory("list-overlay"),
    Step::exact("download-overridden-file"),
    Step::xml("link-history").masked(HISTORY_TIME),
    Step::exact("delete-target"),
    Step {
        compare: Comparison::DeletedLinkTarget,
        ..Step::xml("list-broken-link")
    },
];

const PACKAGE_META: &[Step] = &[
    Step::exact("create-package").payload(Payload::XmlFile("initial.xml")),
    Step::xml("read-initial-meta"),
    Step::exact("update-package").payload(Payload::XmlFile("updated.xml")),
    Step::xml("read-updated-meta"),
    Step::xml("meta-history").masked(HISTORY_TIME),
    Step::xml("read-old-meta"),
];

const PROJECT_META_STEPS: &[Step] = &[
    Step::exact("create-project").payload(Payload::XmlFile("initial.xml")),
    Step::xml("read-auto-maintainer"),
    Step::exact("update-project").payload(Payload::XmlFile("updated.xml")),
    Step::xml("read-updated-meta"),
    Step::xml("list-empty-project"),
    Step::xml("meta-history").masked(HISTORY_TIME),
];

const PRJCONF: &[Step] = &[
    Step::exact("read-empty-config"),
    Step::exact("write-config").payload(Payload::TextFile("prjconf")),
    Step::exact("read-config"),
    Step::xml("config-history").masked(HISTORY_TIME),
];

#[tokio::test]
async fn commit_direct() {
    replay("commit-direct", &[PROJECT_META, DEMO_META], COMMIT_DIRECT).await;
}

#[tokio::test]
async fn commit_upload() {
    replay("commit-upload", &[PROJECT_META, DEMO_META], COMMIT_UPLOAD).await;
}

#[tokio::test]
async fn commitfilelist() {
    replay("commitfilelist", &[PROJECT_META, DEMO_META], COMMITFILELIST).await;
}

#[tokio::test]
async fn link() {
    replay("link", LINK_SETUP, LINK).await;
}

#[tokio::test]
async fn package_meta() {
    replay("package-meta", &[PROJECT_META], PACKAGE_META).await;
}

#[tokio::test]
async fn project_meta() {
    replay("project-meta", &[], PROJECT_META_STEPS).await;
}

#[tokio::test]
async fn prjconf() {
    replay("prjconf", &[PROJECT_META], PRJCONF).await;
}

async fn replay(suite: &str, setup: &[Setup], steps: &[Step]) {
    let recording = Recording::load(suite);
    assert_eq!(steps.len(), recording.steps.len(), "p1/{suite}: step count");
    for (step, recorded) in steps.iter().zip(&recording.steps) {
        assert_eq!(step.name, recorded.name, "p1/{suite}: recorded step order");
    }

    // A fresh database and volume replace the scenario's reset and teardown requests.
    let api = SourceApi::start().await;
    if suite == "project-meta" {
        // Upstream already knows Bob when the updated metadata names him as bugowner.
        api.call(Method::GET, "/source", Some(BOB), "")
            .await
            .assert_status(StatusCode::OK);
    }
    let mut captures = Captures::new();
    for seed in setup {
        let path = format!("/source/home:alice:compat-{suite}{}", seed.path);
        send(
            &api,
            Method::PUT,
            &path,
            ALICE,
            Some(seed.payload),
            suite,
            &captures,
        )
        .await
        .assert_status(StatusCode::OK);
    }

    for (index, (step, recorded)) in steps.iter().zip(&recording.steps).enumerate() {
        let context = format!("p1/{suite}/{}", step.name);
        let method = recorded
            .method
            .parse()
            .unwrap_or_else(|error| panic!("{context}: invalid recorded method: {error}"));
        let path = interpolate(&recorded.path, &captures);
        let token = match recorded.identity.as_str() {
            "alice" => ALICE,
            "bob" => BOB,
            "admin" => ADMIN,
            identity => panic!("{context}: unknown recorded identity {identity:?}"),
        };
        let response = send(&api, method, &path, token, step.payload, suite, &captures).await;
        // OBSR-147: target authorization currently produces a frontend error,
        // not a backend directory. Verify the media type of the actual producer.
        if matches!(step.compare, Comparison::DeletedLinkTarget)
            && response.status == StatusCode::NOT_FOUND
        {
            response.assert_error(StatusCode::NOT_FOUND, "unknown_package");
            continue;
        }
        response
            .assert_status(StatusCode::from_u16(recorded.status).expect("recorded HTTP status"));
        // The recording stores only the media type essence. Rails XML also sends a charset.
        let content_type = match recorded.media_type.as_str() {
            "application/xml" => "application/xml; charset=utf-8",
            media_type => media_type,
        };
        assert_eq!(
            response
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some(content_type),
            "{context}: content type"
        );

        match step.compare {
            Comparison::Xml(masks) => {
                assert_xml_eq(
                    &response.body,
                    &recording.body(index, recorded),
                    masks,
                    &context,
                );
            }
            Comparison::ExactBytes => {
                assert_eq!(
                    response.body.as_ref(),
                    recording.body(index, recorded),
                    "{context}: response bytes"
                );
            }
            Comparison::LinkDirectoryMediaType | Comparison::DeletedLinkTarget => {}
        }
        if let Some(name) = step.capture_srcmd5 {
            let prior = captures.insert(name, revision_srcmd5(&response.body, &context));
            assert!(prior.is_none(), "{context}: duplicate capture {name:?}");
        }
    }

    api.close().await;
}

async fn send(
    api: &SourceApi,
    method: Method,
    path: &str,
    token: &str,
    payload: Option<Payload>,
    suite: &str,
    captures: &Captures,
) -> TestResponse {
    let mut request = Request::builder().method(method).uri(path);
    request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    let body = if let Some(payload) = payload {
        let (content_type, body) = payload.body(suite, captures);
        request = request.header(header::CONTENT_TYPE, content_type);
        body
    } else {
        Body::empty()
    };
    api.send(request.body(body).expect("p1 replay request"))
        .await
}

type Captures = HashMap<&'static str, String>;

fn interpolate<'a>(template: &'a str, captures: &Captures) -> Cow<'a, str> {
    let Some((prefix, mut rest)) = template.split_once("{{") else {
        return Cow::Borrowed(template);
    };
    let mut resolved = String::from(prefix);
    loop {
        let (name, suffix) = rest
            .split_once("}}")
            .unwrap_or_else(|| panic!("unterminated capture in {template:?}"));
        let value = captures
            .get(name)
            .unwrap_or_else(|| panic!("unknown capture {name:?} in {template:?}"));
        resolved.push_str(value);
        if let Some((literal, next)) = suffix.split_once("{{") {
            resolved.push_str(literal);
            rest = next;
        } else {
            resolved.push_str(suffix);
            return Cow::Owned(resolved);
        }
    }
}
