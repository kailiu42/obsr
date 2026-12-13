use futures_util::TryStreamExt;
use obsr_backend::{BackendErrorKind, BuildResults, DownloadBody};
use obsr_model::types::FileName;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::{Fixture, REPOSITORY_NAME, REPOSITORY_PATH, body};

const REPOSITORY_CPIO: &str = "/v1/repo/Factory/standard/x86_64/_repository";
const PACKAGE_CPIO: &str = "/v1/repo/Factory/standard/x86_64/sample:flavor";

#[tokio::test]
async fn repository_file_decodes_the_resolved_name_and_supports_old_shards() {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let alias = "sample".parse().expect("repository alias");
    let resolved: FileName = "café build+100%.rpm".parse().expect("resolved filename");

    Mock::given(method("GET"))
        .and(path(format!("{REPOSITORY_CPIO}/sample")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("obsr-binary-name", "caf%C3%A9%20build%2B100%25.rpm")
                .set_body_string("aliased binary"),
        )
        .expect(1)
        .mount(&shard)
        .await;
    let file = fixture
        .backend
        .open_repository_file(&fixture.prpa, &alias, None)
        .await
        .expect("open repository alias");
    assert_eq!(file.name, resolved);
    assert_eq!(body(file.download).await, b"aliased binary");

    Mock::given(method("GET"))
        .and(path(REPOSITORY_PATH))
        .respond_with(ResponseTemplate::new(200).set_body_string("old binary"))
        .expect(1)
        .mount(&shard)
        .await;
    let requested = REPOSITORY_NAME.parse().expect("requested filename");
    let file = fixture
        .backend
        .open_repository_file(&fixture.prpa, &requested, None)
        .await
        .expect("open from a shard without resolved-name support");
    assert_eq!(file.name, requested);
    assert_eq!(body(file.download).await, b"old binary");

    Mock::given(method("GET"))
        .and(path(format!("{REPOSITORY_CPIO}/invalid")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("obsr-binary-name", "unexpected%2Fpath")
                .set_body_string("bad metadata"),
        )
        .expect(1)
        .mount(&shard)
        .await;
    let error = fixture
        .backend
        .open_repository_file(
            &fixture.prpa,
            &"invalid".parse().expect("valid requested filename"),
            None,
        )
        .await
        .expect_err("an invalid resolved name is not an absent header");
    assert_eq!(error.kind(), BackendErrorKind::Internal);
    fixture.db.close().await;
}

#[tokio::test]
async fn cpio_streams_both_routes_with_repeated_filters_and_maps_missing_targets() {
    let shard = MockServer::start().await;
    let fixture = Fixture::start(&shard).await;
    let repo_binaries = ["sample", "other + name", "sample"];
    let modules = ["tools:devel", "tools+base"];
    let package_binaries = ["sample+2%.rpm", "other file.rpm", "sample+2%.rpm"];

    Mock::given(method("GET"))
        .and(path(REPOSITORY_CPIO))
        .and(query_param("view", "cpio"))
        .and(move |request: &wiremock::Request| {
            query_matches(request, "binary", &repo_binaries)
                && query_matches(request, "module", &modules)
        })
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("transfer-encoding", "chunked")
                .set_body_string("repository archive"),
        )
        .expect(1)
        .mount(&shard)
        .await;
    Mock::given(method("GET"))
        .and(path(PACKAGE_CPIO))
        .and(query_param("view", "cpio"))
        .and(move |request: &wiremock::Request| {
            query_matches(request, "binary", &package_binaries)
                && query_matches(request, "module", &[])
        })
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("transfer-encoding", "chunked")
                .set_body_string("package archive"),
        )
        .expect(1)
        .mount(&shard)
        .await;

    let repository = fixture
        .backend
        .open_repository_cpio(
            &fixture.prpa,
            &repo_binaries.map(str::to_owned),
            &modules.map(str::to_owned),
        )
        .await
        .expect("open chunked repository cpio");
    let files = package_binaries.map(|name| name.parse().expect("package filename"));
    let package = fixture
        .backend
        .open_package_cpio(&fixture.prpa, &fixture.package, &files)
        .await
        .expect("open chunked package cpio");
    assert_eq!(cpio_bytes(repository).await, b"repository archive");
    assert_eq!(cpio_bytes(package).await, b"package archive");

    for route in [REPOSITORY_CPIO, PACKAGE_CPIO] {
        Mock::given(method("GET"))
            .and(path(route))
            .and(query_param("view", "cpio"))
            .and(|request: &wiremock::Request| {
                query_matches(request, "binary", &[]) && query_matches(request, "module", &[])
            })
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&shard)
            .await;
    }
    let Err(error) = fixture
        .backend
        .open_repository_cpio(&fixture.prpa, &[], &[])
        .await
    else {
        panic!("repository archive is absent");
    };
    assert_eq!(error.kind(), BackendErrorKind::NotFound);
    let Err(error) = fixture
        .backend
        .open_package_cpio(&fixture.prpa, &fixture.package, &[])
        .await
    else {
        panic!("package archive is absent");
    };
    assert_eq!(error.kind(), BackendErrorKind::NotFound);
    fixture.db.close().await;
}

fn query_matches(request: &wiremock::Request, key: &str, expected: &[&str]) -> bool {
    request
        .url
        .query_pairs()
        .filter_map(|(name, value)| (name == key).then_some(value))
        .eq(expected.iter().copied())
}

pub(super) async fn cpio_bytes(body: DownloadBody) -> Vec<u8> {
    body.try_collect::<Vec<_>>()
        .await
        .expect("read complete cpio body")
        .concat()
}
