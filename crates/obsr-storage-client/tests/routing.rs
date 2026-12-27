use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use obsr_model::types::{
    Attempt, FileName, JobId, MultibuildName, PackageName, Producer, ProjectName, Prpa, Sha256,
    SrcMd5,
};
use obsr_storage_client::routes::{
    commit_url, repository_binary_put_url, repository_binary_url, repository_upload_put_url,
    repository_upload_url, repository_uploads_url, source_put_url, source_tree_mtimes_url,
    worker_binary_url, worker_followup_metadata_url, worker_followup_url, worker_layer_blob_url,
    worker_layer_manifest_url, worker_result_url, worker_source_url, worker_upload_url,
    yocto_success_url,
};
use obsr_storage_client::v1::{
    CpioQuery, RepositoryUploadOptions, decode_binary_name, encode_binary_name,
};
use obsr_storage_client::{
    CatalogFuture, ProjectPlacement, RoutingError, RoutingOptions, ShardCatalog, ShardEndpoint,
    ShardId, ShardKind, ShardRouter,
};
use url::Url;

#[derive(Default)]
struct MemoryCatalog {
    endpoints: Mutex<Vec<ShardEndpoint>>,
    placements: Mutex<HashMap<ProjectName, ProjectPlacement>>,
    endpoint_reads: AtomicUsize,
    placement_reads: AtomicUsize,
}

impl ShardCatalog for MemoryCatalog {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        Box::pin(async {
            self.endpoint_reads.fetch_add(1, Ordering::SeqCst);
            Ok(self.endpoints.lock().expect("endpoints").clone())
        })
    }

    fn placement<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async move {
            self.placement_reads.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .placements
                .lock()
                .expect("placements")
                .get(project)
                .copied())
        })
    }
}

fn endpoint(kind: ShardKind, id: i64, name: &str) -> ShardEndpoint {
    ShardEndpoint {
        kind,
        id: ShardId(id),
        name: name.to_owned(),
        internal_url: Url::parse(&format!("http://{name}.internal")).expect("internal URL"),
        external_url: Url::parse(&format!("https://storage.example/{name}/")).expect("gateway URL"),
    }
}

#[tokio::test(start_paused = true)]
async fn placement_and_endpoint_ttls_expire_independently() {
    let catalog = Arc::new(MemoryCatalog::default());
    let project: ProjectName = "home:alice".parse().expect("project");
    *catalog.endpoints.lock().expect("endpoints") = vec![
        endpoint(ShardKind::Source, 1, "src-original"),
        endpoint(ShardKind::Repository, 2, "repo-original"),
    ];
    catalog.placements.lock().expect("placements").insert(
        project.clone(),
        ProjectPlacement {
            src: ShardId(1),
            repo: ShardId(2),
        },
    );
    let router = ShardRouter::new(catalog.clone());
    assert_eq!(
        router
            .route(&project, ShardKind::Source)
            .await
            .expect("src route")
            .name,
        "src-original"
    );
    assert_eq!(
        router
            .route(&project, ShardKind::Repository)
            .await
            .expect("repo route")
            .name,
        "repo-original"
    );

    *catalog.endpoints.lock().expect("endpoints") = vec![
        endpoint(ShardKind::Source, 1, "src-moved"),
        endpoint(ShardKind::Source, 3, "src-new"),
        endpoint(ShardKind::Repository, 2, "repo-original"),
    ];
    catalog
        .placements
        .lock()
        .expect("placements")
        .get_mut(&project)
        .expect("project")
        .src = ShardId(3);

    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(
        router
            .route(&project, ShardKind::Source)
            .await
            .expect("cached route")
            .name,
        "src-original"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        router
            .route(&project, ShardKind::Source)
            .await
            .expect("new address")
            .name,
        "src-moved"
    );
    assert_eq!(catalog.endpoint_reads.load(Ordering::SeqCst), 2);
    assert_eq!(catalog.placement_reads.load(Ordering::SeqCst), 1);

    tokio::time::advance(Duration::from_secs(9 * 60)).await;
    assert_eq!(
        router
            .route(&project, ShardKind::Source)
            .await
            .expect("new placement")
            .name,
        "src-new"
    );
    assert_eq!(catalog.placement_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn unknown_shard_refreshes_even_while_endpoint_snapshot_is_fresh() {
    let catalog = Arc::new(MemoryCatalog::default());
    let router = ShardRouter::new(catalog.clone());
    assert!(matches!(
        router.endpoint(ShardKind::Source, ShardId(1)).await,
        Err(RoutingError::UnknownShard { .. })
    ));
    catalog
        .endpoints
        .lock()
        .expect("endpoints")
        .push(endpoint(ShardKind::Source, 1, "new-shard"));
    assert_eq!(
        router
            .endpoint(ShardKind::Source, ShardId(1))
            .await
            .expect("new shard")
            .name,
        "new-shard"
    );
    assert!(matches!(
        router.endpoint(ShardKind::Repository, ShardId(1)).await,
        Err(RoutingError::UnknownShard { .. })
    ));
    assert_eq!(catalog.endpoint_reads.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn placement_cache_evicts_when_full_and_does_not_cache_missing_projects() {
    let catalog = Arc::new(MemoryCatalog::default());
    let options = RoutingOptions {
        placement_capacity: 1,
        ..RoutingOptions::default()
    };
    let router = ShardRouter::with_options(catalog.clone(), options);
    let a: ProjectName = "home:alice".parse().expect("project");
    let b: ProjectName = "home:bob".parse().expect("project");
    let placement = ProjectPlacement {
        src: ShardId(1),
        repo: ShardId(2),
    };
    let kind = ShardKind::Source;
    catalog
        .endpoints
        .lock()
        .expect("endpoints")
        .push(endpoint(kind, 1, "src"));
    assert!(matches!(
        router.route(&a, kind).await,
        Err(RoutingError::UnknownProject)
    ));
    catalog
        .placements
        .lock()
        .expect("placements")
        .extend([(a.clone(), placement), (b.clone(), placement)]);
    router
        .route(&a, kind)
        .await
        .expect("new project is routable");
    router
        .route(&b, kind)
        .await
        .expect("new placement replaces cached one");
    router
        .route(&b, kind)
        .await
        .expect("new placement stays cached");
    router
        .route(&a, kind)
        .await
        .expect("old placement can be loaded again");
    assert_eq!(catalog.placement_reads.load(Ordering::SeqCst), 4);
}

#[test]
fn resolved_binary_header_preserves_literal_percent_and_unicode() {
    let name: FileName = "lib++ %2F café.rpm".parse().expect("filename");
    let header = encode_binary_name(&name);
    assert_eq!(header, "lib%2B%2B%20%252F%20caf%C3%A9.rpm");
    assert_eq!(decode_binary_name(&header), Some(name));
    for invalid in ["%ff", "dir%2fname", "%0a", "%x0", "a%"] {
        assert_eq!(decode_binary_name(invalid), None, "{invalid}");
    }
}

#[test]
fn cpio_selectors_preserve_order_and_reject_ambiguous_views() {
    let query =
        CpioQuery::parse("binary=a%2Bb&module=x&view=cpio&binary=c+d&module=y&binary=a%2Bb")
            .expect("archive query");
    assert_eq!(query.binaries, ["a+b", "c d", "a+b"]);
    assert_eq!(query.modules, ["x", "y"]);
    for raw in [
        "",
        "binary=&bogus=true",
        "view=names",
        "view=cpio&view=cpio",
    ] {
        assert_eq!(CpioQuery::parse(raw), Err("unsupported_view"));
    }
    for raw in [
        "binary=",
        "binary=%00",
        "binary=%FF",
        "module=dir%2fname",
        "other=x",
    ] {
        assert_eq!(
            CpioQuery::parse(&format!("view=cpio&{raw}")),
            Err("invalid_query")
        );
    }
}

#[test]
fn route_append_preserves_authority_prefix_and_literal_file_segment() {
    let project: ProjectName = "home:alice".parse().expect("project");
    let package: PackageName = "pkg".parse().expect("package");
    let srcmd5: SrcMd5 = "5d41402abc4b2a76b9719d911017c592"
        .parse()
        .expect("source checksum");
    let name: FileName = "http:\\other?x#%2F café".parse().expect("filename");
    for base in [
        "https://gateway.example:9443/src%20store/main/",
        "https://gateway.example:9443/src%20store/main",
    ] {
        let url = worker_source_url(
            &Url::parse(base).expect("base URL"),
            &project,
            &package,
            &srcmd5,
            &name,
        )
        .expect("worker route");
        assert_eq!(
            url.as_str(),
            "https://gateway.example:9443/src%20store/main/v1/worker/src/home:alice/pkg/5d41402abc4b2a76b9719d911017c592/http:%5Cother%3Fx%23%252F%20caf%C3%A9",
        );
    }

    for base in [
        "file:///data",
        "https://user:secret@example.test/",
        "https://example.test/?token=unexpected",
        "https://example.test/#fragment",
    ] {
        assert!(
            source_put_url(
                &Url::parse(base).expect("base URL"),
                &project,
                &package,
                &name
            )
            .is_err()
        );
    }
}

#[test]
fn worker_layer_urls_preserve_the_gateway_prefix_and_existing_escapes() {
    let prefix = "https://gateway.example:9443/src%20store/shard%252Fmain";
    let project: ProjectName = "home:alice+layers".parse().expect("project");
    let sha256: Sha256 = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        .parse()
        .expect("checksum");
    for base in [prefix.to_owned(), format!("{prefix}/")] {
        let base = Url::parse(&base).expect("gateway URL");
        assert_eq!(
            worker_layer_manifest_url(&base, &project, 42)
                .expect("manifest URL")
                .as_str(),
            format!("{prefix}/v1/layers/home:alice+layers/42/manifest"),
        );
        assert_eq!(
            worker_layer_blob_url(&base, &project, 42, &sha256)
                .expect("blob URL")
                .as_str(),
            format!("{prefix}/v1/layers/home:alice+layers/42/blobs/{sha256}"),
        );
    }
}

#[test]
fn yocto_success_url_preserves_the_gateway_prefix_and_full_unit() {
    let base = Url::parse("https://gateway.example:9443/repo%20store/main/").expect("gateway");
    let target = Prpa::new(
        "home:alice".parse().expect("project"),
        "standard".parse().expect("repository"),
        "x86_64".parse().expect("architecture"),
    );
    let unit = "zlib:native".parse().expect("variant");
    let url = yocto_success_url(&base, &target, &unit).expect("success URL");
    assert_eq!(
        url.as_str(),
        "https://gateway.example:9443/repo%20store/main/v1/yocto/home:alice/standard/x86_64/zlib:native/success",
    );
}

#[test]
fn tree_mtimes_url_keeps_project_and_source_digest_as_literal_segments() {
    let base = Url::parse("https://gateway.example:9443/src%20store").expect("base URL");
    let project: ProjectName = "home:alice".parse().expect("project");
    let package: PackageName = "pkg".parse().expect("package");
    let srcmd5: SrcMd5 = "0123456789abcdef0123456789abcdef01234567"
        .parse()
        .expect("source checksum");
    let url =
        source_tree_mtimes_url(&base, &project, &package, &srcmd5).expect("tree mtimes route");
    assert_eq!(
        url.as_str(),
        "https://gateway.example:9443/src%20store/v1/package/home:alice/pkg/trees/0123456789abcdef0123456789abcdef01234567/mtimes",
    );
}

#[test]
fn worker_upload_routes_preserve_nested_names_without_resolving_url_references() {
    let job = JobId::from(45);
    let attempt = Attempt::from(2);
    let gateway = Url::parse("https://gateway.example:9443/repo%20store/main/").expect("gateway");
    let upload = worker_upload_url(&gateway, job, attempt).expect("upload base");
    let result = worker_result_url(&upload, "http:node.example/out/pkg+extra.rpm").expect("result");
    assert_eq!(
        result.as_str(),
        "https://gateway.example:9443/repo%20store/main/v1/worker/incoming/45/2/http:node.example/out/pkg+extra.rpm",
    );
    for invalid in [
        "../logfile",
        "logs/./logfile",
        "//node.example/path",
        "logs/%2f",
    ] {
        assert!(worker_result_url(&upload, invalid).is_err(), "{invalid}");
    }
    let internal = Url::parse("http://repostore.test:8080").expect("internal endpoint");
    assert_eq!(
        commit_url(&internal, job, attempt)
            .expect("commit")
            .as_str(),
        "http://repostore.test:8080/v1/jobs/45/2/commit"
    );
}

#[test]
fn worker_binary_url_uses_the_dependency_target_and_keeps_the_filename_literal() {
    let gateway = Url::parse("https://gateway.example/repo/other/").expect("gateway");
    let target = "home:source/standard/x86_64".parse().expect("target");
    let producer: Producer = "pkg:flavor".parse().expect("package producer");
    let name = "example#1.rpm".parse().expect("filename");
    assert_eq!(
        worker_binary_url(&gateway, &target, &producer, &name)
            .expect("dependency URL")
            .as_str(),
        "https://gateway.example/repo/other/v1/worker/repo/home:source/standard/x86_64/pkg:flavor/example%231.rpm"
    );
    assert_eq!(
        worker_binary_url(&gateway, &target, &Producer::Volatile, &name)
            .expect("upload dependency URL")
            .as_str(),
        "https://gateway.example/repo/other/v1/worker/repo/home:source/standard/x86_64/_volatile/example%231.rpm"
    );
}

#[test]
fn worker_followup_routes_preserve_the_shard_prefix_and_literal_basename() {
    let base = Url::parse("https://gateway.example/repos/repo%20store/").expect("shard URL");
    let job = JobId::from(45);
    let attempt = Attempt::from(2);
    let name = "nested#input.cpio.rsasign.sig".parse().expect("basename");
    assert_eq!(
        worker_followup_url(&base, job, attempt, &name)
            .expect("input URL")
            .as_str(),
        "https://gateway.example/repos/repo%20store/v1/worker/followup/45/2/nested%23input.cpio.rsasign.sig"
    );
    assert_eq!(
        worker_followup_metadata_url(&base, job, attempt)
            .expect("metadata URL")
            .as_str(),
        "https://gateway.example/repos/repo%20store/v1/worker/followup-metadata/45/2"
    );
}

#[test]
fn repository_binary_write_urls_keep_the_filename_literal_and_omit_disabled_flags() {
    let base = Url::parse("http://repository.example:8080/test%20store").expect("base URL");
    let target = "home:alice/standard/x86_64".parse().expect("target");
    let name = "example#1.rpm".parse().expect("filename");
    let expected = "http://repository.example:8080/test%20store/v1/repo/home:alice/standard/x86_64/_repository/example%231.rpm";

    let delete = repository_binary_url(&base, &target, &name).expect("delete URL");
    assert_eq!(delete.as_str(), expected);

    for (wipe, ignore_older, suffix) in [
        (false, false, ""),
        (true, false, "?wipe=1"),
        (false, true, "?ignoreolder=1"),
        (true, true, "?wipe=1&ignoreolder=1"),
    ] {
        let put = repository_binary_put_url(
            &base,
            &target,
            &name,
            RepositoryUploadOptions { wipe, ignore_older },
        )
        .expect("upload URL");
        assert_eq!(put.as_str(), format!("{expected}{suffix}"));
    }
}

#[test]
fn direct_repository_upload_routes_do_not_overlap_package_results() {
    let base = Url::parse("http://repository.example:8080/test%20store").expect("base URL");
    let target = "home:alice/standard/x86_64".parse().expect("target");
    let name = "example#1.rpm".parse().expect("filename");
    let snapshot = repository_uploads_url(&base, &target).expect("snapshot URL");
    assert_eq!(
        snapshot.as_str(),
        "http://repository.example:8080/test%20store/v1/repo/home:alice/standard/x86_64/_repository-uploads"
    );
    let reserved = snapshot
        .path()
        .rsplit('/')
        .next()
        .expect("reserved segment");
    assert!(reserved.parse::<MultibuildName>().is_err());

    let delete = repository_upload_url(&base, &target, &name).expect("delete URL");
    assert_eq!(delete.as_str(), format!("{snapshot}/example%231.rpm"));
    for (wipe, ignore_older, suffix) in [
        (false, false, ""),
        (true, false, "?wipe=1"),
        (false, true, "?ignoreolder=1"),
        (true, true, "?wipe=1&ignoreolder=1"),
    ] {
        let put = repository_upload_put_url(
            &base,
            &target,
            &name,
            RepositoryUploadOptions { wipe, ignore_older },
        )
        .expect("upload URL");
        assert_eq!(put.as_str(), format!("{delete}{suffix}"));
    }
}
