use obsr_db::{
    publish::{PgPublishedRepos, PublishInputs, PublishedRepoRepository},
    search::projection::{PgSearchProjection, PublishedBinary, PublishedEntry, PublishedVersion},
};
use roxmltree::Node;

use super::{BOB, SourceApi, children, collection, get, post_form, put};

const BINARY_ID: &str = "/search/published/binary/id";
const ARCH: &str = "x86_64";

pub(super) async fn repository_id(api: &SourceApi, project: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT r.id FROM repositories r JOIN projects p ON p.id = r.project_id
         WHERE p.name = $1 AND r.name = 'standard'",
    )
    .bind(project)
    .fetch_one(api.db().pool())
    .await
    .expect("standard publication repository")
}

pub(super) async fn package_id(api: &SourceApi, project: &str, name: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT k.id FROM packages k JOIN projects p ON p.id = k.project_id
         WHERE p.name = $1 AND k.name = $2 AND k.deleted_at IS NULL",
    )
    .bind(project)
    .bind(name)
    .fetch_one(api.db().pool())
    .await
    .expect("live producing package")
}

pub(super) fn binary<'a>(
    package_id: i64,
    name: &'a str,
    filename: &'a str,
    version: &'a str,
    versrel: &'a str,
    version_sort_key: &'a [u8],
) -> PublishedEntry<'a> {
    PublishedEntry::Binary(PublishedBinary {
        arch: ARCH,
        filename,
        name,
        version,
        versrel,
        version_sort_key,
        package_id,
        path_repository_id: None,
    })
}

pub(super) async fn stage(
    api: &SourceApi,
    repository_id: i64,
    snapshot: &'static str,
    entries: &[PublishedEntry<'_>],
) -> PublishedVersion<'static> {
    // Use the same publication protocol as the backend and the DB projection tests.
    let mut tx = api.db().pool().begin().await.expect("begin publication");
    let generation = PgPublishedRepos
        .begin(&mut tx, repository_id)
        .await
        .expect("claim publication generation");
    let version = PublishedVersion {
        repository_id,
        generation,
        snapshot,
    };
    PgSearchProjection
        .stage_published(&mut tx, version, entries)
        .await
        .expect("seal staged projection");
    tx.commit().await.expect("commit staged projection");
    version
}

pub(super) async fn serve(api: &SourceApi, version: PublishedVersion<'_>) -> i64 {
    let mut tx = api
        .db()
        .pool()
        .begin()
        .await
        .expect("begin snapshot switch");
    PgSearchProjection
        .require_published_complete(&mut tx, version)
        .await
        .expect("require complete projection before switch");
    let inputs = PublishInputs::from([(ARCH.parse().expect("publication architecture"), 0)]);
    let generation = PgPublishedRepos
        .switch_snapshot(
            &mut tx,
            version.repository_id,
            version.generation,
            version.snapshot,
            &inputs,
            false,
        )
        .await
        .expect("serve publication snapshot");
    tx.commit().await.expect("commit served snapshot");
    generation
}

fn assert_binary(node: Node<'_, '_>, version: &str, filename: &str) {
    for (attribute, expected) in [
        ("name", "probe"),
        ("version", version),
        ("release", "1"),
        ("filename", filename),
        ("project", "Published"),
        ("repository", "standard"),
        ("package", "producer"),
        ("arch", ARCH),
    ] {
        assert_eq!(node.attribute(attribute), Some(expected), "{node:?}");
    }
    assert_eq!(node.attribute("versrel"), None);
    assert_eq!(
        node.attribute("filepath"),
        Some(format!("Published/standard/{ARCH}/{filename}").as_str())
    );
}

async fn assert_count(api: &SourceApi, expected: usize, name: Option<&str>) {
    let response = get(api, BOB, BINARY_ID, &[]).await;
    let document = collection(&response, "text/xml");
    let root = document.root_element();
    assert_eq!(
        root.attribute("matches"),
        Some(expected.to_string().as_str())
    );
    let mut binaries = children(root, "binary");
    assert_eq!(
        binaries.next().and_then(|node| node.attribute("name")),
        name
    );
    assert!(binaries.next().is_none(), "{}", response.text());
    assert_eq!(root.attribute("limited"), None);
}

#[tokio::test]
async fn published_binary_search_pages_and_orders_only_the_live_served_snapshot() {
    let api = SourceApi::start().await;
    put(
        &api,
        "/source/Published/_meta",
        r#"<project><repository name="standard"><arch>x86_64</arch></repository></project>"#,
    )
    .await;
    let producer_meta = "/source/Published/producer/_meta";
    put(&api, producer_meta, "<package/>").await;
    let repository = repository_id(&api, "Published").await;
    let producer = package_id(&api, "Published", "producer").await;

    let fillers: Vec<_> = (0..999)
        .map(|index| {
            (
                format!("filler-{index:03}"),
                format!("filler-{index:03}-0-1.x86_64.rpm"),
            )
        })
        .collect();
    let mut entries: Vec<_> = fillers
        .iter()
        .map(|(name, filename)| binary(producer, name, filename, "0", "0-1", &[0]))
        .collect();
    // Intentionally insert 1.9 before 1.10. Neither insertion order nor lexical
    // version order is the RPM order captured by the DB projection.
    entries.extend([
        binary(
            producer,
            "probe",
            "x86_64/probe-1.9-1.x86_64.rpm",
            "1.9",
            "1.9-1",
            &[1, 9],
        ),
        binary(
            producer,
            "probe",
            "x86_64/probe-1.10-1.x86_64.rpm",
            "1.10",
            "1.10-1",
            &[1, 10],
        ),
    ]);
    let initial = stage(&api, repository, "initial", &entries).await;
    assert_count(&api, 0, None).await;
    serve(&api, initial).await;

    let next = stage(
        &api,
        repository,
        "next",
        &[binary(
            producer,
            "next",
            "next-2-1.x86_64.rpm",
            "2",
            "2-1",
            &[2],
        )],
    )
    .await;

    let response = get(&api, BOB, BINARY_ID, &[]).await;
    let document = collection(&response, "text/xml");
    let root = document.root_element();
    assert_eq!(root.attribute("matches"), Some("1001"));
    assert_eq!(root.attribute("limited"), Some("true"));
    let mut binaries = children(root, "binary");
    assert_binary(
        binaries.next().expect("newest published binary"),
        "1.10",
        "probe-1.10-1.x86_64.rpm",
    );
    assert_binary(
        binaries.next().expect("second published binary"),
        "1.9",
        "probe-1.9-1.x86_64.rpm",
    );
    assert_eq!(
        binaries.count(),
        998,
        "the default page contains 1,000 rows"
    );

    let response = get(&api, BOB, BINARY_ID, &[("match", "@name!='filler-998'")]).await;
    let document = collection(&response, "text/xml");
    let root = document.root_element();
    assert_eq!(root.attribute("matches"), Some("1000"));
    assert_eq!(root.attribute("limited"), None);
    assert_eq!(children(root, "binary").count(), 1000);

    let response = post_form(
        &api,
        BOB,
        BINARY_ID,
        &[(
            "match",
            "@name='probe' and @version='1.9' and @versrel='1.9-1'",
        )],
    )
    .await;
    let document = collection(&response, "text/xml");
    let root = document.root_element();
    assert_eq!(root.attribute("matches"), Some("1"));
    assert_eq!(root.attribute("limited"), None);
    let mut binaries = children(root, "binary");
    assert_binary(
        binaries
            .next()
            .expect("binary with matching version and release"),
        "1.9",
        "probe-1.9-1.x86_64.rpm",
    );
    assert!(binaries.next().is_none());

    let response = get(&api, BOB, BINARY_ID, &[("offset", "1000")]).await;
    let document = collection(&response, "text/xml");
    let root = document.root_element();
    assert_eq!(root.attribute("matches"), Some("1001"));
    assert_eq!(root.attribute("limited"), None);
    let mut binaries = children(root, "binary");
    assert_eq!(
        binaries.next().and_then(|node| node.attribute("name")),
        Some("filler-998")
    );
    assert!(
        binaries.next().is_none(),
        "the last binary must be on the second page"
    );

    serve(&api, next).await;
    assert_count(&api, 1, Some("next")).await;

    // Leave the served snapshot in place to distinguish producer identity from
    // name matching. Neither the archived producer nor a same-name source
    // package created afterward can make the old binary visible.
    sqlx::query("UPDATE packages SET deleted_at = now() WHERE id = $1")
        .bind(producer)
        .execute(api.db().pool())
        .await
        .expect("archive original producer without changing the served snapshot");
    assert_count(&api, 0, None).await;
    put(
        &api,
        producer_meta,
        "<package><title>Replacement</title></package>",
    )
    .await;
    let replacement = package_id(&api, "Published", "producer").await;
    assert_ne!(
        replacement, producer,
        "publication fixture requires distinct producers"
    );
    assert_count(&api, 0, None).await;

    let replacement_snapshot = stage(
        &api,
        repository,
        "replacement",
        &[binary(
            replacement,
            "replacement",
            "replacement-3-1.x86_64.rpm",
            "3",
            "3-1",
            &[3],
        )],
    )
    .await;
    let generation = serve(&api, replacement_snapshot).await;
    assert_count(&api, 1, Some("replacement")).await;

    let mut tx = api.db().pool().begin().await.expect("begin withdrawal");
    PgPublishedRepos
        .unpublish(&mut tx, repository, generation)
        .await
        .expect("withdraw current snapshot");
    tx.commit().await.expect("commit withdrawal");
    assert_count(&api, 0, None).await;
    api.close().await;
}
