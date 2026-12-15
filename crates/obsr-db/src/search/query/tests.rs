use obsr_model::search::{Association, Comparison, Field, Page, Predicate, Resource};
use sqlx::PgConnection;

use super::{Details, Filter, PgSearch, ProjectViewer, Search, SearchPage, predicate};
use crate::testing::TestDb;

const ANON: ProjectViewer = ProjectViewer::Anonymous;

async fn fixture() -> TestDb {
    let db = TestDb::start().await;
    sqlx::raw_sql("INSERT INTO storage_shards(kind,name,internal_url,external_url)
          VALUES ('src','s','https://s.test','https://s.test'),('repo','r','https://r.test','https://r.test');
        INSERT INTO projects(name,src_shard_id,repo_shard_id) VALUES ('A',1,2),('B',1,2),('Hidden',1,2);
        INSERT INTO packages(project_id,name) VALUES (1,'one'),(2,'two'),(3,'secret');
        INSERT INTO repositories(project_id,name) VALUES (1,'stable'),(2,'base'),(3,'private');
        INSERT INTO flags(project_id,kind,state,position) VALUES (3,'access','disable',0);")
        .execute(db.db().pool()).await.expect("source and destination identities");
    db
}

async fn search(conn: &mut PgConnection, resource: Resource, filter: &Predicate) -> SearchPage {
    PgSearch::search(conn, ANON, resource, filter, Page::default())
        .await
        .expect("visible facts")
}

fn eq(field: Field, value: &str) -> Predicate {
    Predicate::Compare {
        field,
        comparison: Comparison::Eq,
        value: value.into(),
    }
}

#[tokio::test]
async fn switch_between_count_and_page_is_observed_only_on_the_next_search() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut conn = pool.acquire().await.expect("reader");
    sqlx::query("INSERT INTO published_repos(repository_id,generation,state,last_error,current_snapshot,published_at)
             VALUES (1,2,'failed','failed switch','old',now())")
        .execute(pool).await.expect("failed switch with served pointer");
    sqlx::raw_sql("INSERT INTO published_search_batches VALUES (1,'old'),(1,'next');
        INSERT INTO published_search_entries(repository_id,snapshot,kind,arch,filename,name,version,versrel,version_sort_key,package_id,path_repository_id)
          SELECT 1,'old','binary','x86_64',n||'.rpm','item'||n,n::text,n||'-1',int4send(n),1,2
          FROM generate_series(1,1001) n;
        INSERT INTO published_search_entries(repository_id,snapshot,kind,arch,filename,name,version,versrel,version_sort_key,package_id,path_repository_id)
          VALUES (1,'old','binary','x86_64','hidden.rpm','hidden','99','99-1',int4send(9999),1,3),
                 (1,'next','binary','x86_64','new.rpm','new','1','1-1',int4send(1),1,NULL);
        INSERT INTO published_search_entries(repository_id,snapshot,kind,filename,name)
          VALUES (1,'old','pattern','pattern.xml','desktop'),(1,'old','repoinfo','repo.xml','stable');")
        .execute(pool).await.expect("sealed batches");
    for (resource, name) in [
        (Resource::PublishedPattern, "desktop"),
        (Resource::PublishedRepoInfo, "stable"),
    ] {
        assert_eq!(
            search(&mut conn, resource, &Predicate::All).await.rows[0].name,
            name
        );
    }
    let binary = Resource::PublishedBinary;
    let exact = Predicate::And(vec![
        eq(Field::Version, "10"),
        eq(Field::Versrel, "10-1"),
        Predicate::Related {
            association: Association::Path,
            predicate: Box::new(eq(Field::Project, "B")),
        },
    ]);
    assert_eq!(search(&mut conn, binary, &exact).await.matches, 1);
    let query = Search::new(
        ANON,
        binary,
        Filter::Literal(predicate::compile(binary, &Predicate::All).expect("wildcard")),
        Page::default(),
    )
    .expect("query");
    let counted = query.count(&mut conn).await.expect("old snapshot");
    sqlx::query("UPDATE published_repos SET current_snapshot='next', generation=3, state='published',last_error=NULL").execute(pool).await.expect("concurrent switch");
    let old = counted.fetch().await.expect("consistent old page");
    assert_eq!(
        (old.matches, old.limited, old.rows.len()),
        (1001, true, 1000)
    );
    assert_eq!(old.rows[0].name, "item1001");
    assert_eq!(old.rows[999].name, "item2");
    let next = search(&mut conn, binary, &Predicate::All).await;
    assert_eq!(next.matches, 1);
    assert_eq!(next.rows[0].name, "new");
    sqlx::query(
        "UPDATE published_repos SET current_snapshot=NULL,published_at=NULL,state='unpublished'",
    )
    .execute(pool)
    .await
    .expect("withdraw");
    assert_eq!(search(&mut conn, binary, &Predicate::All).await.matches, 0);
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn source_references_require_readable_heads_and_visible_destinations() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut conn = pool.acquire().await.expect("reader");
    sqlx::raw_sql("INSERT INTO source_trees SELECT id,repeat('0',32) FROM packages;
        INSERT INTO source_revisions(package_id,rev,srcmd5,user_login) SELECT package_id,1,srcmd5,'alice' FROM source_trees;
        INSERT INTO source_search_batches SELECT package_id,id FROM source_revisions;
        INSERT INTO source_search_issues SELECT package_id,revision_id,'boo',CASE WHEN package_id=3 THEN 'hidden' ELSE '123' END FROM source_search_batches;
        INSERT INTO source_search_channels SELECT package_id,revision_id,'updates' FROM source_search_batches WHERE package_id=1;
        INSERT INTO source_search_channel_binaries(package_id,revision_id,channel_name,name,destination_package_id,destination_repository_id)
         SELECT package_id,revision_id,name,artifact,target,target FROM source_search_channels CROSS JOIN (VALUES ('app',2),('hidden',3)) dest(artifact,target);")
        .execute(pool).await.expect("source refs");
    let issues = search(&mut conn, Resource::Issue, &Predicate::All).await;
    assert_eq!(issues.matches, 1);
    assert_eq!(issues.rows[0].name, "123");
    let related = Predicate::Related {
        association: Association::Issue,
        predicate: Box::new(eq(Field::Tracker, "boo")),
    };
    assert_eq!(
        search(&mut conn, Resource::Package, &related).await.matches,
        2
    );
    let channels = Predicate::Related {
        association: Association::Binary,
        predicate: Box::new(eq(Field::Package, "two")),
    };
    assert_eq!(
        search(&mut conn, Resource::Channel, &channels)
            .await
            .matches,
        1
    );
    let entries = search(&mut conn, Resource::ChannelBinary, &Predicate::All).await;
    assert_eq!(entries.matches, 1);
    assert_eq!(entries.rows[0].name, "app");
    sqlx::query("INSERT INTO flags(project_id,package_id,kind,state,position) VALUES(2,2,'sourceaccess','disable',0)").execute(pool).await.expect("restrict target");
    assert_eq!(
        search(&mut conn, Resource::Channel, &channels)
            .await
            .matches,
        0
    );
    assert_eq!(
        search(&mut conn, Resource::ChannelBinary, &Predicate::All)
            .await
            .matches,
        0
    );
    sqlx::query("INSERT INTO source_revisions(package_id,rev,srcmd5,user_login) VALUES(1,2,repeat('0',32),'alice')").execute(pool).await.expect("advance head");
    for resource in [Resource::Issue, Resource::Channel] {
        assert_eq!(
            search(&mut conn, resource, &Predicate::All).await.matches,
            0
        );
    }
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn only_committed_releases_visible_at_both_ends_are_returned() {
    let db = fixture().await;
    let pool = db.db().pool();
    let mut conn = pool.acquire().await.expect("reader");
    sqlx::raw_sql(r#"INSERT INTO artifact_transfers(operation_key,kind,source_package_id,source_revision_id,plan,state,attempt,verified_attempt,finished_at)
        SELECT decode(repeat(n::text,64),'hex'),kind,source_id,1,'{}',state,1,1,now()
        FROM (VALUES (1,'release',1,'committed'),(2,'aggregate',1,'committed'),(3,'release',1,'aborted'),
                     (4,'release',3,'committed'),(5,'release',1,'committed')) t(n,kind,source_id,state);
        INSERT INTO artifact_transfer_targets(transfer_id,position,repository_id,arch,producer,expected_generation,receipt,package_id,revision_id,generation,files)
        SELECT id,0,dest,'x86_64','app',0,'{}',dest,1,1,'[{"filename":"app.rpm"}]'
        FROM (SELECT id,CASE WHEN operation_key=decode(repeat('5',64),'hex') THEN 3 ELSE 2 END dest FROM artifact_transfers) t;"#)
        .execute(pool).await.expect("durable manifests");
    let page = search(&mut conn, Resource::ReleasedBinary, &Predicate::All).await;
    assert_eq!(page.matches, 1);
    assert_eq!(page.rows[0].name, "app.rpm");
    assert!(
        matches!(&page.rows[0].details,Details::ReleasedBinary {source_project, package,..} if source_project=="A" && package=="two")
    );
    drop(conn);
    db.close().await;
}
