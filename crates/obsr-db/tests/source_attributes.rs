#![cfg(feature = "testing")]

use std::future::Future;
use std::pin::pin;
use std::time::Duration;

use obsr_db::source::attributes::{AttributeError, PgAttributes, Scope};
use obsr_db::source::meta_revisions::{
    MetaFile, MetaFileName, MetaOwner, MetaRevisionRepository, MetaTree, NewMetaRevision,
    PgMetaRevisions,
};
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::RevisionSelector;
use obsr_db::testing::TestDb;
use obsr_model::types::{LocalRole, Login};
use obsr_model::xml::attribute::{
    Attribute, Attributes, Definition, Issue, Namespace, Rule, ValueList,
};
use sqlx::{PgConnection, PgTransaction};
use tokio::time::timeout;

const PROJECT: &str = "AttributeProject";
const PACKAGE: &str = "attribute-package";
const OBS: &str = "OBS";
const UPDATE: &str = "UpdateProject";
const RELEASE: &str = "LimitReleaseSourceProject";

#[tokio::test]
async fn catalog_preserves_ordered_rules_and_definition_fields() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("begin attribute catalog setup");
    sqlx::query!("INSERT INTO users (login) VALUES ('editor'), ('reviewer')")
        .execute(&mut *tx)
        .await
        .expect("seed rule subjects");
    sqlx::query!("INSERT INTO groups (title) VALUES ('ReleaseTeam')")
        .execute(&mut *tx)
        .await
        .expect("seed a group managed outside attribute storage");
    let combined = Rule {
        user: Some("editor".parse().expect("valid rule login")),
        group: Some("ReleaseTeam".parse().expect("valid rule group")),
        role: None,
    };
    let mut namespace = Namespace {
        name: OBS.into(),
        modifiable_by: vec![
            combined.clone(),
            Rule {
                user: Some("reviewer".parse().expect("valid rule login")),
                group: None,
                role: None,
            },
        ],
    };
    let mut definition = Definition {
        description: Some("Where updates are staged".into()),
        count: Some(2),
        allowed: Some(ValueList {
            values: vec!["Beta".into(), "Alpha".into(), String::new()],
        }),
        defaults: Some(ValueList {
            values: vec!["Alpha".into(), "Beta".into()],
        }),
        issue_list: true,
        modifiable_by: vec![
            Rule {
                role: Some(LocalRole::Maintainer),
                ..combined
            },
            Rule {
                user: None,
                group: None,
                role: Some(LocalRole::Bugowner),
            },
        ],
        ..plain_definition(OBS, UPDATE)
    };
    PgAttributes
        .put_namespace(&mut tx, &namespace)
        .await
        .expect("create namespace with ordered rules");
    PgAttributes
        .put_definition(&mut tx, &definition)
        .await
        .expect("store definition and combined type rules");
    tx.commit().await.expect("persist attribute catalog");

    let mut tx = pool.begin().await.expect("read committed catalog");
    assert_eq!(
        PgAttributes
            .namespaces(&mut tx)
            .await
            .expect("list namespaces")
            .as_slice(),
        std::slice::from_ref(&namespace)
    );
    assert_eq!(
        PgAttributes
            .definitions(&mut tx, OBS)
            .await
            .expect("list definitions")
            .as_slice(),
        std::slice::from_ref(&definition)
    );
    tx.commit().await.expect("finish initial catalog reads");

    let mut tx = pool.begin().await.expect("begin catalog replacements");
    namespace.modifiable_by.reverse();
    definition.description = None;
    definition.count = Some(0);
    definition.allowed = None;
    definition.defaults = None;
    definition.issue_list = false;
    definition.modifiable_by.clear();
    PgAttributes
        .put_namespace(&mut tx, &namespace)
        .await
        .expect("replace namespace rules without adding another namespace");
    PgAttributes
        .put_definition(&mut tx, &definition)
        .await
        .expect("replace definition and remove its former rules");
    let mut reader = pool.begin().await.expect("begin a concurrent catalog read");
    let reader_pid = backend_pid(&mut reader).await;
    finish_after_commit(tx, reader_pid, async {
        assert_eq!(
            PgAttributes
                .namespaces(&mut reader)
                .await
                .expect("load namespace rules after concurrent replacement")
                .as_slice(),
            std::slice::from_ref(&namespace)
        );
        assert_eq!(
            PgAttributes
                .definitions(&mut reader, OBS)
                .await
                .expect("load definitions after concurrent replacement")
                .as_slice(),
            std::slice::from_ref(&definition)
        );
        reader
            .commit()
            .await
            .expect("finish concurrent catalog read");
    })
    .await;

    for invalid in [
        Rule {
            user: Some("unknown".parse().expect("valid but unknown login")),
            group: None,
            role: None,
        },
        Rule {
            user: None,
            group: Some("UnknownTeam".parse().expect("valid but unknown group")),
            role: None,
        },
        Rule {
            user: None,
            group: None,
            role: None,
        },
    ] {
        let mut tx = pool.begin().await.expect("begin rejected rule edit");
        let broken = Definition {
            modifiable_by: vec![invalid],
            ..plain_definition(OBS, UPDATE)
        };
        assert!(
            matches!(
                PgAttributes.put_definition(&mut tx, &broken).await,
                Err(AttributeError::Invalid(_))
            ),
            "invalid rule accepted: {:?}",
            broken.modifiable_by
        );
        tx.commit().await.expect("finish rejected rule edit");
    }
    let mut tx = pool
        .begin()
        .await
        .expect("verify persisted catalog replacement");
    assert_eq!(
        PgAttributes
            .namespaces(&mut tx)
            .await
            .expect("list namespaces"),
        [namespace]
    );
    assert_eq!(
        PgAttributes
            .definitions(&mut tx, OBS)
            .await
            .expect("list replaced definitions"),
        [definition]
    );
    let unknown_group = sqlx::query_scalar!("SELECT id FROM groups WHERE title = 'UnknownTeam'")
        .fetch_optional(&mut *tx)
        .await
        .expect("look for accidentally provisioned groups");
    assert_eq!(unknown_group, None);
    tx.commit().await.expect("finish catalog verification");
    db.close().await;
}

#[tokio::test]
async fn catalog_normalizes_empty_definition_lists_but_preserves_empty_values() {
    let db = TestDb::start().await;
    let mut tx = db.db().pool().begin().await.expect("begin catalog update");
    PgAttributes
        .put_namespace(
            &mut tx,
            &Namespace {
                name: OBS.into(),
                modifiable_by: vec![],
            },
        )
        .await
        .expect("create namespace for definition lists");

    let empty = Definition {
        allowed: Some(ValueList::default()),
        defaults: Some(ValueList::default()),
        ..plain_definition(OBS, UPDATE)
    };
    PgAttributes
        .put_definition(&mut tx, &empty)
        .await
        .expect("store empty definition lists");
    assert_eq!(
        PgAttributes
            .definitions(&mut tx, OBS)
            .await
            .expect("read normalized definition lists"),
        [plain_definition(OBS, UPDATE)]
    );

    let single_empty_value = Definition {
        allowed: Some(ValueList {
            values: vec![String::new()],
        }),
        defaults: Some(ValueList {
            values: vec![String::new()],
        }),
        ..empty
    };
    PgAttributes
        .put_definition(&mut tx, &single_empty_value)
        .await
        .expect("store single empty values");
    assert_eq!(
        PgAttributes
            .definitions(&mut tx, OBS)
            .await
            .expect("read retained empty values"),
        [single_empty_value]
    );
    tx.commit().await.expect("finish catalog update");
    db.close().await;
}

#[tokio::test]
async fn current_queries_distinguish_project_package_and_binary_without_inheriting_values() {
    let (db, project, package) = fixture().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("begin scoped attribute setup");
    put_types(&mut tx, OBS, &[UPDATE, RELEASE]).await;
    PgAttributes
        .put_definition(
            &mut tx,
            &Definition {
                defaults: Some(ValueList {
                    values: vec!["configured default".into()],
                }),
                ..plain_definition(OBS, UPDATE)
            },
        )
        .await
        .expect("configure a default that must not enter raw scope reads");
    let project_update = item(OBS, UPDATE, None, &["Beta", "Alpha", "Beta"]);
    let package_update = item(OBS, UPDATE, None, &[]);
    let binary_update = item(OBS, UPDATE, Some("contents.rpm"), &[""]);
    let binary_release = Attribute {
        issues: vec![
            Issue {
                name: "12".into(),
                tracker: "cve".into(),
            },
            Issue {
                name: "7".into(),
                tracker: "bugzilla".into(),
            },
        ],
        ..item(OBS, RELEASE, Some("other.rpm"), &[])
    };
    let package_owner = MetaOwner::Package(package);
    let author = author();
    PgAttributes
        .replace(
            &mut tx,
            MetaOwner::Project(project),
            &batch([project_update.clone()]),
            &author,
        )
        .await
        .expect("write project values");
    let package_tree = PgAttributes
        .replace(
            &mut tx,
            package_owner,
            &batch([
                binary_update.clone(),
                binary_release.clone(),
                package_update.clone(),
            ]),
            &author,
        )
        .await
        .expect("write package and binary values together");
    tx.commit().await.expect("persist all three scopes");

    let mut tx = pool.begin().await.expect("read scoped attributes");
    let project_scope = scope(project, None, None);
    let package_scope = scope(project, Some(package), None);
    let binary_scope = scope(project, Some(package), Some("contents.rpm"));
    let release_scope = scope(project, Some(package), Some("other.rpm"));
    for (scope, expected) in [
        (&project_scope, &project_update),
        (&package_scope, &package_update),
        (&binary_scope, &binary_update),
        (&release_scope, &binary_release),
    ] {
        assert_current(&mut tx, scope, &[expected]).await;
    }
    assert_current(
        &mut tx,
        &scope(project, Some(package), Some("missing.rpm")),
        &[],
    )
    .await;
    let locations = PgAttributes
        .by_type(&mut tx, OBS, UPDATE)
        .await
        .expect("reverse query for update projects");
    assert_eq!(locations.len(), 3, "one matching instance per scope");
    for (scope, attribute) in [
        (&project_scope, &project_update),
        (&package_scope, &package_update),
        (&binary_scope, &binary_update),
    ] {
        assert!(
            locations
                .iter()
                .any(|location| &location.scope == scope && &location.attribute == attribute),
            "reverse query missed {attribute:?} at {scope:?}"
        );
    }
    let releases = PgAttributes
        .by_type(&mut tx, OBS, RELEASE)
        .await
        .expect("reverse query for release sources");
    let [release] = releases.as_slice() else {
        panic!("expected one release source instance");
    };
    assert_eq!(release.scope, release_scope);
    assert_eq!(release.attribute, binary_release);
    let file = read_file(
        &mut tx,
        package_owner,
        RevisionSelector::SrcMd5(&package_tree.revision.srcmd5),
        MetaFileName::Attribute,
    )
    .await;
    assert_attributes(
        &decode(&file),
        &[&package_update, &binary_update, &binary_release],
    );
    tx.commit().await.expect("finish scope verification");
    db.close().await;
}

#[tokio::test]
async fn invalid_trailing_items_leave_neither_current_changes_nor_history() {
    let (db, project, package) = fixture().await;
    let pool = db.db().pool();
    let owner = MetaOwner::Package(package);
    let package_scope = scope(project, Some(package), None);
    let author = author();
    let original = item(OBS, UPDATE, None, &["original"]);
    let mut tx = pool.begin().await.expect("begin failed batch fixture");
    put_types(&mut tx, OBS, &[UPDATE, RELEASE]).await;
    let first = PgAttributes
        .replace(&mut tx, owner, &batch([original.clone()]), &author)
        .await
        .expect("write original attribute");
    tx.commit().await.expect("persist failed batch fixture");

    for trailing in [
        item(OBS, "MissingType", None, &[]),
        item(OBS, RELEASE, Some(""), &["invalid binary"]),
    ] {
        let mut tx = pool.begin().await.expect("begin invalid attribute batch");
        let proposed = batch([
            item(OBS, UPDATE, None, &["must not replace original"]),
            item(OBS, RELEASE, None, &["must not appear"]),
            trailing,
        ]);
        assert!(
            PgAttributes
                .replace(&mut tx, owner, &proposed, &author)
                .await
                .is_err(),
            "invalid trailing item accepted: {proposed:?}"
        );
        // A caller can recover from failure and commit other work in the same
        // transaction; the failed operation itself must not leak any writes.
        assert_current(&mut tx, &package_scope, &[&original]).await;
        let history = PgMetaRevisions
            .history(&mut tx, owner)
            .await
            .expect("read metadata history after rejection");
        assert_eq!(history.as_slice(), std::slice::from_ref(&first.revision));
        tx.commit().await.expect("commit after rejected batch");
    }
    db.close().await;
}

#[tokio::test]
async fn deletion_is_scope_exact_and_catalog_cascades_publish_complete_snapshots() {
    let (db, project, package) = fixture().await;
    let pool = db.db().pool();
    let author = author();
    let package_owner = MetaOwner::Package(package);
    let project_owner = MetaOwner::Project(project);
    let package_scope = scope(project, Some(package), None);
    let project_scope = scope(project, None, None);
    let binary_scope = scope(project, Some(package), Some("artifact.rpm"));
    let update = item(OBS, UPDATE, None, &["package"]);
    let binary = item(OBS, UPDATE, Some("artifact.rpm"), &["binary"]);
    let project_update = item(OBS, UPDATE, None, &["project"]);
    let release = item(OBS, RELEASE, None, &["release"]);
    let channel = item(OBS, "Channel", None, &["stable"]);
    let keep = item("Custom", "Keep", None, &["keep"]);

    let mut tx = pool.begin().await.expect("begin deletion fixture");
    put_types(&mut tx, OBS, &[UPDATE, RELEASE, "Channel"]).await;
    put_types(&mut tx, "Custom", &["Keep"]).await;
    PgAttributes
        .replace(
            &mut tx,
            project_owner,
            &batch([project_update.clone(), release.clone()]),
            &author,
        )
        .await
        .expect("write project attributes before deletion");
    let first = PgAttributes
        .replace(
            &mut tx,
            package_owner,
            &batch([
                update.clone(),
                binary.clone(),
                keep.clone(),
                release.clone(),
                channel.clone(),
            ]),
            &author,
        )
        .await
        .expect("write package attributes before deletion");
    tx.commit().await.expect("persist pre-deletion snapshots");

    let mut tx = pool.begin().await.expect("begin attribute deletion");
    let original = read_file(
        &mut tx,
        package_owner,
        RevisionSelector::Latest,
        MetaFileName::Attribute,
    )
    .await;
    assert!(
        PgAttributes
            .delete(&mut tx, &binary_scope, OBS, UPDATE, &author)
            .await
            .expect("delete only the selected binary instance")
    );
    assert!(
        !PgAttributes
            .delete(&mut tx, &binary_scope, OBS, UPDATE, &author)
            .await
            .expect("delete a now-absent binary instance")
    );
    assert_current(&mut tx, &binary_scope, &[]).await;
    assert_current(
        &mut tx,
        &package_scope,
        &[&update, &keep, &release, &channel],
    )
    .await;
    assert_current(&mut tx, &project_scope, &[&project_update, &release]).await;
    let after_binary = read_file(
        &mut tx,
        package_owner,
        RevisionSelector::Latest,
        MetaFileName::Attribute,
    )
    .await;
    assert_attributes(
        &decode(&after_binary),
        &[&update, &keep, &release, &channel],
    );
    assert!(
        PgAttributes
            .delete_definition(&mut tx, OBS, UPDATE, &author)
            .await
            .expect("delete definition and its remaining instances")
    );
    assert!(
        !PgAttributes
            .delete_definition(&mut tx, OBS, UPDATE, &author)
            .await
            .expect("delete a now-absent definition")
    );
    assert!(
        PgAttributes
            .by_type(&mut tx, OBS, UPDATE)
            .await
            .expect("query instances of the deleted definition")
            .is_empty()
    );
    for (owner, expected) in [
        (package_owner, vec![&keep, &release, &channel]),
        (project_owner, vec![&release]),
    ] {
        let file = read_file(
            &mut tx,
            owner,
            RevisionSelector::Latest,
            MetaFileName::Attribute,
        )
        .await;
        assert_attributes(&decode(&file), &expected);
    }
    assert!(
        PgAttributes
            .delete_namespace(&mut tx, OBS, &author)
            .await
            .expect("delete namespace and all its remaining types")
    );
    assert!(
        !PgAttributes
            .delete_namespace(&mut tx, OBS, &author)
            .await
            .expect("delete a now-absent namespace")
    );
    tx.commit()
        .await
        .expect("persist catalog and instance deletions");

    let mut tx = pool.begin().await.expect("verify catalog cascades");
    assert_current(&mut tx, &project_scope, &[]).await;
    assert_current(&mut tx, &package_scope, &[&keep]).await;
    for (owner, expected, revisions) in [
        (package_owner, &[&keep][..], 4),
        (project_owner, &[][..], 3),
    ] {
        let file = read_file(
            &mut tx,
            owner,
            RevisionSelector::Latest,
            MetaFileName::Attribute,
        )
        .await;
        assert_attributes(&decode(&file), expected);
        assert_eq!(
            PgMetaRevisions
                .history(&mut tx, owner)
                .await
                .expect("read deletion history")
                .len(),
            revisions,
            "one new revision per changed owner, none for absent rows"
        );
    }
    let namespaces = PgAttributes
        .namespaces(&mut tx)
        .await
        .expect("list surviving namespaces");
    assert_eq!(
        namespaces
            .iter()
            .map(|namespace| namespace.name.as_str())
            .collect::<Vec<_>>(),
        ["Custom"]
    );
    assert!(matches!(
        PgAttributes.definitions(&mut tx, OBS).await,
        Err(AttributeError::NotFound)
    ));
    assert!(
        PgAttributes
            .by_type(&mut tx, OBS, RELEASE)
            .await
            .expect("query removed type")
            .is_empty()
    );
    for selector in [
        RevisionSelector::Number(first.revision.rev),
        RevisionSelector::SrcMd5(&first.revision.srcmd5),
    ] {
        let history = read_file(&mut tx, package_owner, selector, MetaFileName::Attribute).await;
        assert_eq!(
            history, original,
            "deletion must not rewrite historical bytes"
        );
    }
    tx.commit().await.expect("finish deletion verification");
    db.close().await;
}

#[tokio::test]
async fn overlapping_writes_never_mix_batches_or_discard_either_metadata_file() {
    let (db, project, package) = fixture().await;
    let pool = db.db().pool();
    let owner = MetaOwner::Package(package);
    let author = author();
    let old_meta: &[u8] = b"<package><title>original</title></package>\n";
    let new_meta: &[u8] = b"<package><title>new</title></package>\n";
    let retained = item(OBS, UPDATE, Some("retained.rpm"), &["untouched"]);
    let mut tx = pool.begin().await.expect("begin competing write fixture");
    put_types(&mut tx, OBS, &[UPDATE, RELEASE]).await;
    write_meta(&mut tx, owner, old_meta, &author).await;
    tx.commit().await.expect("persist initial _meta");

    let first = batch([
        item(OBS, UPDATE, None, &["first update"]),
        item(OBS, RELEASE, None, &["first release"]),
        retained.clone(),
    ]);
    let second = batch([
        item(OBS, RELEASE, None, &["second release"]),
        item(OBS, UPDATE, None, &["second update"]),
    ]);
    let mut first_writer = pool.begin().await.expect("begin first attribute batch");
    let first_tree = PgAttributes
        .replace(&mut first_writer, owner, &first, &author)
        .await
        .expect("stage the first batch while keeping locks");
    let mut second_writer = pool.begin().await.expect("begin second attribute batch");
    let second_pid = backend_pid(&mut second_writer).await;
    let second_tree = finish_after_commit(first_writer, second_pid, async {
        let tree = PgAttributes
            .replace(&mut second_writer, owner, &second, &author)
            .await
            .expect("replace the overlap after the first batch commits");
        second_writer
            .commit()
            .await
            .expect("persist second attribute batch");
        tree
    })
    .await;

    let mut meta_writer = pool.begin().await.expect("begin interleaved _meta write");
    let new_meta_tree = write_meta(&mut meta_writer, owner, new_meta, &author).await;
    let mut last_writer = pool
        .begin()
        .await
        .expect("begin interleaved _attribute write");
    let last_pid = backend_pid(&mut last_writer).await;
    let final_update = item(OBS, UPDATE, None, &["final update"]);
    let last = batch([final_update.clone()]);
    let last_tree = finish_after_commit(meta_writer, last_pid, async {
        let tree = PgAttributes
            .replace(&mut last_writer, owner, &last, &author)
            .await
            .expect("replace an attribute after the _meta writer commits");
        last_writer
            .commit()
            .await
            .expect("persist last attribute batch");
        tree
    })
    .await;

    let mut tx = pool
        .begin()
        .await
        .expect("read interleaved committed snapshots");
    let [second_release, second_update] = second.attributes.as_slice() else {
        panic!("second batch must contain only the overlapping attributes");
    };
    for (tree, meta, expected) in [
        (
            &first_tree,
            old_meta,
            vec![&first.attributes[0], &first.attributes[1], &retained],
        ),
        (
            &second_tree,
            old_meta,
            vec![second_release, second_update, &retained],
        ),
        (
            &new_meta_tree,
            new_meta,
            vec![second_release, second_update, &retained],
        ),
        (
            &last_tree,
            new_meta,
            vec![second_release, &final_update, &retained],
        ),
    ] {
        let selector = RevisionSelector::Number(tree.revision.rev);
        let attribute = read_file(&mut tx, owner, selector, MetaFileName::Attribute).await;
        assert_attributes(&decode(&attribute), &expected);
        let file = read_file(&mut tx, owner, selector, MetaFileName::Meta).await;
        assert_eq!(file.content.as_slice(), meta, "metadata at {selector:?}");
    }
    assert_current(
        &mut tx,
        &scope(project, Some(package), None),
        &[second_release, &final_update],
    )
    .await;
    tx.commit()
        .await
        .expect("finish interleaved history verification");
    db.close().await;
}

#[tokio::test]
async fn catalog_cascades_update_archived_package_and_project_snapshots_before_restore() {
    let (db, project, package) = fixture().await;
    let pool = db.db().pool();
    let user = author();
    let project_owner = MetaOwner::Project(project);
    let package_owner = MetaOwner::Package(package);
    let removed = item(OBS, UPDATE, None, &["obsolete"]);
    let release = item(OBS, RELEASE, None, &["release"]);
    let keep = item("Custom", "Keep", None, &["first", "second"]);
    let binary = item("Custom", "Keep", Some("tool.rpm"), &["binary"]);
    let mut tx = pool.begin().await.expect("seed live owners");
    put_types(&mut tx, OBS, &[UPDATE, RELEASE]).await;
    put_types(&mut tx, "Custom", &["Keep"]).await;
    let project_tree = PgAttributes
        .replace(
            &mut tx,
            project_owner,
            &batch([release.clone(), keep.clone()]),
            &user,
        )
        .await
        .expect("project attributes");
    let package_tree = PgAttributes
        .replace(
            &mut tx,
            package_owner,
            &batch([
                removed.clone(),
                release.clone(),
                keep.clone(),
                binary.clone(),
            ]),
            &user,
        )
        .await
        .expect("package attributes");
    PgPackages
        .soft_delete(&mut tx, package)
        .await
        .expect("archive package");
    tx.commit().await.expect("commit archive");

    let mut tx = pool.begin().await.expect("remove definition");
    assert!(
        PgAttributes
            .delete_definition(&mut tx, OBS, UPDATE, &user)
            .await
            .expect("delete type")
    );
    let package_scope = scope(project, Some(package), None);
    assert_current(&mut tx, &package_scope, &[]).await;
    assert!(
        PgMetaRevisions
            .read_file(
                &mut tx,
                package_owner,
                RevisionSelector::Latest,
                MetaFileName::Attribute
            )
            .await
            .expect("archived history")
            .is_none()
    );
    tx.commit().await.expect("commit definition deletion");

    let mut tx = pool.begin().await.expect("restore package");
    PgPackages
        .undelete(&mut tx, package)
        .await
        .expect("restore original package");
    assert_current(&mut tx, &package_scope, &[&release, &keep]).await;
    let restored = read_file(
        &mut tx,
        package_owner,
        RevisionSelector::Latest,
        MetaFileName::Attribute,
    )
    .await;
    assert_attributes(&decode(&restored), &[&release, &keep, &binary]);
    PgProjects
        .soft_delete(&mut tx, project)
        .await
        .expect("archive project and package");
    tx.commit().await.expect("commit project archive");

    let mut tx = pool.begin().await.expect("remove namespace");
    assert!(
        PgAttributes
            .delete_namespace(&mut tx, OBS, &user)
            .await
            .expect("delete namespace")
    );
    assert!(
        PgAttributes
            .by_type(&mut tx, "Custom", "Keep")
            .await
            .expect("live instances")
            .is_empty()
    );
    tx.commit().await.expect("commit namespace deletion");

    let mut tx = pool.begin().await.expect("restore project");
    PgProjects
        .undelete(&mut tx, project)
        .await
        .expect("restore project and package");
    assert_current(&mut tx, &scope(project, None, None), &[&keep]).await;
    assert_current(&mut tx, &package_scope, &[&keep]).await;
    assert_current(
        &mut tx,
        &scope(project, Some(package), Some("tool.rpm")),
        &[&binary],
    )
    .await;
    for (owner, old, before, after, meta) in [
        (
            project_owner,
            project_tree,
            &[&release, &keep][..],
            &[&keep][..],
            b"<project/>".as_slice(),
        ),
        (
            package_owner,
            package_tree,
            &[&removed, &release, &keep, &binary][..],
            &[&keep, &binary][..],
            b"<package/>".as_slice(),
        ),
    ] {
        let latest = read_file(
            &mut tx,
            owner,
            RevisionSelector::Latest,
            MetaFileName::Attribute,
        )
        .await;
        assert_attributes(&decode(&latest), after);
        write_meta(&mut tx, owner, meta, &user).await;
        assert_eq!(
            read_file(
                &mut tx,
                owner,
                RevisionSelector::Latest,
                MetaFileName::Attribute
            )
            .await,
            latest
        );
        let original = read_file(
            &mut tx,
            owner,
            RevisionSelector::SrcMd5(&old.revision.srcmd5),
            MetaFileName::Attribute,
        )
        .await;
        assert_attributes(&decode(&original), before);
    }
    tx.commit().await.expect("commit restored metadata");
    db.close().await;
}

#[tokio::test]
async fn a_writer_waiting_on_deletion_cannot_reanimate_an_owner_or_leak_history_to_recreation() {
    let (db, project, package) = fixture().await;
    let pool = db.db().pool();
    let author = author();
    let project_owner = MetaOwner::Project(project);
    let package_owner = MetaOwner::Package(package);
    let mut tx = pool.begin().await.expect("begin archive fixture");
    put_types(&mut tx, OBS, &[UPDATE]).await;
    let project_tree = PgAttributes
        .replace(
            &mut tx,
            project_owner,
            &batch([item(OBS, UPDATE, None, &["old project"])]),
            &author,
        )
        .await
        .expect("snapshot the original project");
    let package_tree = PgAttributes
        .replace(
            &mut tx,
            package_owner,
            &batch([item(OBS, UPDATE, Some("archived.rpm"), &["old package"])]),
            &author,
        )
        .await
        .expect("snapshot the original package");
    tx.commit().await.expect("persist original owners");

    let mut deletion = pool.begin().await.expect("begin deleting package");
    PgPackages
        .soft_delete(&mut deletion, package)
        .await
        .expect("stage package archive");
    let mut writer = pool
        .begin()
        .await
        .expect("begin competing attribute writer");
    let writer_pid = backend_pid(&mut writer).await;
    let replacement = batch([item(OBS, UPDATE, None, &["must not be resurrected"])]);
    let result = finish_after_commit(
        deletion,
        writer_pid,
        PgAttributes.replace(&mut writer, package_owner, &replacement, &author),
    )
    .await;
    assert!(
        result.is_err(),
        "archived owner accepted an attribute write"
    );
    writer
        .rollback()
        .await
        .expect("finish rejected archive writer");

    let mut tx = pool
        .begin()
        .await
        .expect("verify archived and recreated owners");
    assert_current(
        &mut tx,
        &scope(project, Some(package), Some("archived.rpm")),
        &[],
    )
    .await;
    let found = PgAttributes
        .by_type(&mut tx, OBS, UPDATE)
        .await
        .expect("filter archived packages");
    let [live] = found.as_slice() else {
        panic!("only the live project should retain a current instance");
    };
    assert_eq!(live.scope.project_id, project);
    assert_eq!(live.scope.package_id, None);
    let recreated_package = create_package(&mut tx, project).await;
    assert_new_owner(
        &mut tx,
        MetaOwner::Package(recreated_package),
        &package_tree,
    )
    .await;
    assert_current(
        &mut tx,
        &scope(project, Some(recreated_package), Some("archived.rpm")),
        &[],
    )
    .await;

    PgProjects
        .soft_delete(&mut tx, project)
        .await
        .expect("archive original project");
    assert_current(&mut tx, &scope(project, None, None), &[]).await;
    let recreated_project = create_project(&mut tx, PROJECT).await;
    assert_new_owner(
        &mut tx,
        MetaOwner::Project(recreated_project),
        &project_tree,
    )
    .await;
    assert_current(&mut tx, &scope(recreated_project, None, None), &[]).await;
    assert!(
        PgAttributes
            .by_type(&mut tx, OBS, UPDATE)
            .await
            .expect("filter archived projects and recreated owners")
            .is_empty()
    );
    tx.commit().await.expect("persist archive and recreations");
    db.close().await;
}

#[tokio::test]
async fn database_enforces_catalog_identity_rule_ownership_and_child_positions() {
    let (db, project, _) = fixture().await;
    let pool = db.db().pool();
    let mut tx = pool.begin().await.expect("begin direct SQL fixture");
    let namespace_id =
        sqlx::query_scalar!("INSERT INTO attribute_namespaces (name) VALUES ('OBS') RETURNING id")
            .fetch_one(&mut *tx)
            .await
            .expect("seed a namespace");
    let type_id = sqlx::query_scalar!(
        "INSERT INTO attribute_types (namespace_id, name) VALUES ($1, 'UpdateProject') RETURNING id",
        namespace_id
    )
    .fetch_one(&mut *tx)
    .await
    .expect("seed a type");
    let user_id = sqlx::query_scalar!("INSERT INTO users (login) VALUES ('editor') RETURNING id")
        .fetch_one(&mut *tx)
        .await
        .expect("seed a known subject");
    let instance_id = sqlx::query_scalar!(
        "INSERT INTO attribute_instances (project_id, type_id) VALUES ($1, $2) RETURNING id",
        project,
        type_id
    )
    .fetch_one(&mut *tx)
    .await
    .expect("seed the project instance");
    for (namespace, attribute_type) in [(Some(namespace_id), None), (None, Some(type_id))] {
        sqlx::query!(
            "INSERT INTO attribute_rules (namespace_id, type_id, position, user_id)
             VALUES ($1, $2, 0, $3)",
            namespace,
            attribute_type,
            user_id
        )
        .execute(&mut *tx)
        .await
        .expect("both kinds of rule owner have their own positions");
    }
    tx.commit().await.expect("persist direct SQL fixture");

    assert_sqlstate(
        sqlx::query!("INSERT INTO attribute_namespaces (name) VALUES ('OBS')")
            .execute(pool)
            .await
            .expect_err("cannot duplicate a namespace name"),
        "23505",
    );
    assert_sqlstate(
        sqlx::query!(
            "INSERT INTO attribute_types (namespace_id, name) VALUES ($1, 'UpdateProject')",
            namespace_id
        )
        .execute(pool)
        .await
        .expect_err("cannot duplicate a type in its namespace"),
        "23505",
    );

    for (namespace, attribute_type, position, role, state) in [
        (None, None, 1_i64, None, "23514"),
        (Some(namespace_id), Some(type_id), 1, None, "23514"),
        (None, Some(type_id), 1, Some("not-a-local-role"), "23514"),
        (Some(namespace_id), None, 0, None, "23505"),
        (None, Some(type_id), 0, None, "23505"),
    ] {
        let error = sqlx::query!(
            "INSERT INTO attribute_rules (namespace_id, type_id, position, user_id, role)
             VALUES ($1, $2, $3, $4, $5)",
            namespace,
            attribute_type,
            position,
            user_id,
            role
        )
        .execute(pool)
        .await
        .expect_err("direct SQL accepted an invalid rule");
        assert_sqlstate(error, state);
    }

    sqlx::query!(
        "INSERT INTO attribute_values (instance_id, position, value)
         VALUES ($1, 0, 'repeated'), ($1, 1, 'repeated')",
        instance_id
    )
    .execute(pool)
    .await
    .expect("duplicate values at distinct positions are allowed");
    sqlx::query!(
        "INSERT INTO attribute_issues (instance_id, position, name, tracker)
         VALUES ($1, 0, '1', 'bugzilla')",
        instance_id
    )
    .execute(pool)
    .await
    .expect("seed an issue position");
    assert_sqlstate(
        sqlx::query!(
            "INSERT INTO attribute_values (instance_id, position, value) VALUES ($1, 0, 'new')",
            instance_id
        )
        .execute(pool)
        .await
        .expect_err("one value per instance position"),
        "23505",
    );
    assert_sqlstate(
        sqlx::query!(
            "INSERT INTO attribute_issues (instance_id, position, name, tracker)
             VALUES ($1, 0, '2', 'cve')",
            instance_id
        )
        .execute(pool)
        .await
        .expect_err("one issue per instance position"),
        "23505",
    );
    db.close().await;
}

fn plain_definition(namespace: &str, name: &str) -> Definition {
    Definition {
        namespace: namespace.into(),
        name: name.into(),
        description: None,
        count: None,
        allowed: None,
        defaults: None,
        issue_list: false,
        modifiable_by: vec![],
    }
}

fn item(namespace: &str, name: &str, binary: Option<&str>, values: &[&str]) -> Attribute {
    Attribute {
        namespace: namespace.into(),
        name: name.into(),
        binary: binary.map(str::to_owned),
        values: values.iter().map(|value| (*value).into()).collect(),
        issues: vec![],
    }
}

fn batch(items: impl IntoIterator<Item = Attribute>) -> Attributes {
    Attributes {
        attributes: items.into_iter().collect(),
    }
}

fn scope(project_id: i64, package_id: Option<i64>, binary: Option<&str>) -> Scope {
    Scope {
        project_id,
        package_id,
        binary: binary.map(str::to_owned),
    }
}

fn author() -> Login {
    "editor".parse().expect("valid revision author")
}

async fn fixture() -> (TestDb, i64, i64) {
    let db = TestDb::start().await;
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin attribute fixture");
    sqlx::query!(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)"
    )
    .execute(&mut *tx)
    .await
    .expect("seed default shards");
    let project = create_project(&mut tx, PROJECT).await;
    let package = create_package(&mut tx, project).await;
    tx.commit().await.expect("persist attribute fixture");
    (db, project, package)
}

async fn create_project(tx: &mut PgTransaction<'_>, name: &str) -> i64 {
    PgProjects
        .create(tx, &name.parse().expect("valid project name"))
        .await
        .expect("create project")
        .id
}

async fn create_package(tx: &mut PgTransaction<'_>, project: i64) -> i64 {
    PgPackages
        .create(tx, project, &PACKAGE.parse().expect("valid package name"))
        .await
        .expect("create package")
        .id
}

async fn put_types(tx: &mut PgTransaction<'_>, namespace: &str, names: &[&str]) {
    PgAttributes
        .put_namespace(
            tx,
            &Namespace {
                name: namespace.into(),
                modifiable_by: vec![],
            },
        )
        .await
        .expect("create a namespace");
    for &name in names {
        PgAttributes
            .put_definition(tx, &plain_definition(namespace, name))
            .await
            .expect("create a definition");
    }
}

fn assert_attributes(actual: &Attributes, expected: &[&Attribute]) {
    assert_eq!(actual.attributes.len(), expected.len(), "{actual:?}");
    for &attribute in expected {
        assert!(
            actual.attributes.contains(attribute),
            "missing {attribute:?} in {actual:?}"
        );
    }
}

async fn assert_current(tx: &mut PgTransaction<'_>, scope: &Scope, expected: &[&Attribute]) {
    let actual = PgAttributes
        .list(tx, scope)
        .await
        .expect("read current attributes");
    assert_attributes(&actual, expected);
}

async fn write_meta(
    tx: &mut PgTransaction<'_>,
    owner: MetaOwner,
    content: &[u8],
    author: &Login,
) -> MetaTree {
    PgMetaRevisions
        .commit(
            tx,
            owner,
            NewMetaRevision {
                meta: content,
                user_login: author,
                comment: None,
                request_id: None,
            },
        )
        .await
        .expect("write _meta revision")
}

async fn read_file(
    conn: &mut PgConnection,
    owner: MetaOwner,
    selector: RevisionSelector<'_>,
    name: MetaFileName,
) -> MetaFile {
    PgMetaRevisions
        .read_file(conn, owner, selector, name)
        .await
        .expect("read selected metadata file")
        .expect("selected metadata file exists")
}

fn decode(file: &MetaFile) -> Attributes {
    obsr_model::xml::from_str(std::str::from_utf8(&file.content).expect("stored UTF-8 XML"))
        .expect("decode _attribute snapshot")
}

async fn assert_new_owner(tx: &mut PgTransaction<'_>, owner: MetaOwner, old: &MetaTree) {
    assert!(
        PgMetaRevisions
            .history(tx, owner)
            .await
            .expect("read recreated owner's history")
            .is_empty()
    );
    assert!(
        PgMetaRevisions
            .read_file(
                tx,
                owner,
                RevisionSelector::SrcMd5(&old.revision.srcmd5),
                MetaFileName::Attribute,
            )
            .await
            .expect("look for previous owner's attribute snapshot")
            .is_none()
    );
}

async fn backend_pid(tx: &mut PgTransaction<'_>) -> i32 {
    sqlx::query_scalar!(r#"SELECT pg_backend_pid() AS "pid!""#)
        .fetch_one(&mut **tx)
        .await
        .expect("read transaction backend ID")
}

async fn finish_after_commit<T>(
    mut blocker: PgTransaction<'_>,
    waiter_pid: i32,
    operation: impl Future<Output = T>,
) -> T {
    timeout(Duration::from_secs(5), async {
        let blocker_pid = backend_pid(&mut blocker).await;
        let mut operation = pin!(operation);
        tokio::select! {
            _ = &mut operation => panic!("writer {waiter_pid} completed before {blocker_pid} committed"),
            () = async {
                while !sqlx::query_scalar!(
                    r#"SELECT $1 = ANY(pg_blocking_pids($2)) AS "blocked!""#,
                    blocker_pid,
                    waiter_pid
                )
                .fetch_one(&mut *blocker)
                .await
                .expect("observe the PostgreSQL lock wait")
                {}
            } => {}
        }
        blocker.commit().await.expect("commit blocking transaction");
        operation.await
    })
    .await
    .expect("writer must block and then resume when the blocker commits")
}

fn assert_sqlstate(error: sqlx::Error, expected: &str) {
    assert_eq!(
        error
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref(),
        Some(expected),
        "{error}"
    );
}
