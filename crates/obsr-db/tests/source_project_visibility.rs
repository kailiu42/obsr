#![cfg(feature = "testing")]

use obsr_db::source::Visibility;
use obsr_db::source::meta::{
    FlagSpec, GroupSpec, PackageMetaChildren, PersonSpec, ProjectMetaChildren, RepositorySpec,
};
use obsr_db::source::packages::{PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::projects::{
    PageLimit, PgProjects, Project, ProjectListQuery, ProjectMetaSpec, ProjectRepository,
    ProjectViewer,
};
use obsr_db::testing::TestDb;
use obsr_model::types::{FlagKind, FlagState, LocalRole};
use sqlx::PgTransaction;

async fn seed_user(tx: &mut PgTransaction<'_>, login: &str) -> i64 {
    sqlx::query_scalar("INSERT INTO users (login) VALUES ($1) RETURNING id")
        .bind(login)
        .fetch_one(&mut **tx)
        .await
        .expect("seed user")
}

async fn seed_member(tx: &mut PgTransaction<'_>, login: &str, title: &str) -> i64 {
    let user_id = seed_user(tx, login).await;
    sqlx::query(
        "WITH new_group AS (INSERT INTO groups (title) VALUES ($1) RETURNING id)
         INSERT INTO group_members (user_id, group_id) SELECT $2, id FROM new_group",
    )
    .bind(title)
    .bind(user_id)
    .execute(&mut **tx)
    .await
    .expect("seed group and membership");
    user_id
}

fn access(state: FlagState) -> FlagSpec {
    FlagSpec {
        kind: FlagKind::Access,
        state,
        repository: None,
        arch: None,
    }
}

fn person(login: &str, role: LocalRole) -> PersonSpec {
    PersonSpec {
        login: login.parse().expect("valid login"),
        role,
    }
}

fn reader_group(title: &str) -> GroupSpec {
    GroupSpec {
        title: title.parse().expect("valid group title"),
        role: LocalRole::Reader,
    }
}

async fn create_project(
    tx: &mut PgTransaction<'_>,
    name: &str,
    children: ProjectMetaChildren,
) -> i64 {
    let project = PgProjects
        .create(tx, &name.parse().expect("valid project name"))
        .await
        .unwrap_or_else(|error| panic!("create project {name}: {error}"));
    let spec = ProjectMetaSpec {
        children,
        ..ProjectMetaSpec::default()
    };
    PgProjects
        .replace_meta(tx, project.id, &spec)
        .await
        .unwrap_or_else(|error| panic!("replace metadata for project {name}: {error}"));
    project.id
}

async fn add_package(tx: &mut PgTransaction<'_>, project_id: i64, children: PackageMetaChildren) {
    let name = "sample".parse().expect("valid package name");
    let package = PgPackages
        .create(tx, project_id, &name)
        .await
        .expect("create package");
    let spec = PackageMetaSpec {
        children,
        ..PackageMetaSpec::default()
    };
    PgPackages
        .replace_meta(tx, package.id, &spec)
        .await
        .expect("replace package metadata");
}

fn project_names(projects: &[Project]) -> Vec<&str> {
    projects
        .iter()
        .map(|project| project.name.as_str())
        .collect()
}

async fn assert_visible_pages(
    tx: &mut PgTransaction<'_>,
    viewer: ProjectViewer,
    names: &[&str],
    case: &str,
) {
    for limit in [2, PageLimit::MAX] {
        let mut remaining = names;
        let mut after = None;
        loop {
            let page = PgProjects
                .list_visible_page(
                    tx,
                    viewer,
                    &ProjectListQuery {
                        search: None,
                        exclude_pattern: None,
                        after: after.as_ref(),
                        limit: PageLimit::new(limit).expect("valid fixture page limit"),
                    },
                )
                .await
                .unwrap_or_else(|error| {
                    panic!("list {case}, limit {limit}, after {after:?}: {error}")
                });
            let (expected, rest) = remaining.split_at(remaining.len().min(usize::from(limit)));
            let actual = page.items.iter().map(|project| project.name.as_str());
            assert!(
                actual.clone().eq(expected.iter().copied()),
                "{case}, limit {limit}, after {after:?}: expected {expected:?}, got {:?}",
                actual.collect::<Vec<_>>(),
            );
            let expected_after = if rest.is_empty() {
                None
            } else {
                expected.last().copied()
            };
            assert_eq!(
                page.next_after.as_ref().map(|name| name.as_str()),
                expected_after,
                "{case}, limit {limit}, after {after:?}: continuation cursor",
            );
            let Some(next_after) = page.next_after else {
                break;
            };
            after = Some(next_after);
            remaining = rest;
        }
    }
}

#[tokio::test]
async fn project_listing_applies_only_live_project_access_and_local_roles() {
    const PUBLIC: &[&str] = &["PackageFlag", "Parent:Public", "Unflagged", "enabled"];
    const WITH_PARENT: &[&str] = &[
        "PackageFlag",
        "Parent",
        "Parent:Public",
        "Unflagged",
        "enabled",
    ];

    let db = TestDb::start().await;
    let mut tx = db.db().pool().begin().await.expect("begin fixture");
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(&mut *tx)
    .await
    .expect("seed default shards");

    let user = |user_id| ProjectViewer::User { user_id };
    let no_role = seed_user(&mut tx, "no_role").await;
    let package_only = seed_user(&mut tx, "package_only").await;
    let parent_only = seed_user(&mut tx, "parent_only").await;
    let project_member = seed_member(&mut tx, "project_member", "project_team").await;
    let package_member = seed_member(&mut tx, "package_member", "package_team").await;
    let roles = [
        LocalRole::Maintainer,
        LocalRole::Bugowner,
        LocalRole::Reviewer,
        LocalRole::Downloader,
        LocalRole::Reader,
    ];
    let mut people = Vec::with_capacity(roles.len() + 1);
    let mut direct_cases = Vec::with_capacity(roles.len());
    for role in roles {
        let login = role.as_str();
        let user_id = seed_user(&mut tx, login).await;
        people.push(person(login, role));
        direct_cases.push((login, user(user_id), WITH_PARENT));
    }
    people.push(person("parent_only", LocalRole::Maintainer));

    create_project(&mut tx, "Unflagged", ProjectMetaChildren::default()).await;
    let parent = create_project(
        &mut tx,
        "Parent",
        ProjectMetaChildren {
            flags: vec![access(FlagState::Disable)],
            people,
            groups: vec![reader_group("project_team")],
            ..ProjectMetaChildren::default()
        },
    )
    .await;
    create_project(&mut tx, "Parent:Public", ProjectMetaChildren::default()).await;
    let hidden = ProjectMetaChildren {
        flags: vec![access(FlagState::Disable)],
        ..ProjectMetaChildren::default()
    };
    create_project(&mut tx, "Parent:Hidden", hidden.clone()).await;
    let roleless = create_project(&mut tx, "Roleless", hidden).await;
    add_package(
        &mut tx,
        parent,
        PackageMetaChildren {
            people: vec![person("package_only", LocalRole::Maintainer)],
            groups: vec![reader_group("package_team")],
            ..PackageMetaChildren::default()
        },
    )
    .await;
    let flagged = create_project(&mut tx, "PackageFlag", ProjectMetaChildren::default()).await;
    add_package(
        &mut tx,
        flagged,
        PackageMetaChildren {
            flags: vec![access(FlagState::Disable)],
            ..PackageMetaChildren::default()
        },
    )
    .await;
    create_project(
        &mut tx,
        "enabled",
        ProjectMetaChildren {
            flags: vec![access(FlagState::Enable)],
            ..ProjectMetaChildren::default()
        },
    )
    .await;

    let repository = RepositorySpec {
        name: "standard".parse().expect("valid repository name"),
        rebuild: None,
        block: None,
        linked_build: None,
        paths: Vec::new(),
        architectures: Vec::new(),
    };
    create_project(
        &mut tx,
        "RepoScope",
        ProjectMetaChildren {
            flags: vec![FlagSpec {
                repository: Some(repository.name.clone()),
                ..access(FlagState::Disable)
            }],
            repositories: vec![repository],
            ..ProjectMetaChildren::default()
        },
    )
    .await;
    create_project(
        &mut tx,
        "ArchScope",
        ProjectMetaChildren {
            flags: vec![FlagSpec {
                arch: Some("x86_64".parse().expect("valid architecture")),
                ..access(FlagState::Disable)
            }],
            ..ProjectMetaChildren::default()
        },
    )
    .await;

    let open = create_project(&mut tx, "DeletedOpen", ProjectMetaChildren::default()).await;
    let deleted_hidden = create_project(
        &mut tx,
        "DeletedHidden",
        ProjectMetaChildren {
            flags: vec![access(FlagState::Disable)],
            people: vec![person("reader", LocalRole::Reader)],
            ..ProjectMetaChildren::default()
        },
    )
    .await;
    PgProjects
        .soft_delete(&mut tx, open)
        .await
        .expect("delete open project");
    PgProjects
        .soft_delete(&mut tx, deleted_hidden)
        .await
        .expect("delete hidden project with an authorized reader");

    let cases = [
        ("anonymous", ProjectViewer::Anonymous, PUBLIC),
        ("user without a role", user(no_role), PUBLIC),
        ("nonexistent user", user(i64::MAX), PUBLIC),
        ("project group member", user(project_member), WITH_PARENT),
        ("package-only user", user(package_only), PUBLIC),
        ("package-only group member", user(package_member), PUBLIC),
        ("parent-only user", user(parent_only), WITH_PARENT),
    ];
    for (case, viewer, expected) in cases.into_iter().chain(direct_cases) {
        let visible = PgProjects
            .list_visible(&mut tx, viewer)
            .await
            .unwrap_or_else(|error| panic!("list projects for {case}: {error}"));
        let names = project_names(&visible);
        assert_eq!(names.as_slice(), expected, "{case}");
        assert_visible_pages(&mut tx, viewer, &names, case).await;
    }
    let admin = PgProjects
        .list_visible(&mut tx, ProjectViewer::Admin)
        .await
        .expect("list projects for admin");
    let live = PgProjects
        .list(&mut tx, Visibility::Live)
        .await
        .expect("list all live projects");
    assert_eq!(admin, live);
    let admin_names = project_names(&admin);
    assert_eq!(
        admin_names,
        [
            "ArchScope",
            "PackageFlag",
            "Parent",
            "Parent:Hidden",
            "Parent:Public",
            "RepoScope",
            "Roleless",
            "Unflagged",
            "enabled",
        ],
    );
    assert_visible_pages(&mut tx, ProjectViewer::Admin, &admin_names, "admin").await;

    let search = ProjectListQuery {
        search: Some("parent"),
        exclude_pattern: None,
        after: None,
        limit: PageLimit::new(2).expect("valid search page limit"),
    };
    for (case, viewer, expected) in [
        (
            "project group member",
            user(project_member),
            ["Parent", "Parent:Public"].as_slice(),
        ),
        (
            "anonymous",
            ProjectViewer::Anonymous,
            ["Parent:Public"].as_slice(),
        ),
    ] {
        let page = PgProjects
            .list_visible_page(&mut tx, viewer, &search)
            .await
            .unwrap_or_else(|error| panic!("search for parent projects as {case}: {error}"));
        let actual = page.items.iter().map(|project| project.name.as_str());
        assert!(
            actual.clone().eq(expected.iter().copied()),
            "{case}: expected search results {expected:?}, got {:?}",
            actual.collect::<Vec<_>>(),
        );
        assert_eq!(page.next_after, None, "{case}: search continuation cursor");
    }

    PgProjects
        .replace_meta(&mut tx, roleless, &ProjectMetaSpec::default())
        .await
        .expect("remove the roleless project's access flag");
    let visible = PgProjects
        .list_visible(&mut tx, ProjectViewer::Anonymous)
        .await
        .expect("list projects immediately after flag removal");
    let names = project_names(&visible);
    assert_eq!(
        names,
        [
            "PackageFlag",
            "Parent:Public",
            "Roleless",
            "Unflagged",
            "enabled"
        ],
    );
    assert_visible_pages(
        &mut tx,
        ProjectViewer::Anonymous,
        &names,
        "anonymous after flag removal",
    )
    .await;

    let has_index: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind("flags_hidden_project_idx")
        .fetch_one(&mut *tx)
        .await
        .expect("look up the hidden-project index");
    assert!(has_index, "expected the hidden-project partial index");
    tx.rollback().await.expect("roll back visibility fixture");
}
