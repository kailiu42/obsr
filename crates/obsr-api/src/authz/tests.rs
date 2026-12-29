use std::{fmt::Debug, mem, slice, sync::Arc};

use obsr_db::source::meta::{FlagSpec, GroupSpec, PersonSpec};
use obsr_model::{
    types::{Arch, FlagKind, FlagState, GlobalRole, LocalRole, PackageName, ProjectName, RepoName},
    xml::attribute::{Attribute, Attributes, Definition, Namespace, Rule},
};

use super::{
    AttributeContainer, Denial, Subject,
    facts::{PackageFacts, ProjectFacts, SubjectFacts},
    policy::{self, LockMode, PackageScope, ProjectScope},
    protection::{self, ExistingPackage},
};

use FlagKind::{Access, BinaryDownload, Build, Lock, SourceAccess};
use FlagState::{Disable, Enable};
use LocalRole::{Bugowner, Downloader, Maintainer, Reader, Reviewer};

fn alice() -> Subject {
    subject_with_roles(Vec::new())
}

fn global(role: GlobalRole) -> Subject {
    subject_with_roles(vec![role])
}

fn subject_with_roles(global_roles: Vec<GlobalRole>) -> Subject {
    let mut subject = Subject::public();
    subject.facts = Some(Arc::new(SubjectFacts {
        user_id: 10,
        login: "alice".parse().expect("valid login"),
        global_roles,
        groups: vec!["team".parse().expect("valid group")],
        suspended: false,
    }));
    subject
}

fn project(name: &str) -> ProjectFacts {
    ProjectFacts {
        id: 42,
        name: name.parse().expect("valid fixture project name"),
        flags: vec![],
        people: vec![],
        groups: vec![],
    }
}

fn package(name: &str) -> PackageFacts {
    PackageFacts {
        id: 78,
        name: name.parse().expect("valid fixture package name"),
        flags: vec![],
        people: vec![],
        groups: vec![],
    }
}

fn person(role: LocalRole) -> PersonSpec {
    PersonSpec {
        login: "alice".parse().expect("valid login"),
        role,
    }
}

fn group(role: LocalRole) -> GroupSpec {
    GroupSpec {
        title: "team".parse().expect("valid group"),
        role,
    }
}

fn rule(kind: FlagKind, state: FlagState) -> FlagSpec {
    scoped_rule(kind, state, None, None)
}

fn scoped_rule(
    kind: FlagKind,
    state: FlagState,
    repo: Option<&str>,
    arch: Option<&str>,
) -> FlagSpec {
    FlagSpec {
        kind,
        state,
        repository: repo.map(|r| r.parse().expect("valid fixture repository")),
        arch: arch.map(|a| a.parse().expect("valid fixture architecture")),
    }
}

fn denied(result: Result<impl Debug, Denial>, expected: Denial, case: &str) {
    match result {
        Err(actual) => assert_eq!(
            mem::discriminant(&actual),
            mem::discriminant(&expected),
            "{case}: expected {expected:?}, got {actual:?}",
        ),
        Ok(proof) => panic!("{case}: expected {expected:?}, got {proof:?}"),
    }
}

fn attribute_definition(name: &str, modifiable_by: Vec<Rule>) -> Definition {
    Definition {
        namespace: "Test".into(),
        name: name.into(),
        description: None,
        defaults: None,
        allowed: None,
        count: None,
        issue_list: false,
        modifiable_by,
    }
}

fn attribute_item(definition: &Definition) -> Attribute {
    Attribute {
        namespace: definition.namespace.clone(),
        name: definition.name.clone(),
        binary: None,
        values: vec![],
        issues: vec![],
    }
}

#[test]
fn attribute_rules_distinguish_replacement_from_deletion_and_fallback() {
    let user = alice();
    let mut owner = project("A:B");
    owner.groups.push(group(Reviewer));
    let mut ancestor = project("A");
    ancestor.people.push(person(Maintainer));
    let container = AttributeContainer::Package(PackageScope::new(
        &user,
        vec![owner, ancestor],
        package("target"),
    ));
    let restricted = attribute_definition(
        "Restricted",
        vec![Rule {
            user: Some("bob".parse().expect("valid login")),
            group: None,
            role: Some(Reviewer),
        }],
    );
    let inherited_role = attribute_definition(
        "InheritedRole",
        vec![Rule {
            user: None,
            group: None,
            role: Some(Maintainer),
        }],
    );
    let fallback = attribute_definition("Fallback", vec![]);
    let lookup = |_: &str, name: &str| {
        [&restricted, &inherited_role, &fallback]
            .into_iter()
            .find(|def| def.name == name)
    };

    let mut batch = Attributes {
        attributes: vec![attribute_item(&restricted), attribute_item(&fallback)],
    };
    assert!(
        container.replace_attributes(&batch, lookup).is_ok(),
        "replacement accepts the owning project group role; an empty rule list inherits permission"
    );
    assert_eq!(
        container.delete_attribute(None, &restricted).unwrap_err(),
        Denial::ChangeAttribute("alice".parse().expect("valid login")),
        "deletion also requires the rule's named user"
    );
    assert!(
        container.delete_attribute(None, &fallback).is_ok(),
        "deletion without rules also inherits the container permission"
    );

    batch.attributes.push(attribute_item(&inherited_role));
    assert_eq!(
        container.replace_attributes(&batch, lookup).unwrap_err(),
        Denial::CreateAttribute,
        "an ancestor's role is not an exact local role and invalidates the entire batch"
    );
}

#[test]
fn attribute_type_management_uses_only_stored_user_and_group_grants() {
    let user = alice();
    let login = "alice".parse().expect("valid login");
    let other: obsr_model::types::Login = "bob".parse().expect("valid login");
    let mut namespace = Namespace {
        name: "Test".into(),
        modifiable_by: vec![],
    };
    let mut old = attribute_definition(
        "Existing",
        vec![Rule {
            user: None,
            group: None,
            role: Some(Maintainer),
        }],
    );

    assert!(!user.can_manage_attribute_type(&login, &namespace, None));
    assert!(!user.can_manage_attribute_type(&login, &namespace, Some(&old)));
    old.modifiable_by[0].user = Some(login.clone());
    assert!(user.can_manage_attribute_type(&login, &namespace, Some(&old)));
    namespace.modifiable_by.push(Rule {
        user: Some(other.clone()),
        group: Some("team".parse().expect("valid group")),
        role: None,
    });
    assert!(user.can_manage_attribute_type(&login, &namespace, None));
    assert!(!user.can_manage_attribute_type(&other, &namespace, None));
}

#[test]
fn local_roles_are_scoped_and_inherited_only_downwards() {
    enum AssignedAt {
        Package,
        Project,
        Ancestor,
        Group,
        ChildOrSibling,
        OtherPackage,
    }
    use AssignedAt::{Ancestor, ChildOrSibling, Group, OtherPackage, Package, Project};

    // Expected: modify project, modify package, create package, read sources, download binaries.
    let cases = [
        (
            "A1",
            Package,
            Maintainer,
            [false, true, false, false, false],
        ),
        (
            "A2/A8",
            Project,
            Maintainer,
            [true, true, true, false, false],
        ),
        ("A3", Ancestor, Maintainer, [true, true, true, false, false]),
        ("A4", Group, Maintainer, [true, true, true, false, false]),
        ("A5/bugowner", Project, Bugowner, [false; 5]),
        ("A5/reviewer", Project, Reviewer, [false; 5]),
        (
            "A6/project",
            Project,
            Reader,
            [false, false, false, true, false],
        ),
        (
            "A6/ancestor",
            Ancestor,
            Reader,
            [false, false, false, true, false],
        ),
        (
            "A7",
            Project,
            Downloader,
            [false, false, false, false, true],
        ),
        ("A9", ChildOrSibling, Maintainer, [false; 5]),
        ("A10", OtherPackage, Maintainer, [false; 5]),
    ];
    let user = alice();
    let new = "new".parse().expect("valid package name");
    for (case, site, role, expected) in cases {
        let mut leaf = project("A:B:C");
        leaf.flags = vec![rule(SourceAccess, Disable), rule(BinaryDownload, Disable)];
        let mut root = project("A");
        root.id = 41;
        let mut pkg = package("target");
        match site {
            Package => pkg.people.push(person(role)),
            Project => leaf.people.push(person(role)),
            Ancestor => root.people.push(person(role)),
            Group => leaf.groups.push(group(role)),
            ChildOrSibling => {
                for name in ["A:B:C:child", "A:B:sibling"] {
                    let mut other = project(name);
                    other.people.push(person(role));
                    assert!(
                        ProjectScope::new(&user, vec![other])
                            .modify(LockMode::Enforce)
                            .is_ok(),
                        "{case}: the unrelated grant is itself effective"
                    );
                }
            }
            OtherPackage => {
                let mut other = package("other");
                other.people.push(person(role));
                assert!(
                    PackageScope::new(&user, vec![leaf.clone()], other)
                        .modify(LockMode::Enforce)
                        .is_ok(),
                    "{case}: the unrelated grant is itself effective"
                );
            }
        }
        let chain = vec![leaf, root];
        let project_scope = ProjectScope::new(&user, chain.clone());
        let package_scope = PackageScope::new(&user, chain, pkg);
        assert_eq!(
            [
                project_scope.modify(LockMode::Enforce).is_ok(),
                package_scope.modify(LockMode::Enforce).is_ok(),
                project_scope.create_package(&new).is_ok(),
                package_scope.source_access().is_ok(),
                project_scope.download_binaries(None, None).is_ok(),
            ],
            expected,
            "{case}",
        );
    }
}

#[test]
fn home_permissions_require_an_exact_owner() {
    let user = alice();
    for (case, name, allowed) in [
        ("B1", "home:alice", true),
        ("B2", "home:alice:x:y", true),
        ("B3", "home:alice2", false),
    ] {
        let mut prj = project(name);
        prj.flags = vec![rule(SourceAccess, Disable), rule(BinaryDownload, Disable)];
        let project_scope = ProjectScope::new(&user, vec![prj.clone()]);
        let package_scope = PackageScope::new(&user, vec![prj], package("pkg"));
        assert_eq!(
            [
                project_scope.modify(LockMode::Enforce).is_ok(),
                package_scope.modify(LockMode::Enforce).is_ok(),
                package_scope.source_access().is_ok(),
                project_scope.download_binaries(None, None).is_ok(),
            ],
            [allowed; 4],
            "{case}",
        );
    }
}

#[test]
fn create_project_uses_special_home_rule_then_existing_ancestors() {
    let user = alice();
    let admin = global(GlobalRole::Admin);
    let own_home = project("home:alice");
    let mut root = project("A");
    root.people.push(person(Maintainer));
    let ancestors = [project("A:B"), root];
    let cases: [(_, _, _, _, &[_], _); 10] = [
        ("B4/enabled", &user, "home:alice", true, &[], true),
        ("B4/disabled", &user, "home:alice", false, &[], false),
        ("B4/new subtree", &user, "home:alice:q", true, &[], true),
        (
            "B5",
            &user,
            "home:alice:foo",
            false,
            slice::from_ref(&own_home),
            true,
        ),
        ("B6", &user, "home:bob", true, &[], false),
        ("A3", &user, "A:B:C", false, &ancestors[1..], true),
        ("I1/admin", &admin, "New", false, &[], true),
        ("I1/user", &user, "New", false, &[], false),
        (
            "I1/nearest not enough",
            &user,
            "A:B:C",
            false,
            &ancestors[..1],
            false,
        ),
        (
            "I1/nearest inherits",
            &user,
            "A:B:C",
            false,
            &ancestors,
            true,
        ),
    ];
    for (case, subject, name, allow_home, ancestors, allowed) in cases {
        let name: ProjectName = name.parse().expect("valid fixture project name");
        let decision =
            policy::create_project_with_home_setting(subject, &name, ancestors, allow_home);
        if allowed {
            assert_eq!(decision.expect(case).target().name, name, "{case}");
        } else {
            denied(decision, Denial::Forbidden, case);
        }
    }
}

#[test]
fn visibility_requires_a_relationship_on_the_target_project() {
    let user = alice();
    let admin = global(GlobalRole::Admin);
    let staff = global(GlobalRole::Staff);
    let moderator = global(GlobalRole::Moderator);
    let anonymous = Subject::public();
    let mut hidden = project("A:B");
    hidden.flags = vec![rule(Access, Disable)];
    let mut parent = project("A");
    parent.flags = hidden.flags.clone();
    parent.people.push(person(Maintainer));
    let mut direct = hidden.clone();
    direct.people.push(person(Reviewer));
    let mut indirect = hidden.clone();
    indirect.groups.push(group(Bugowner));
    let mut home = project("home:alice:s");
    home.flags = hidden.flags.clone();
    let mut repo_only = project("A:B");
    repo_only.flags = vec![scoped_rule(Access, Disable, Some("repo"), Some("x86_64"))];
    let public = project("A:B");
    let mut pkg = package("pkg");
    pkg.people.push(person(Maintainer));
    pkg.flags.push(rule(Access, Disable));

    for (case, subject, target, allowed) in [
        ("B7", &user, &home, false),
        ("C1/C4", &user, &hidden, false),
        ("C2", &user, &direct, true),
        ("C3", &user, &indirect, true),
        ("C5/parent is visible", &user, &parent, true),
        ("C6/C8", &user, &public, true),
        ("C7", &user, &repo_only, false),
        ("C9/admin", &admin, &hidden, true),
        ("C9/staff", &staff, &hidden, false),
        ("C9/moderator", &moderator, &hidden, false),
        ("C10", &anonymous, &hidden, false),
    ] {
        assert_eq!(policy::visible(subject, target), allowed, "{case}");
    }
    let public_package = PackageScope::new(&anonymous, vec![public, parent], pkg);
    assert!(
        public_package.source_access().is_ok(),
        "C8: package access flag does not restrict reads"
    );
}

#[test]
fn source_access_is_restricted_by_either_general_rule() {
    let user = alice();
    let admin = global(GlobalRole::Admin);
    let anonymous = Subject::public();
    let disable = [rule(SourceAccess, Disable)];
    let enable = [rule(SourceAccess, Enable)];
    let scoped = [scoped_rule(
        SourceAccess,
        Disable,
        Some("repo"),
        Some("x86_64"),
    )];
    let cases: [(_, _, &[_], &[_], _, _); 8] = [
        ("D1", &user, &disable, &[], false, false),
        ("D2", &user, &[], &disable, false, false),
        ("D3", &user, &disable, &enable, false, false),
        ("D4", &user, &disable, &[], true, true),
        ("D5/project", &user, &scoped, &[], false, true),
        ("D5/package", &user, &[], &scoped, false, true),
        ("D6/admin", &admin, &disable, &[], false, true),
        ("D6/anonymous", &anonymous, &[], &disable, false, false),
    ];
    for (case, subject, project_flags, package_flags, ancestor_reader, allowed) in cases {
        let mut prj = project("A:B:C");
        prj.flags = project_flags.to_vec();
        let mut ancestor = project("A");
        if ancestor_reader {
            ancestor.people.push(person(Reader));
        }
        let mut pkg = package("pkg");
        pkg.flags = package_flags.to_vec();
        let decision = PackageScope::new(subject, vec![prj, ancestor], pkg).source_access();
        if allowed {
            assert!(decision.is_ok(), "{case}: {decision:?}");
        } else {
            denied(decision, Denial::SourceAccess, case);
        }
    }
}

#[test]
fn locks_cover_writes_but_not_reads() {
    let user = alice();
    let admin = global(GlobalRole::Admin);
    let lock = [rule(Lock, Enable)];
    let unlock = [rule(Lock, Disable)];
    let scoped_lock = [scoped_rule(Lock, Enable, None, Some("x86_64"))];
    let cases: [(_, _, &[_], &[_], _, _); 5] = [
        ("E1/E2/E5/E6", &user, &lock, &[], true, true),
        ("E1/admin", &admin, &lock, &[], true, true),
        ("E3", &user, &lock, &unlock, true, true),
        ("E4", &user, &scoped_lock, &[], true, true),
        ("package only", &admin, &[], &lock, false, true),
    ];
    let new = "new".parse().expect("valid package name");
    for (case, subject, project_flags, package_flags, project_locked, package_locked) in cases {
        let mut prj = project("A");
        prj.people.push(person(Maintainer));
        prj.flags = project_flags.to_vec();
        let mut pkg = package("pkg");
        pkg.flags = package_flags.to_vec();
        let project_scope = ProjectScope::new(subject, vec![prj.clone()]);
        let package_scope = PackageScope::new(subject, vec![prj], pkg);
        let modify_project = project_scope.modify(LockMode::Enforce);
        let create_package = project_scope.create_package(&new);
        if project_locked {
            denied(modify_project, Denial::Locked, case);
            denied(create_package, Denial::Locked, case);
        } else {
            assert!(modify_project.is_ok() && create_package.is_ok(), "{case}");
        }
        if package_locked {
            denied(
                package_scope.modify(LockMode::Enforce),
                Denial::Locked,
                case,
            );
        }
        assert!(project_scope.modify(LockMode::Ignore).is_ok(), "{case}");
        assert!(package_scope.modify(LockMode::Ignore).is_ok(), "{case}");
        assert!(package_scope.source_access().is_ok(), "{case}");
        assert!(
            project_scope.download_binaries(None, None).is_ok(),
            "{case}"
        );
    }
}

#[test]
fn flags_apply_defaults_specificity_and_package_precedence() {
    let user = alice();
    let scope = PackageScope::new(&user, vec![project("A")], package("pkg"));
    for (kind, expected) in [
        (Access, Enable),
        (BinaryDownload, Enable),
        (Build, Enable),
        (FlagKind::Debuginfo, Disable),
        (Lock, Disable),
        (FlagKind::Publish, Enable),
        (SourceAccess, Enable),
        (FlagKind::UseForBuild, Enable),
        (FlagKind::Check, Enable),
    ] {
        assert_eq!(scope.flag(kind, None, None), expected, "F1/{kind}");
    }

    let repo: RepoName = "repo".parse().expect("valid repository");
    let arch: Arch = "x86_64".parse().expect("valid architecture");
    let rules = [
        scoped_rule(Build, Disable, Some("repo"), Some("x86_64")),
        scoped_rule(Build, Enable, Some("repo"), None),
        scoped_rule(Build, Disable, None, Some("x86_64")),
        rule(Build, Enable),
        scoped_rule(Build, Disable, Some("other"), Some("x86_64")),
    ];
    for (skip, expected) in [(0, Disable), (1, Enable), (2, Disable), (3, Enable)] {
        let mut prj = project("A");
        prj.flags = rules[skip..].iter().rev().cloned().collect();
        let scope = ProjectScope::new(&user, vec![prj]);
        assert_eq!(
            scope.flag(Build, Some(&repo), Some(&arch)),
            expected,
            "F2/{skip}"
        );
    }

    let mut prj = project("A");
    prj.flags = vec![scoped_rule(Build, Enable, Some("repo"), Some("x86_64"))];
    let mut pkg = package("pkg");
    pkg.flags = vec![rule(Build, Disable)];
    let scope = PackageScope::new(&user, vec![prj], pkg);
    assert_eq!(scope.flag(Build, Some(&repo), Some(&arch)), Disable, "F3");
}

#[test]
fn binary_download_requires_only_the_applicable_project_permission() {
    let user = alice();
    let admin = global(GlobalRole::Admin);
    let anonymous = Subject::public();
    let repo: RepoName = "repo".parse().expect("valid repository");
    let arch: Arch = "x86_64".parse().expect("valid architecture");
    for (case, subject, name, local, package_state, allowed) in [
        ("F4/G5/plain", &anonymous, "A", None, Enable, false),
        ("F4/reader", &user, "A", Some(Reader), Enable, false),
        ("F4/downloader", &user, "A", Some(Downloader), Disable, true),
        ("F4/admin", &admin, "A", None, Disable, true),
        ("F4/home", &user, "home:alice:x", None, Disable, true),
    ] {
        let mut prj = project(name);
        prj.flags = vec![scoped_rule(
            BinaryDownload,
            Disable,
            Some("repo"),
            Some("x86_64"),
        )];
        prj.people.extend(local.map(person));
        let mut pkg = package("pkg");
        pkg.flags = vec![rule(BinaryDownload, package_state)];
        let pkg_scope = PackageScope::new(subject, vec![prj.clone()], pkg);
        let scope = ProjectScope::new(subject, vec![prj]);
        assert_eq!(
            pkg_scope.flag(BinaryDownload, Some(&repo), Some(&arch)),
            package_state,
            "{case}: the effective package flag is independent of the download check",
        );
        let decision = scope.download_binaries(Some(&repo), Some(&arch));
        if allowed {
            assert!(decision.is_ok(), "{case}: {decision:?}");
        } else {
            denied(decision, Denial::BinaryDownload, case);
        }
        assert!(
            scope.download_binaries(Some(&repo), None).is_ok(),
            "{case}: unmatched arch"
        );
    }
}

#[test]
fn only_admin_has_implicit_global_write_permissions() {
    let admin = global(GlobalRole::Admin);
    let staff = global(GlobalRole::Staff);
    let moderator = global(GlobalRole::Moderator);
    let anonymous = Subject::public();
    let new_project = "New".parse().expect("valid project name");
    let new_package = "new".parse().expect("valid package name");
    for (case, subject, allowed) in [
        ("G1", &admin, true),
        ("G2/staff", &staff, false),
        ("G2/moderator", &moderator, false),
        ("G5", &anonymous, false),
    ] {
        let scope = ProjectScope::new(subject, vec![project("A")]);
        let pkg = PackageScope::new(subject, vec![project("A")], package("pkg"));
        let mutate_project = scope.modify(LockMode::Enforce);
        let mutate_package = pkg.modify(LockMode::Enforce);
        let create_project =
            policy::create_project_with_home_setting(subject, &new_project, &[], true);
        let create_package = scope.create_package(&new_package);
        if allowed {
            assert!(subject.require_admin().is_ok(), "{case}");
            assert!(mutate_project.is_ok() && mutate_package.is_ok(), "{case}");
            assert!(create_project.is_ok() && create_package.is_ok(), "{case}");
        } else {
            denied(subject.require_admin(), Denial::AdminRequired, case);
            denied(mutate_project, Denial::Forbidden, case);
            denied(mutate_package, Denial::Forbidden, case);
            denied(create_project, Denial::Forbidden, case);
            denied(create_package, Denial::Forbidden, case);
        }
        assert!(pkg.source_access().is_ok(), "{case}");
        assert!(scope.download_binaries(None, None).is_ok(), "{case}");
    }
}

#[test]
fn protection_checks_new_existing_and_admin_changes() {
    let user = alice();
    let admin = global(GlobalRole::Admin);
    let access = [rule(Access, Disable)];
    let source = [rule(SourceAccess, Disable)];
    let scoped_access = [scoped_rule(Access, Disable, Some("repo"), None)];
    // Expected decisions for the project and package checks, respectively.
    let cases: [(_, _, Option<&[_]>, &[_], _, _); 11] = [
        (
            "H1/existing",
            &user,
            Some(&[]),
            &access,
            false,
            [false, true],
        ),
        ("H1/admin", &admin, Some(&[]), &access, false, [true, true]),
        ("H1/new", &user, None, &access, true, [true, true]),
        (
            "H2/existing",
            &user,
            Some(&[]),
            &source,
            false,
            [false, false],
        ),
        (
            "H2/unchanged",
            &user,
            Some(&source),
            &source,
            false,
            [true, true],
        ),
        ("H2/new", &user, None, &source, false, [true, true]),
        ("H2/admin", &admin, Some(&[]), &source, false, [true, true]),
        (
            "H3/enforced",
            &user,
            Some(&access),
            &[],
            true,
            [false, true],
        ),
        (
            "H3/not enforced",
            &user,
            Some(&access),
            &[],
            false,
            [true, true],
        ),
        ("H3/admin", &admin, Some(&access), &[], true, [true, true]),
        (
            "H3/scoped hidden",
            &user,
            Some(&scoped_access),
            &[],
            true,
            [false, true],
        ),
    ];
    for (case, subject, old, new, protect_default, [project_allowed, package_allowed]) in cases {
        for (decision, allowed, denial) in [
            (
                protection::check_project_meta_with_default(subject, old, new, protect_default),
                project_allowed,
                Denial::ProjectProtection,
            ),
            (
                protection::check_package_meta(
                    subject,
                    old.map(|flags| ExistingPackage {
                        flags,
                        project_flags: &[],
                    }),
                    new,
                ),
                package_allowed,
                Denial::PackageProtection,
            ),
        ] {
            if allowed {
                assert!(decision.is_ok(), "{case}: {decision:?}");
            } else {
                denied(decision, denial, case);
            }
        }
    }
}

#[test]
fn package_protection_inherits_project_source_access() {
    let user = alice();
    let admin = global(GlobalRole::Admin);
    let access = [rule(Access, Disable)];
    let scoped_access = [scoped_rule(Access, Disable, Some("repo"), None)];
    let disable = [rule(SourceAccess, Disable)];
    let enable = [rule(SourceAccess, Enable)];
    let repo_disable = [scoped_rule(SourceAccess, Disable, Some("repo"), None)];
    let arch_disable = [scoped_rule(SourceAccess, Disable, None, Some("x86_64"))];
    let added_scope = [disable[0].clone(), repo_disable[0].clone()];
    let mixed = [
        disable[0].clone(),
        scoped_rule(SourceAccess, Enable, Some("repo"), None),
    ];
    let cases: &[(_, _, &[_], Option<&[_]>, &[_], _)] = &[
        ("pkg access", &user, &[], Some(&[]), &access, true),
        (
            "pkg scoped access",
            &user,
            &[],
            Some(&[]),
            &scoped_access,
            true,
        ),
        (
            "project protects",
            &user,
            &disable,
            Some(&[]),
            &disable,
            true,
        ),
        (
            "project unprotected",
            &user,
            &[],
            Some(&[]),
            &disable,
            false,
        ),
        (
            "project repo only",
            &user,
            &repo_disable,
            Some(&[]),
            &disable,
            false,
        ),
        (
            "project arch only",
            &user,
            &arch_disable,
            Some(&[]),
            &disable,
            false,
        ),
        (
            "pkg enable overrides project",
            &user,
            &disable,
            Some(&enable),
            &disable,
            false,
        ),
        (
            "project explicit enable",
            &user,
            &enable,
            Some(&[]),
            &disable,
            false,
        ),
        (
            "pkg protects",
            &user,
            &[],
            Some(&disable),
            &added_scope,
            true,
        ),
        ("admin", &admin, &[], Some(&[]), &disable, true),
        ("new", &user, &[], None, &disable, true),
        ("mixed enable", &user, &[], Some(&[]), &mixed, false),
        (
            "unchanged scoped disable",
            &user,
            &[],
            Some(&repo_disable),
            &repo_disable,
            true,
        ),
    ];
    for &(case, subject, project_flags, current, proposed, allowed) in cases {
        let current = current.map(|flags| ExistingPackage {
            flags,
            project_flags,
        });
        let decision = protection::check_package_meta(subject, current, proposed);
        if allowed {
            assert!(decision.is_ok(), "{case}: {decision:?}");
        } else {
            denied(decision, Denial::PackageProtection, case);
        }
    }
}

#[test]
fn setting_flags_cannot_raise_access_without_admin() {
    let user = alice();
    let admin = global(GlobalRole::Admin);
    for kind in [Access, SourceAccess] {
        let disabled = [rule(kind, Disable)];
        let enable = scoped_rule(kind, Enable, Some("repo"), Some("x86_64"));
        for (case, subject, old, proposed, allowed) in [
            ("H4/raises", &user, disabled.as_slice(), &enable, false),
            ("H4/admin", &admin, disabled.as_slice(), &enable, true),
            ("H4/already enabled", &user, &[], &enable, true),
            ("H4/lowering", &user, &[], &disabled[0], true),
        ] {
            let decision = protection::check_set_flag(subject, old, proposed);
            if allowed {
                assert!(decision.is_ok(), "{case}/{kind}: {decision:?}");
            } else {
                denied(decision, Denial::ProjectProtection, case);
            }
        }
    }
}

#[test]
fn delete_signing_key_requires_an_active_admin_or_a_modifiable_ancestor() {
    use Denial::{Forbidden, InactiveUser};

    let user = alice();
    let admin = global(GlobalRole::Admin);
    let anonymous = Subject::public();
    let mut suspended = global(GlobalRole::Admin);
    Arc::get_mut(suspended.facts.as_mut().expect("admin has facts"))
        .expect("test owns the subject facts")
        .suspended = true;

    let target = project("A:B:C");
    let mut target_maintained = target.clone();
    target_maintained.people.push(person(Maintainer));
    let mut target_locked = target.clone();
    target_locked.flags.push(rule(Lock, Enable));

    let mut parent = project("A:B");
    parent.id = 41;
    let mut parent_maintained = parent.clone();
    parent_maintained.people.push(person(Maintainer));
    let mut parent_locked = parent_maintained.clone();
    parent_locked.flags.push(rule(Lock, Enable));
    let mut parent_hidden = parent.clone();
    parent_hidden.flags.push(rule(Access, Disable));
    let mut parent_hidden_maintained = parent_hidden.clone();
    parent_hidden_maintained.people.push(person(Maintainer));

    let mut root_maintained = project("A");
    root_maintained.id = 40;
    root_maintained.people.push(person(Maintainer));
    let mut root_locked = root_maintained.clone();
    root_locked.flags.push(rule(Lock, Enable));
    let home_subproject = project("home:alice:sub");
    let mut own_home = project("home:alice");
    own_home.id = 43;
    let home_namespace = project("home");

    let cases: [(_, _, &[_], _); 17] = [
        (
            "target maintainer only",
            &user,
            &[&target_maintained, &parent],
            Some(Forbidden),
        ),
        (
            "parent maintainer",
            &user,
            &[&target, &parent_maintained],
            None,
        ),
        (
            "target lock is ignored",
            &user,
            &[&target_locked, &parent_maintained],
            None,
        ),
        (
            "grandparent maintainer",
            &user,
            &[&target, &parent, &root_maintained],
            None,
        ),
        (
            "missing immediate parent",
            &user,
            &[&target, &root_maintained],
            None,
        ),
        (
            "locked parent does not block grandparent",
            &user,
            &[&target, &parent_locked, &root_maintained],
            None,
        ),
        (
            "only locked parent is maintained",
            &user,
            &[&target, &parent_locked],
            Some(Forbidden),
        ),
        (
            "hidden parent does not block grandparent",
            &user,
            &[&target, &parent_hidden, &root_maintained],
            None,
        ),
        (
            "hidden parent cannot use its inherited grant",
            &user,
            &[&target, &parent_hidden, &root_locked],
            Some(Forbidden),
        ),
        (
            "hidden parent is visible to its own maintainer",
            &user,
            &[&target, &parent_hidden_maintained],
            None,
        ),
        (
            "visible unlocked parent inherits grant from locked grandparent",
            &user,
            &[&target, &parent, &root_locked],
            None,
        ),
        (
            "home subproject",
            &user,
            &[&home_subproject, &own_home],
            None,
        ),
        (
            "own home only",
            &user,
            &[&own_home, &home_namespace],
            Some(Forbidden),
        ),
        (
            "admin on a top-level project",
            &admin,
            &[&root_locked],
            None,
        ),
        (
            "admin with all ancestors locked",
            &admin,
            &[&target, &parent_locked, &root_locked],
            None,
        ),
        (
            "anonymous",
            &anonymous,
            &[&target, &parent_maintained],
            Some(Forbidden),
        ),
        (
            "suspended admin",
            &suspended,
            &[&target, &parent_maintained],
            Some(InactiveUser),
        ),
    ];
    for (case, subject, chain, expected_denial) in cases {
        let target = chain[0];
        let projects = chain.iter().copied().cloned().collect();
        let decision = ProjectScope::new(subject, projects).delete_signing_key();
        if let Some(denial) = expected_denial {
            denied(decision, denial, case);
        } else {
            let proof = decision.expect(case);
            let binding = proof.target();
            assert_eq!(
                (binding.id, &binding.name),
                (target.id, &target.name),
                "{case}"
            );
        }
    }
}

#[test]
fn write_proofs_name_the_authorized_object() {
    let user = global(GlobalRole::Admin);
    let prj = project("Parent:Target");
    let target = package("one");
    let new: PackageName = "new".parse().expect("valid package name");
    let project_scope = ProjectScope::new(&user, vec![prj.clone()]);
    let package_scope = PackageScope::new(&user, vec![prj.clone()], target.clone());

    let project_write = project_scope
        .modify(LockMode::Enforce)
        .expect("admin can modify project");
    assert_eq!(
        (project_write.target().id, &project_write.target().name),
        (prj.id, &prj.name)
    );

    let create_package = project_scope
        .create_package(&new)
        .expect("admin can create package");
    let binding = create_package.target();
    assert_eq!(
        (binding.project_id, &binding.project, &binding.package),
        (prj.id, &prj.name, &new)
    );

    let package_write = package_scope
        .modify(LockMode::Enforce)
        .expect("admin can modify package");
    let binding = package_write.target();
    assert_eq!(
        (
            binding.id,
            binding.project_id,
            &binding.project,
            &binding.package
        ),
        (target.id, prj.id, &prj.name, &target.name),
    );
}
