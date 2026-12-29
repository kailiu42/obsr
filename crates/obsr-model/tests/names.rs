use std::collections::BTreeSet;
use std::fmt::Debug;
use std::str::FromStr;

use obsr_model::types::{
    Arch, Attempt, BlockMode, BuildOutcome, FileName, FlagKind, FlagState, GlobalRole, GroupTitle,
    JobId, KNOWN_ARCHS, LinkRev, LinkedBuildMode, LocalRole, Login, Md5, MultibuildName, NameKind,
    NameReason, PackageCode, PackageName, Producer, ProjectKind, ProjectName, Prp, Prpa,
    PublicationGeneration, PublishCode, RebuildMode, RepoName, RepoStateCode, RepositoryId, Rev,
    RevSpec, SrcMd5, VRev,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

const MD5: &str = "dabfc3276eceae1e09f46bbfe41b6bfc";
const GIT_ID: &str = "240f1cee336fc58642ecf36a717bfcb7fdc35da4";
const UPPER_MD5: &str = "dabfc3276eceae1e09f46bbfe41b6bfC";
const UPPER_GIT_ID: &str = "240f1cee336fc58642ecf36a717bfcb7fdc35dA4";

#[test]
fn sha256_keeps_the_canonical_lowercase_hex_wire_form() {
    use obsr_model::types::Sha256;

    let wire = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let uppercase = wire.to_ascii_uppercase();
    let nonhex = format!("{}g", &wire[..63]);
    accepts::<Sha256>(&[wire], &[MD5, GIT_ID, &uppercase, &nonhex]);
    string_wire(&wire.parse::<Sha256>().expect("valid checksum"), wire);
    assert!(serde_json::from_value::<Sha256>(json!(uppercase)).is_err());
}

fn accepts<T: FromStr>(valid: &[&str], invalid: &[&str]) {
    for &value in valid {
        assert!(
            value.parse::<T>().is_ok(),
            "{} rejected {value:?}",
            std::any::type_name::<T>()
        );
    }
    for &value in invalid {
        assert!(
            value.parse::<T>().is_err(),
            "{} accepted {value:?}",
            std::any::type_name::<T>()
        );
    }
}

fn string_wire<T>(value: &T, wire: &str)
where
    T: Debug + PartialEq + Serialize + DeserializeOwned,
{
    let encoded = serde_json::to_value(value).expect("encode wire string");
    assert_eq!(encoded, json!(wire), "wire value for {value:?}");
    assert_eq!(
        &serde_json::from_value::<T>(encoded).expect("decode wire string"),
        value,
        "decode {wire:?}"
    );
}

// Deterministic cases from OBS d0db5019b2, src/backend/t/0001-BSVerify.t and
// the Rails project/package valid_name? specs, plus boundary cases.
#[test]
fn project_names_take_the_intersection_of_rails_and_backend_rules() {
    accepts::<ProjectName>(
        &[
            "openSUSE:test",
            "open.SUSE:test",
            "+a:0",
            "-a",
            "00",
            &"x".repeat(200),
        ],
        &[
            "openSUSE:.test",
            ".test:openSUSE",
            "_test:openSUSE",
            ":openSUSE",
            "openSUSE::Test",
            "openSUSE:_Test",
            "openSUSE:",
            "opensuse/test",
            "0",
            "\n",
            "",
            &"x".repeat(201),
            // Backend-valid but rejected by the Rails ASCII character set.
            "open SUSE:test",
            "opensüsE:test",
        ],
    );
}

#[test]
fn parents_follow_project_namespaces_without_fabricating_a_zero_project() {
    let nested = ProjectName::try_from("home:foo:bar:purr").expect("home project");
    assert!(nested.is_home());
    assert_eq!(nested.parent(), Some("home:foo:bar"));
    assert_eq!(
        nested.parents().collect::<Vec<_>>(),
        ["home:foo:bar", "home:foo", "home"]
    );
    for raw in ["home", "Home:foo", "homework:foo"] {
        assert!(
            !ProjectName::try_from(raw).expect("project").is_home(),
            "{raw}"
        );
    }
    let zero = ProjectName::try_from("0:valid:child").expect("namespaced project");
    assert_eq!(zero.parents().collect::<Vec<_>>(), ["0:valid"]);
    assert_eq!(ProjectName::try_from("root").expect("root").parent(), None);
}

#[test]
fn source_packages_accept_generated_names_but_not_ordinary_flavors() {
    accepts::<PackageName>(
        &[
            "_product",
            "_pattern",
            "_project",
            "_patchinfo",
            "_product:foo",
            "_patchinfo:bar",
            "_product:0",
            "foo.bar",
            "42-a_1+b",
            &"x".repeat(200),
        ],
        &[
            "",
            "\n",
            "_pattern:foo",
            "_project:foo",
            "_foo",
            "_volatile",
            ".test",
            "_product:.test",
            "foo\nfoo",
            "foo\n",
            "0",
            "foo:bar",
            "pkg:",
            &"x".repeat(201),
            // The backend alone also accepts leading dashes and plus signs.
            "-foo",
            "+foo",
            // Rails permits these special suffix prefixes with \w; the backend rejects them.
            "_patchinfo:_foo",
            "_product:_foo",
        ],
    );
}

#[test]
fn multibuild_containers_apply_the_second_segment_rules() {
    accepts::<MultibuildName>(
        &[
            "foo",
            "_project",
            "_product:x",
            "foo:bar",
            "foo:0",
            "foo:a.b_c",
            "foo:-debug",
            "foo:+debug",
            &format!("x:{}", "y".repeat(198)),
        ],
        &[
            ":bar",
            "foo:",
            "foo:_bar",
            "foo:.bar",
            "foo:bar:baz",
            "foo:bar/baz",
            "foo:bar\n",
            "foo:_",
            "0:debug",
            "_pattern:bar",
            "_project:bar",
            "_product:-debug",
            "_repository",
            "_volatile",
            &format!("x:{}", "y".repeat(199)),
            "foo:non ASCII",
            "foo:ñ",
        ],
    );
}

#[test]
fn binary_producers_preserve_their_string_wire_form() {
    for (wire, expected) in [
        ("_volatile", Producer::Volatile),
        (
            "hello",
            Producer::from("hello".parse::<MultibuildName>().expect("package")),
        ),
        (
            "hello:debug",
            Producer::from(
                "hello:debug"
                    .parse::<MultibuildName>()
                    .expect("build flavor"),
            ),
        ),
    ] {
        let parsed = wire.parse::<Producer>().expect("producer name");
        assert_eq!(parsed, expected, "parse {wire:?}");
        assert_eq!(Producer::try_from(wire).expect("borrowed name"), expected);
        assert_eq!(
            Producer::try_from(wire.to_owned()).expect("owned name"),
            expected
        );
        assert_eq!(
            parsed.as_package().map(MultibuildName::as_str),
            (wire != "_volatile").then_some(wire)
        );
        assert_eq!(parsed.as_str(), wire);
        assert_eq!(parsed.to_string(), wire);
        string_wire(&parsed, wire);
    }
}

#[test]
fn binary_producers_keep_multibuild_validation_except_for_volatile() {
    for wire in ["_foo", "_volatile:debug"] {
        let expected = wire
            .parse::<MultibuildName>()
            .expect_err("invalid container");
        assert_eq!(
            wire.parse::<Producer>().expect_err("invalid producer"),
            expected
        );
        assert_eq!(
            Producer::try_from(wire.to_owned()).expect_err("invalid owned producer"),
            expected
        );
        assert!(serde_json::from_value::<Producer>(json!(wire)).is_err());
    }
}

#[test]
fn repository_and_filename_syntax_allow_backend_path_characters() {
    accepts::<RepoName>(
        &[
            "foo",
            "bar",
            "foo_bar",
            "a repo",
            "café",
            &"x".repeat(200),
            &"é".repeat(100),
        ],
        &[
            "",
            "\n",
            "repo\nname",
            "_repo",
            // Rails allows a leading '.', but the backend rejects it.
            ".repo",
            "0",
            "repo:debug",
            "a/repo",
            &"x".repeat(201),
            &"é".repeat(101),
        ],
    );
    accepts::<FileName>(
        &[
            "foo",
            "foo.bar",
            "foo,bar",
            "_foo",
            "0",
            "a:b",
            "two words",
            &"x".repeat(201),
        ],
        &["", "\n", ".foobar", "a/b", "a\0b", "a\u{1f}b"],
    );
}

#[test]
fn architecture_syntax_is_separate_from_the_project_meta_allowlist() {
    accepts::<Arch>(
        &[
            "%foo",
            "foo_bar",
            "foo,bar",
            "a-b+c=d{e}@f#g~h^i",
            "port_é",
            &"x".repeat(200),
        ],
        &[
            "",
            "0",
            "\n",
            "foo:bar",
            "foo.bar",
            "foo;bar",
            "foo/bar",
            "foo bar",
            &"x".repeat(201),
        ],
    );
    assert!(KNOWN_ARCHS.contains(&"loongarch64"));
    assert!(KNOWN_ARCHS.contains(&"aarch64_ilp32"));
    assert!(KNOWN_ARCHS.contains(&"local"));
    assert!(!KNOWN_ARCHS.contains(&"private_port"));
    assert!("private_port".parse::<Arch>().is_ok());
    for arch in KNOWN_ARCHS {
        assert!(arch.parse::<Arch>().is_ok(), "schema architecture {arch:?}");
    }
}

#[test]
fn rails_login_and_group_patterns_are_ascii_and_have_different_punctuation() {
    accepts::<Login>(
        &["ab", "a b", "a $^-_.#*+&'\"", &"x".repeat(100)],
        &["", "x", "  ", "x:y", "a/b", "ábc", "ab\n", &"x".repeat(101)],
    );
    accepts::<GroupTitle>(
        &["ab", ".-", "ci_group.test", &"x".repeat(100)],
        &[
            "",
            "x",
            "a b",
            "a+b",
            "a$b",
            "ábc",
            "ab\n",
            &"x".repeat(101),
        ],
    );
}

#[test]
fn checksum_and_revision_rules_keep_wire_spelling_and_numeric_bounds_distinct() {
    accepts::<Md5>(&[MD5], &["", UPPER_MD5, GIT_ID, &MD5[..30]]);
    accepts::<SrcMd5>(
        &[MD5, GIT_ID],
        &[
            "",
            UPPER_MD5,
            UPPER_GIT_ID,
            &MD5[..30],
            &format!("{MD5}avc"),
        ],
    );
    let selectors = [
        MD5,
        GIT_ID,
        "upload",
        "build",
        "latest",
        "repository",
        "12345",
        "0000",
        "18446744073709551616",
        "123456789012345678901234567890123456789012345",
    ];
    accepts::<RevSpec>(
        &selectors,
        &[
            "",
            UPPER_MD5,
            UPPER_GIT_ID,
            "foo",
            "bar",
            "base",
            "-1",
            "+1",
            "٣",
            "1\n",
        ],
    );
    accepts::<LinkRev>(&["base"], &["BASE", "", "3.2"]);
    for raw in selectors {
        string_wire(&raw.parse::<RevSpec>().expect("revision selector"), raw);
        string_wire(&raw.parse::<LinkRev>().expect("link selector"), raw);
    }
    string_wire(&LinkRev::try_from("base").expect("base revision"), "base");
    string_wire(&VRev::from("3.2"), "3.2");
    string_wire(&VRev::from(""), "");
    let rev = Rev::from(u64::MAX);
    assert_eq!(
        serde_json::to_value(rev).expect("encode revision"),
        json!(u64::MAX)
    );
    assert!(serde_json::from_str::<Rev>("18446744073709551616").is_err());
    assert!(serde_json::from_str::<Rev>("\"3.2\"").is_err());
}

#[test]
fn build_target_keys_validate_each_component_and_keep_the_wire_form() {
    accepts::<Prp>(
        &["openSUSE:Test/foo", "foo/bar"],
        &[
            "openSUSE:.Test/foo",
            "foo/.bar",
            "foo_bar",
            "",
            "/bar",
            "foo/",
            "foo/bar/baz",
        ],
    );
    accepts::<Prpa>(
        &["openSUSE:Test/foo/x86_64", "foo/bar/i586"],
        &[
            "openSUSE:.Test/foo/x86_64",
            "foo/.bar/x86_64",
            "foo_bar/x86_64",
            "openSUSE:Test/foo/foo:bar",
            "openSUSE:Test/foo/foo;bar",
            "",
            "/bar/i586",
            "foo//i586",
            "foo/bar/",
            "foo/bar/i586/extra",
        ],
    );
    let prp = Prp::try_from("openSUSE:Test/foo").expect("repository key");
    string_wire(&prp, "openSUSE:Test/foo");
    let (project, repository) = prp.into_parts();
    let prpa = Prpa::new(project, repository, Arch::try_from("x86_64").expect("arch"));
    string_wire(&prpa, "openSUSE:Test/foo/x86_64");
    let (project, repository, arch) = prpa.into_parts();
    assert_eq!(
        (project.as_str(), repository.as_str(), arch.as_str()),
        ("openSUSE:Test", "foo", "x86_64")
    );
}

#[test]
fn identifiers_validate_on_serde_and_support_borrowed_lookup() {
    let value = "openSUSE:Factory".to_owned();
    let name = ProjectName::try_from(value).expect("valid owned project");
    assert_eq!(name.to_string(), "openSUSE:Factory");
    assert_eq!(name.as_ref(), "openSUSE:Factory");
    string_wire(&name, "openSUSE:Factory");
    assert!(BTreeSet::from([name]).contains("openSUSE:Factory"));

    let rejected = "_bad".to_owned();
    let error = ProjectName::try_from(rejected).expect_err("invalid project");
    assert_eq!(
        (error.kind, error.value.as_str(), error.reason),
        (NameKind::Project, "_bad", NameReason::InvalidPrefix)
    );
    assert!(serde_json::from_str::<ProjectName>("\"_bad\"").is_err());
    assert!(serde_json::from_str::<ProjectName>("null").is_err());
    assert!(serde_json::from_str::<ProjectName>("10").is_err());
    assert!(serde_json::from_str::<PackageName>("\"pkg:debug\"").is_err());
    assert!(serde_json::from_str::<Md5>(&format!("\"{UPPER_MD5}\"")).is_err());
}

#[test]
fn role_and_configuration_enum_strings_match_obs() {
    string_wire(&LocalRole::Bugowner, "bugowner");
    string_wire(&GlobalRole::Admin, "Admin");
    string_wire(&GlobalRole::User, "User");
    string_wire(&GlobalRole::Staff, "Staff");
    string_wire(&GlobalRole::Moderator, "Moderator");
    string_wire(&GlobalRole::Other("CustomRole".to_owned()), "CustomRole");
    string_wire(&FlagKind::UseForBuild, "useforbuild");
    string_wire(&FlagKind::Check, "check");
    string_wire(&FlagKind::BinaryDownload, "binarydownload");
    string_wire(&FlagState::Disable, "disable");
    string_wire(&ProjectKind::MaintenanceIncident, "maintenance_incident");
    string_wire(&RebuildMode::Transitive, "transitive");
    string_wire(&BlockMode::Never, "never");
    string_wire(
        &LinkedBuildMode::AllDirectOrLocalDep,
        "alldirect_or_localdep",
    );
    assert!(serde_json::from_str::<LocalRole>("\"Maintainer\"").is_err());
    assert!(serde_json::from_str::<FlagState>("\"disabled\"").is_err());
}

#[test]
fn status_codes_preserve_obs_extensions_and_unrecognized_values() {
    string_wire(&PackageCode::Dispatching, "dispatching");
    string_wire(&PackageCode::Signing, "signing");
    string_wire(&PackageCode::Unknown, "unknown");
    string_wire(
        &PackageCode::Other("future package status".to_owned()),
        "future package status",
    );
    string_wire(&RepoStateCode::PublishFailed, "publishfailed");
    string_wire(
        &RepoStateCode::Other("new-repo-code".to_owned()),
        "new-repo-code",
    );
    string_wire(&PublishCode::Building, "building");
    string_wire(&PublishCode::Succeeded, "succeeded");
    string_wire(&PublishCode::Failed, "failed");
    string_wire(&PublishCode::Unknown, "unknown");
    string_wire(
        &PublishCode::Other("new-publish-code".to_owned()),
        "new-publish-code",
    );
    string_wire(&BuildOutcome::Unchanged, "unchanged");
    string_wire(&BuildOutcome::BadHost, "badhost");
    string_wire(&BuildOutcome::GenBuildReqs, "genbuildreqs");
    string_wire(
        &BuildOutcome::Other("new-outcome".to_owned()),
        "new-outcome",
    );
    assert!(serde_json::from_str::<PackageCode>("42").is_err());
}

#[test]
fn job_and_attempt_wire_numbers_use_their_storage_widths() {
    let job = serde_json::from_value::<JobId>(json!(i64::MAX)).expect("decode job id");
    assert_eq!(job.get(), i64::MAX);
    assert_eq!(
        serde_json::to_value(job).expect("encode job id"),
        json!(i64::MAX)
    );
    let attempt = serde_json::from_value::<Attempt>(json!(u32::MAX)).expect("decode attempt");
    assert_eq!(attempt.get(), u32::MAX);
    assert_eq!(
        serde_json::to_value(attempt).expect("encode attempt"),
        json!(u32::MAX)
    );
    assert!(serde_json::from_str::<Attempt>("-1").is_err());
    assert!(serde_json::from_str::<Attempt>("4294967296").is_err());
}

#[test]
fn repository_ids_and_publication_generations_require_positive_wire_numbers() {
    for raw in [1, i64::MAX] {
        let repository_id =
            serde_json::from_value::<RepositoryId>(json!(raw)).expect("decode repository id");
        let publication_generation = serde_json::from_value::<PublicationGeneration>(json!(raw))
            .expect("decode publication generation");
        assert_eq!(repository_id.get(), raw);
        assert_eq!(publication_generation.get(), raw);
    }

    for raw in [0, -1] {
        assert!(
            serde_json::from_value::<RepositoryId>(json!(raw)).is_err(),
            "accepted {raw} as a repository id"
        );
        assert!(
            serde_json::from_value::<PublicationGeneration>(json!(raw)).is_err(),
            "accepted {raw} as a publication generation"
        );
    }
}
