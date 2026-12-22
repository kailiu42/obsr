use super::*;

const OVERRIDE: &str = "ABCDEF012345";
const SHORT_COMMIT: &str = "abcdef012345";

#[test]
fn commit_override_validates_the_entire_value_and_works_without_git() -> BuildResult<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let mut inputs = Inputs::new();
    for valid in [
        OVERRIDE.to_owned(),
        format!("{OVERRIDE}{}", "A".repeat(28)),
        format!("{OVERRIDE}{}", "a".repeat(52)),
    ] {
        assert_eq!(
            commit(root, Some(OsStr::new(&valid)), &mut inputs)?,
            SHORT_COMMIT
        );
    }
    for invalid in [
        String::new(),
        format!(" {OVERRIDE}"),
        format!("{OVERRIDE}\n"),
        OVERRIDE[..11].to_owned(),
        format!("{OVERRIDE}{}", "A".repeat(27)),
        format!("{OVERRIDE}{}Z", "A".repeat(27)),
        format!("{OVERRIDE}{}Z", "A".repeat(51)),
        format!("{OVERRIDE}{}", "A".repeat(53)),
        "ＡBCDEF012345".to_owned(),
    ] {
        let error = commit(root, Some(OsStr::new(&invalid)), &mut inputs)
            .expect_err("invalid override must fail without Git fallback");
        assert!(
            error.to_string().contains("must be exactly 12, 40, or 64"),
            "{invalid:?}: {error}"
        );
    }
    let error = commit(root, None, &mut inputs).expect_err("source archive without an override");
    assert!(error.to_string().contains("set OBSR_GIT_COMMIT"), "{error}");
    Ok(())
}

fn git_init(root: &Path) -> BuildResult<()> {
    git_text(root, &["init", "--template=", "--initial-branch=main"])?;
    Ok(())
}

fn git_commit(root: &Path, message: &str) -> BuildResult<String> {
    git_text(
        root,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgSign=false",
            "commit",
            "--allow-empty",
            "-m",
            message,
        ],
    )?;
    git_text(root, &["rev-parse", "HEAD"])
}

#[test]
fn checkout_tracks_only_actual_head_inputs_in_linked_worktrees() -> BuildResult<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().canonicalize()?;
    git_init(&root)?;
    let first = git_commit(&root, "first")?;
    let worktree = root.join("linked worktree");
    git_text(
        &root,
        &[
            "worktree",
            "add",
            "-b",
            "linked",
            worktree.to_str().ok_or("non-Unicode test path")?,
        ],
    )?;
    let mut inputs = Inputs::new();
    assert_eq!(commit(&worktree, None, &mut inputs)?, &first[..12]);
    assert!(inputs.contains(&worktree.join(".git")));
    assert!(inputs.contains(&git_path(&worktree, "HEAD")?));
    assert!(inputs.contains(&root.join(".git/refs/heads/linked")));
    assert!(!inputs.contains(&root.join(".git/refs/heads/main")));

    git_text(&root, &["pack-refs", "--all"])?;
    inputs.clear();
    assert_eq!(commit(&worktree, None, &mut inputs)?, &first[..12]);
    assert!(inputs.contains(&root.join(".git/packed-refs")));

    let second = git_commit(&worktree, "second")?;
    inputs.clear();
    assert_eq!(commit(&worktree, None, &mut inputs)?, &second[..12]);
    assert!(inputs.contains(&root.join(".git/refs/heads/linked")));

    git_text(&worktree, &["checkout", "--detach", &first])?;
    inputs.clear();
    assert_eq!(commit(&worktree, None, &mut inputs)?, &first[..12]);
    assert!(inputs.contains(&git_path(&worktree, "HEAD")?));
    assert!(!inputs.contains(&root.join(".git/refs/heads/linked")));
    Ok(())
}

fn fixture_cargo(dir: &Path) -> Command {
    let mut cargo = Command::new(env!("CARGO"));
    cargo
        .current_dir(dir)
        .env("CARGO_NET_OFFLINE", "true")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET");
    cargo
}

fn package(dir: &Path, name: &str, extra_manifest: &str) -> BuildResult<()> {
    fs::create_dir_all(dir.join("src"))?;
    fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = {name:?}\nversion = \"1.2.3\"\nedition = \"2024\"\n{extra_manifest}"
        ),
    )?;
    fs::write(dir.join("src/lib.rs"), "")?;
    Ok(())
}

#[test]
fn cargo_graph_uses_package_identity_normal_edges_and_selected_features_and_target()
-> BuildResult<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().canonicalize()?;
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"fake\"]\nresolver = \"3\"\n",
    )?;
    let crates = root.join("crates");
    package(
        &crates.join("a"),
        "obsr-a",
        r#"
[features]
default = ["dep:defaulted"]
extra-crate = ["dep:opt"]
[dependencies]
renamed = { package = "obsr-z", path = "../z" }
fake = { package = "obsr-fake", path = "../../fake" }
opt = { package = "obsr-optional", path = "../opt", optional = true }
defaulted = { package = "obsr-default", path = "../defaulted", optional = true }
derive = { package = "obsr-derive", path = "../derive" }
[target.'cfg(unix)'.dependencies]
platform = { package = "obsr-unix", path = "../unix" }
[target.'cfg(windows)'.dependencies]
win = { package = "obsr-win", path = "../win" }
[dev-dependencies]
test-helper = { package = "obsr-test", path = "../test" }
[build-dependencies]
build-helper = { package = "obsr-build", path = "../build" }
"#,
    )?;
    package(
        &crates.join("z"),
        "obsr-z",
        "[dependencies]\nleaf = { package = \"obsr-leaf\", path = \"../leaf\" }\n",
    )?;
    package(
        &crates.join("derive"),
        "obsr-derive",
        "[lib]\nproc-macro = true\n[dependencies]\nmacro_only = { package = \"obsr-macro-only\", path = \"../macro-only\" }\n",
    )?;
    for (dir, name) in [
        ("leaf", "obsr-leaf"),
        ("opt", "obsr-optional"),
        ("defaulted", "obsr-default"),
        ("unix", "obsr-unix"),
        ("win", "obsr-win"),
        ("test", "obsr-test"),
        ("build", "obsr-build"),
        ("macro-only", "obsr-macro-only"),
        ("dispatcher", "obsr-dispatcher"),
    ] {
        package(&crates.join(dir), name, "")?;
    }
    package(&root.join("fake"), "obsr-fake", "")?;
    command_output(fixture_cargo(&root).arg("generate-lockfile"))?;

    let output = root.join("component.rs");
    let generate = |dir: &str, target: &str, active_features: &[&str], commit_override| {
        let manifest_dir = crates.join(dir);
        Build {
            cargo: OsStr::new(env!("CARGO")),
            manifest_dir: &manifest_dir,
            out_dir: &root,
            target,
            commit_override,
        }
        .generate(|feature| active_features.contains(&cargo_feature_env(feature).as_str()))
    };
    let inputs = generate(
        "a",
        "x86_64-unknown-linux-gnu",
        &["CARGO_FEATURE_EXTRA_CRATE"],
        Some(OsStr::new(OVERRIDE)),
    )?;
    let source = fs::read_to_string(&output)?;
    assert!(source.contains(r#"pub const VERSION: &str = "1.2.3";"#));
    assert!(source.contains(r#"pub const GIT_COMMIT: &str = "abcdef012345";"#));
    assert_eq!(
        source
            .lines()
            .filter(|line| line.starts_with("    "))
            .collect::<Vec<_>>(),
        [
            r#"    ("obsr-leaf", "1.2.3"),"#,
            r#"    ("obsr-optional", "1.2.3"),"#,
            r#"    ("obsr-unix", "1.2.3"),"#,
            r#"    ("obsr-z", "1.2.3"),"#,
        ]
    );
    assert!(inputs.contains(&root.join("Cargo.toml")));
    assert!(inputs.contains(&root.join("Cargo.lock")));
    assert!(inputs.contains(&root.join("fake/Cargo.toml")));
    assert!(inputs.contains(&crates.join("z/Cargo.toml")));

    generate(
        "a",
        "x86_64-pc-windows-msvc",
        &["CARGO_FEATURE_DEFAULT"],
        Some(OsStr::new(OVERRIDE)),
    )?;
    let source = fs::read_to_string(&output)?;
    assert_eq!(
        source
            .lines()
            .filter(|line| line.starts_with("    "))
            .collect::<Vec<_>>(),
        [
            r#"    ("obsr-default", "1.2.3"),"#,
            r#"    ("obsr-leaf", "1.2.3"),"#,
            r#"    ("obsr-win", "1.2.3"),"#,
            r#"    ("obsr-z", "1.2.3"),"#,
        ]
    );

    generate(
        "z",
        "x86_64-unknown-linux-gnu",
        &[],
        Some(OsStr::new(OVERRIDE)),
    )?;
    let source = fs::read_to_string(&output)?;
    assert_eq!(
        source
            .lines()
            .filter(|line| line.starts_with("    "))
            .collect::<Vec<_>>(),
        [r#"    ("obsr-leaf", "1.2.3"),"#]
    );

    generate("dispatcher", "x86_64-unknown-linux-gnu", &[], None)?;
    let source = fs::read_to_string(&output)?;
    assert!(source.contains(r#""obsr-z","#));
    assert!(!source.contains(r#""obsr-fake","#));
    Ok(())
}

#[test]
fn cached_build_updates_for_override_and_git_ref_changes() -> BuildResult<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path();
    package(
        root,
        "obsr-probe",
        "[build-dependencies]\nserde_json = \"1\"\n",
    )?;
    fs::write(root.join("build.rs"), include_str!("component.rs"))?;
    fs::write(
        root.join("src/main.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/component.rs\"));\n\
         fn main() { println!(\"{GIT_COMMIT}\"); }\n",
    )?;
    command_output(fixture_cargo(root).arg("generate-lockfile"))?;

    let run = |commit_override: Option<&str>| -> BuildResult<String> {
        let mut cargo = fixture_cargo(root);
        cargo.args(["run", "--quiet", "--locked"]);
        if let Some(value) = commit_override {
            cargo.env(COMMIT_ENV, value);
        } else {
            cargo.env_remove(COMMIT_ENV);
        }
        Ok(String::from_utf8(command_output(&mut cargo)?)?
            .trim()
            .to_owned())
    };
    assert_eq!(run(Some(OVERRIDE))?, SHORT_COMMIT);
    assert_eq!(run(Some("123456789abc"))?, "123456789abc");
    let error = run(None).expect_err("cached override must not survive its removal");
    assert!(error.to_string().contains("set OBSR_GIT_COMMIT"), "{error}");
    git_init(root)?;
    let first = git_commit(root, "first")?;
    assert_eq!(run(None)?, &first[..12]);
    let second = git_commit(root, "second")?;
    assert_eq!(run(None)?, &second[..12]);
    git_text(root, &["pack-refs", "--all"])?;
    assert_eq!(run(None)?, &second[..12]);
    let third = git_commit(root, "third")?;
    assert_eq!(run(None)?, &third[..12]);
    git_text(root, &["checkout", "--detach", &first])?;
    assert_eq!(run(None)?, &first[..12]);
    Ok(())
}
