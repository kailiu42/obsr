use std::fs;
use std::process::Output;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};

use super::osc;

const CREATED: &str = r#"<status code="ok">
  <summary>Ok</summary>
  <data name="targetproject">home:alice:branches:Actual</data>
  <data name="targetpackage">renamed</data>
  <data name="sourceproject">Devel</data>
  <data name="sourcepackage">actual</data>
</status>"#;
const CONFLICT: &str = r#"<status code="double_branch_package">
  <summary>branch target package already exists: home:alice:branches:Actual/renamed</summary>
</status>"#;
const NOT_MISSING: &str =
    r#"<status code="not_missing"><summary>Source is inherited</summary></status>"#;

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn branch_posts_to_the_source_base_name_with_explicit_target_and_options() {
    let server = ScriptedServer::start([ScriptedStep::new(
        "POST",
        "/source/Origin:Project/recipe?cmd=branch&target_project=Other%3AProject&target_package=custom&rev=7&linkrev=base&ignoredevel=1&force=1&noaccess=1&add_repositories=1&add_repositories_block=local&add_repositories_rebuild=direct&comment=ci+%26+review",
        200,
        r#"<status code="ok">
          <data name="project">Origin:Project</data>
          <data name="package">recipe</data>
          <data name="target_project">Other:Project</data>
          <data name="target_package">custom</data>
        </status>"#,
    )])
    .await;
    let (_dir, mut command) = osc(&server.uri());
    let output = command
        .args([
            "--setopt",
            "project_separator=__",
            "branch",
            "--nodevelproject",
            "--force",
            "--noaccess",
            "--add-repositories",
            "--add-repositories-block=local",
            "--add-repositories-rebuild=direct",
            "-r",
            "7",
            "--linkrev=base",
            "-m",
            "ci & review",
            "Origin__Project/recipe:flavor",
            "Other__Project",
            "custom:flavor",
        ])
        .output()
        .await
        .expect("branch package");
    success(&output);
    assert!(
        output.stdout.ends_with(b"osc co Other:Project/custom\n"),
        "{output:?}"
    );
    server.verify().expect("one POST to the source package");
}

#[tokio::test]
async fn branch_retries_not_missing_without_missingok_and_uses_server_defaults() {
    let server = ScriptedServer::start([
        ScriptedStep::new(
            "POST",
            "/source/Origin/recipe?cmd=branch&missingok=1&comment=new+recipe",
            400,
            NOT_MISSING,
        ),
        ScriptedStep::new(
            "POST",
            "/source/Origin/recipe?cmd=branch&newinstance=1&comment=new+recipe",
            200,
            CREATED,
        ),
    ])
    .await;
    let (_dir, mut command) = osc(&server.uri());
    let output = command
        .args(["branch", "-N", "-m", "new recipe", "Origin", "recipe"])
        .output()
        .await
        .expect("branch inherited package");
    success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Devel/actual"), "{output:?}");
    assert!(
        stdout.ends_with("osc co home:alice:branches:Actual/renamed\n"),
        "{output:?}"
    );
    server.verify().expect("one retry with newinstance");
}

#[tokio::test]
async fn branch_does_not_retry_an_unrelated_error_or_repeat_newinstance() {
    for (args, steps) in [
        (
            &["-N"][..],
            vec![ScriptedStep::new(
                "POST",
                "/source/Origin/recipe?cmd=branch&missingok=1",
                400,
                r#"<status code="unknown_package"><summary>not_missing appeared in a diagnostic</summary></status>"#,
            )],
        ),
        (
            &[][..],
            vec![ScriptedStep::new(
                "POST",
                "/source/Origin/recipe?cmd=branch",
                400,
                NOT_MISSING,
            )],
        ),
        (
            &["-N"][..],
            vec![
                ScriptedStep::new(
                    "POST",
                    "/source/Origin/recipe?cmd=branch&missingok=1",
                    400,
                    NOT_MISSING,
                ),
                ScriptedStep::new(
                    "POST",
                    "/source/Origin/recipe?cmd=branch&newinstance=1",
                    400,
                    NOT_MISSING,
                ),
            ],
        ),
    ] {
        let server = ScriptedServer::start(steps).await;
        let (_dir, mut command) = osc(&server.uri());
        let output = command
            .arg("branch")
            .args(args)
            .arg("Origin/recipe")
            .output()
            .await
            .expect("branch with an API error");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        server.verify().expect("no extra branch POST");
    }
}

#[tokio::test]
async fn branch_checkout_expands_the_actual_target_and_can_reuse_an_existing_branch() {
    const PACKAGE: &str = "<package />";
    const EXPANDED: &str = r#"<directory rev="3" srcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
      <linkinfo project="Devel" package="actual" xsrcmd5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" lsrcmd5="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"/>
      <entry name="note" md5="5d41402abc4b2a76b9719d911017c592" size="5" mtime="1200000000"/>
    </directory>"#;
    for (args, status, branch_response) in [
        (&["branch", "--checkout"][..], 200, CREATED),
        (&["bco"][..], 400, CONFLICT),
    ] {
        let server = ScriptedServer::start([
            ScriptedStep::new(
                "POST",
                "/source/Origin/recipe?cmd=branch",
                status,
                branch_response,
            ),
            ScriptedStep::new(
                "GET",
                "/source/home:alice:branches:Actual/renamed/_meta",
                200,
                PACKAGE,
            ),
            ScriptedStep::new(
                "GET",
                "/source/home:alice:branches:Actual/renamed?rev=latest",
                200,
                EXPANDED,
            ),
            ScriptedStep::new(
                "GET",
                "/source/home:alice:branches:Actual",
                200,
                r#"<directory><entry name="renamed"/></directory>"#,
            ),
            ScriptedStep::new(
                "GET",
                "/source/home:alice:branches:Actual/renamed?rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                200,
                EXPANDED,
            ),
            ScriptedStep::new(
                "GET",
                "/source/home:alice:branches:Actual/renamed/note?rev=3",
                200,
                "hello",
            ),
            ScriptedStep::new(
                "GET",
                "/source/home:alice:branches:Actual/renamed/_meta",
                200,
                PACKAGE,
            ),
        ])
        .await;
        let (dir, mut command) = osc(&server.uri());
        let output = command
            .args([
                "--setopt",
                "checkout_no_colon=1",
                "--setopt",
                "do_package_tracking=1",
            ])
            .args(args)
            .arg("Origin/recipe")
            .output()
            .await
            .expect("check out branch");
        success(&output);
        let package = dir.path().join("home/alice/branches/Actual/renamed");
        assert_eq!(
            fs::read(package.join("note")).expect("expanded source file"),
            b"hello"
        );
        assert_eq!(
            fs::read_to_string(package.join(".osc/_project"))
                .expect("working copy project")
                .trim(),
            "home:alice:branches:Actual"
        );
        if status == 400 {
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("Using existing branch project: home:alice:branches:Actual"),
                "{output:?}"
            );
        }
        server
            .verify()
            .expect("checkout reads only the expanded target");
    }
}

#[tokio::test]
async fn branch_checkout_never_reuses_conflicts_without_the_explicit_branch_code() {
    let summary_only = CONFLICT.replace("double_branch_package", "upload_pending");
    for (args, body) in [
        (&["branch"][..], CONFLICT),
        (&["branch", "--checkout"][..], summary_only.as_str()),
    ] {
        let server = ScriptedServer::start([ScriptedStep::new(
            "POST",
            "/source/Origin/recipe?cmd=branch",
            400,
            body,
        )])
        .await;
        let (_dir, mut command) = osc(&server.uri());
        let output = command
            .args(args)
            .arg("Origin/recipe")
            .output()
            .await
            .expect("reject branch conflict");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(
                "branch target package already exists: home:alice:branches:Actual/renamed"
            ),
            "{output:?}"
        );
        server.verify().expect("no checkout attempted");
    }
}

#[tokio::test]
async fn branch_reports_the_persisted_remote_target_when_checkout_fails() {
    let server = ScriptedServer::start([
        ScriptedStep::new("POST", "/source/Origin/recipe?cmd=branch", 200, CREATED),
        ScriptedStep::new(
            "GET",
            "/source/home:alice:branches:Actual/renamed/_meta",
            404,
            r#"<status code="unknown_package"><summary>Checkout source unavailable</summary></status>"#,
        ),
    ])
    .await;
    let (_dir, mut command) = osc(&server.uri());
    let output = command
        .args(["branch", "--checkout", "Origin/recipe"])
        .output()
        .await
        .expect("fail checkout after creating a branch");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "branch home:alice:branches:Actual/renamed exists on the server, but checkout failed"
        ),
        "{output:?}"
    );
    assert!(stderr.contains("Checkout source unavailable"), "{output:?}");
    server.verify().expect("no attempt to undo the branch");
}
