use std::process::Output;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};

use super::osc;

const SOURCE: &str = "<package name=\"pkg\" project=\"Up\"><title>Upstream &amp; tools</title><description>Tools for OBS</description><url>https://example.org</url></package>";
const TARGET: &str = r#"<package name="pkg" project="Down"/>"#;
const EMPTY: &str = r#"<directory name="pkg"/>"#;
const STANDARD_REPO: &str = r#"<project><repository name="standard"/></project>"#;
const OK: &str = r#"<status code="ok"/>"#;

fn get(path: &str, xml: &str) -> ScriptedStep {
    ScriptedStep::new("GET", path, 200, xml)
}

fn put(path: &str, xml: &str) -> ScriptedStep {
    ScriptedStep::new("PUT", path, 200, OK).with_body(xml, true)
}

async fn run(server: &ScriptedServer, args: &[&str]) -> Output {
    let (_cwd, mut cmd) = osc(&server.uri());
    cmd.args(args).output().await.expect("run osc")
}

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn failure(output: &Output, expected: &str) {
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{err}");
    assert!(err.contains(expected), "{err}");
}

#[tokio::test]
async fn link_current_uses_expanded_revision_and_requires_force_to_overwrite() {
    let expanded = r#"<directory name="pkg" rev="0123456789abcdef0123456789abcdef" vrev="11.3" srcmd5="0123456789abcdef0123456789abcdef"/>"#;
    let existing = r#"<directory><entry name="_link"/></directory>"#;
    let server = ScriptedServer::start([
        get("/source/Up/pkg/_meta", SOURCE),
        get("/source/Up/pkg?expand=1&rev=latest", expanded),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg?rev=latest", existing),
        get("/source/Down/pkg?rev=upload", existing),
        get("/source/Up/pkg/_meta", SOURCE),
        get("/source/Up/pkg?expand=1&rev=latest", expanded),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg?rev=latest", existing),
        get("/source/Down/pkg?rev=upload", existing),
        put(
            "/source/Down/pkg/_link",
            r#"<link project="Up" package="pkg" rev="0123456789abcdef0123456789abcdef" vrev="11.3" cicount="copy"><patches/></link>"#,
        ),
    ])
    .await;
    let output = run(&server, &["linkpac", "--current", "Up/pkg", "Down"]).await;
    failure(&output, "_link already exists");
    let output = run(&server, &["linkpac", "-c", "-f", "Up", "pkg:debug", "Down"]).await;
    success(&output);
    assert_eq!(output.stderr, b"forced overwrite of existing _link file\n");
    server.verify().expect("only the forced command writes");
}

#[tokio::test]
async fn link_force_does_not_overwrite_a_staged_link() {
    let head = r#"<directory name="pkg" rev="3" srcmd5="0123456789abcdef0123456789abcdef"><entry name="_link"/></directory>"#;
    let upload = r#"<directory name="pkg" rev="upload" srcmd5="0123456789abcdef0123456789abcdef"><entry name="_link"/></directory>"#;
    let server = ScriptedServer::start([
        get("/source/Up/pkg/_meta", SOURCE),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg?rev=latest", head),
        get("/source/Down/pkg?rev=upload", upload),
    ])
    .await;
    let output = run(&server, &["linkpac", "--force", "Up/pkg", "Down"]).await;
    failure(&output, "staged upload");
    server
        .verify()
        .expect("force must not overwrite the staged link even when it matches HEAD");
}

#[tokio::test]
async fn link_localizes_an_inherited_target_without_importing_source_authorization() {
    let source = r#"<package name="pkg" project="Up">
        <title>Upstream &amp; tools</title><description>Tools for OBS</description>
        <url>https://example.org</url><person userid="owner" role="maintainer"/>
        <group groupid="dev" role="maintainer"/><devel project="Dev" package="other"/>
        <scmsync>https://example.org/git</scmsync><sourceaccess><enable/></sourceaccess>
        <binarydownload><enable/></binarydownload>
    </package>"#;
    let inherited = r#"<package name="pkg" project="Parent"><title>Inherited</title></package>"#;
    let server = ScriptedServer::start([
        get("/source/Up/pkg/_meta", source),
        get("/source/Down/pkg/_meta", inherited),
        get("/source/Down/pkg/_meta", inherited),
        put(
            "/source/Down/pkg/_meta",
            r#"<package name="pkg" project="Down">
                <title>Upstream &amp; tools</title><description>Tools for OBS</description>
                <url>https://example.org</url><publish><disable/></publish>
            </package>"#,
        ),
        get("/source/Down/pkg?rev=latest", EMPTY),
        get("/source/Down/pkg?rev=upload", EMPTY),
        put(
            "/source/Down/pkg/_link",
            r#"<link project="Up" package="pkg" cicount="local"><patches/></link>"#,
        ),
    ])
    .await;
    let output = run(
        &server,
        &["linkpac", "-d", "-C", "local", "Up", "pkg", "Down"],
    )
    .await;
    success(&output);
    server
        .verify()
        .expect("create a local package before writing its descriptor");
}

#[tokio::test]
async fn link_to_missing_package_does_not_try_to_expand_current() {
    let server = ScriptedServer::start([
        ScriptedStep::new("GET", "/source/Up/pkg/_meta", 404, ""),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg?rev=latest", EMPTY),
        get("/source/Down/pkg?rev=upload", EMPTY),
        put(
            "/source/Down/pkg/_link",
            r#"<link project="Up" package="pkg" cicount="copy" missingok="true"><patches/></link>"#,
        ),
    ])
    .await;
    let output = run(&server, &["linkpac", "-c", "-N", "Up/pkg", "Down/pkg"]).await;
    success(&output);
    server
        .verify()
        .expect("floating link to a nonexistent package");
}

#[tokio::test]
async fn link_reports_a_descriptor_race_after_metadata_creation() {
    let existing = r#"<directory name="pkg" rev="1" srcmd5="0123456789abcdef0123456789abcdef"><entry name="_link"/></directory>"#;
    let server = ScriptedServer::start([
        get("/source/Up/pkg/_meta", SOURCE),
        ScriptedStep::new("GET", "/source/Down/pkg/_meta", 404, ""),
        ScriptedStep::new("GET", "/source/Down/pkg/_meta", 404, ""),
        put(
            "/source/Down/pkg/_meta",
            r#"<package name="pkg" project="Down"><title>Upstream &amp; tools</title>
                <description>Tools for OBS</description><url>https://example.org</url>
            </package>"#,
        ),
        get("/source/Down/pkg?rev=latest", existing),
        get("/source/Down/pkg?rev=upload", existing),
    ])
    .await;
    let output = run(&server, &["linkpac", "Up/pkg", "Down"]).await;
    failure(&output, "_link already exists");
    failure(&output, "target package metadata was already updated");
    server
        .verify()
        .expect("only metadata was written; the concurrent descriptor is preserved");
}

#[tokio::test]
async fn link_does_not_write_over_target_metadata_that_changed_during_preflight() {
    let server = ScriptedServer::start([
        get("/source/Up/pkg/_meta", SOURCE),
        get("/source/Down/pkg/_meta", TARGET),
        get(
            "/source/Down/pkg/_meta",
            r#"<package name="pkg" project="Down"><sourceaccess><disable/></sourceaccess></package>"#,
        ),
    ])
    .await;
    let output = run(
        &server,
        &["linkpac", "--disable-build", "Up/pkg", "Down/pkg"],
    )
    .await;
    failure(&output, "target package metadata changed");
    server
        .verify()
        .expect("the newly restricted target metadata is preserved");
}

#[tokio::test]
async fn aggregate_checks_explicit_repository_maps_and_preserves_producer_and_nosources() {
    let server = ScriptedServer::start([
        get("/source/Up/pkg/_meta", SOURCE),
        get(
            "/source/Up/_meta",
            r#"<project name="Up"><repository name="src"/></project>"#,
        ),
        get(
            "/source/Down/_meta",
            r#"<project name="Down"><repository name="dst"/></project>"#,
        ),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg?rev=latest", EMPTY),
        get("/source/Down/pkg?rev=upload", EMPTY),
        put(
            "/source/Down/pkg/_aggregate",
            r#"<aggregatelist><aggregate project="Up"><package>pkg:Tools</package>
                <nosources/><repository source="src" target="dst"/>
            </aggregate></aggregatelist>"#,
        ),
    ])
    .await;
    let output = run(
        &server,
        &[
            "aggregatepac",
            "Up/pkg:Tools",
            "Down",
            "--nosources",
            "--map-repo",
            "src=dst",
        ],
    )
    .await;
    success(&output);
    server
        .verify()
        .expect("write an aggregate against the base target package");
}

#[tokio::test]
async fn aggregate_refuses_missing_overlap_and_reports_both_invalid_mapping_sides() {
    let before_write = || {
        [
            get("/source/Up/pkg/_meta", SOURCE),
            get(
                "/source/Up/_meta",
                r#"<project><repository name="src"/></project>"#,
            ),
            get(
                "/source/Down/_meta",
                r#"<project><repository name="dst"/></project>"#,
            ),
        ]
    };
    let server = ScriptedServer::start(before_write().into_iter().chain(before_write())).await;
    let output = run(&server, &["aggregatepac", "Up/pkg", "Down"]).await;
    failure(&output, "no repository names in common");
    let output = run(
        &server,
        &["aggregatepac", "Up/pkg", "Down", "-m", "dst=src"],
    )
    .await;
    failure(&output, "source repository 'dst'");
    failure(&output, "target repository 'src'");
    server
        .verify()
        .expect("invalid repositories must not change the target");
}

#[tokio::test]
async fn aggregate_selects_only_the_base_producer_for_plain_and_empty_flavor_operands() {
    let steps = || {
        [
            get("/source/Up/pkg/_meta", SOURCE),
            get("/source/Up/_meta", STANDARD_REPO),
            get("/source/Down/_meta", STANDARD_REPO),
            get("/source/Down/pkg/_meta", TARGET),
            get("/source/Down/pkg?rev=latest", EMPTY),
            get("/source/Down/pkg?rev=upload", EMPTY),
            put(
                "/source/Down/pkg/_aggregate",
                r#"<aggregatelist><aggregate project="Up"><package>pkg</package></aggregate></aggregatelist>"#,
            ),
        ]
    };
    let server = ScriptedServer::start(steps().into_iter().chain(steps())).await;
    for source in ["Up/pkg", "Up/pkg:"] {
        let output = run(&server, &["aggregatepac", source, "Down"]).await;
        success(&output);
    }
    server
        .verify()
        .expect("both spellings select exactly the base producer");
}

#[tokio::test]
async fn aggregate_never_overwrites_an_existing_descriptor() {
    let existing = r#"<directory><entry name="_aggregate"/></directory>"#;
    let server = ScriptedServer::start([
        get("/source/Up/pkg/_meta", SOURCE),
        get("/source/Up/_meta", STANDARD_REPO),
        get("/source/Down/_meta", STANDARD_REPO),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg?rev=latest", existing),
        get("/source/Down/pkg?rev=upload", existing),
    ])
    .await;
    let output = run(
        &server,
        &["aggregatepac", "--disable-publish", "Up/pkg", "Down"],
    )
    .await;
    failure(&output, "_aggregate already exists");
    server
        .verify()
        .expect("refuse before editing existing metadata");
}

#[tokio::test]
async fn aggregate_does_not_edit_metadata_when_an_aggregate_is_staged() {
    let head = r#"<directory name="pkg" rev="3" srcmd5="0123456789abcdef0123456789abcdef"><entry name="pkg.spec"/></directory>"#;
    let upload = r#"<directory name="pkg" rev="3" srcmd5="abcdef0123456789abcdef0123456789"><entry name="pkg.spec"/><entry name="_aggregate"/></directory>"#;
    let server = ScriptedServer::start([
        get("/source/Up/pkg/_meta", SOURCE),
        get("/source/Up/_meta", STANDARD_REPO),
        get("/source/Down/_meta", STANDARD_REPO),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg?rev=latest", head),
        get("/source/Down/pkg?rev=upload", upload),
    ])
    .await;
    let output = run(
        &server,
        &["aggregatepac", "--disable-publish", "Up/pkg", "Down"],
    )
    .await;
    failure(&output, "staged upload");
    server
        .verify()
        .expect("the stage check must refuse before editing package metadata");
}

#[tokio::test]
async fn aggregate_rechecks_for_a_stage_after_writing_metadata() {
    let head = r#"<directory name="pkg" rev="3" srcmd5="0123456789abcdef0123456789abcdef"><entry name="pkg.spec"/></directory>"#;
    let upload = r#"<directory name="pkg" rev="upload" srcmd5="abcdef0123456789abcdef0123456789"><entry name="pkg.spec"/><entry name="other.spec"/></directory>"#;
    let server = ScriptedServer::start([
        get("/source/Up/pkg/_meta", SOURCE),
        get("/source/Up/_meta", STANDARD_REPO),
        get("/source/Down/_meta", STANDARD_REPO),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg/_meta", TARGET),
        get("/source/Down/pkg?rev=latest", head),
        get("/source/Down/pkg?rev=upload", head),
        put(
            "/source/Down/pkg/_meta",
            r#"<package name="pkg" project="Down"><publish><disable/></publish></package>"#,
        ),
        get("/source/Down/pkg?rev=latest", head),
        get("/source/Down/pkg?rev=upload", upload),
    ])
    .await;
    let output = run(
        &server,
        &["aggregatepac", "--disable-publish", "Up/pkg", "Down"],
    )
    .await;
    failure(&output, "staged upload");
    failure(&output, "after updating target package metadata");
    server
        .verify()
        .expect("only metadata was written; the concurrent stage is preserved");
}
