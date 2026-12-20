use std::fs;
use std::process::Output;

use obsr_osc_core::testing::{ScriptedServer, ScriptedStep};
use tokio::process::Command;

const EMPTY: &str = r#"<collection matches="0"/>"#;

async fn invoke(server: &ScriptedServer, args: &[&str]) -> Output {
    let dir = tempfile::tempdir().expect("temporary working directory");
    let config = dir.path().join("oscrc");
    let url = server.uri();
    fs::write(
        &config,
        format!("[general]\napiurl={url}\n[{url}]\nallow_http=1\noidc_token_store=file\n"),
    )
    .expect("write oscrc");

    let result = Command::new(env!("CARGO_BIN_EXE_osc"))
        .env_clear()
        .env("HOME", dir.path())
        .env("OSC_CONFIG", config)
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .current_dir(dir.path())
        .args(args)
        .kill_on_drop(true)
        .output()
        .await
        .expect("run osc");
    server.verify().expect("match the HTTP exchanges");
    result
}

fn search(resource: &str, predicate: &str, body: &str) -> ScriptedStep {
    ScriptedStep::new(
        "GET",
        &format!("/search/{resource}?match={predicate}"),
        200,
        body,
    )
}

fn stdout(result: Output) -> String {
    assert!(
        result.status.success(),
        "osc failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).expect("stdout is UTF-8")
}

#[tokio::test]
async fn default_search_queries_projects_then_packages_and_sorts_each_table() {
    let predicate = "@name = 'osc' or title = 'osc' or description = 'osc'";
    let server = ScriptedServer::start([
        search(
            "project",
            predicate,
            r#"<collection matches="2"><project name="Z"/><project name="A"/></collection>"#,
        ),
        search(
            "package",
            predicate,
            r#"<collection matches="3"><package project="Z" name="a"/><package project="A" name="z"/><package project="A" name="a"/></collection>"#,
        ),
    ])
    .await;
    assert_eq!(
        stdout(invoke(&server, &["search", "osc"]).await),
        concat!(
            "####################################################################\n",
            "matches for 'osc' in projects:\n\n",
            "# Project\nA\nZ\n",
            "####################################################################\n",
            "matches for 'osc' in packages:\n\n",
            "# Project  # Package\nA          a\nA          z\nZ          a\n",
        ),
    );
}

#[tokio::test]
async fn substring_combines_requested_fields_and_attribute_without_escaping_wildcards() {
    let server = ScriptedServer::start([search(
        "package",
        r#"(contains(title, "O'Reilly%252F_ %2B%26") or contains(description, "O'Reilly%252F_ %2B%26") or contains(@name, "O'Reilly%252F_ %2B%26")) and attribute/@name = 'NS:A"B'"#,
        r#"<collection matches="1"><package project="P" name="osc"><title> A &amp; B </title></package></collection>"#,
    )])
    .await;
    assert_eq!(
        stdout(
            invoke(
                &server,
                &[
                    "se",
                    "--package",
                    "--title",
                    "--description",
                    "--substring",
                    "--limit-to-attribute",
                    "NS:A\"B",
                    "--verbose",
                    "--csv",
                    "O'Reilly%2F_ +&",
                ],
            )
            .await,
        ),
        "P|osc|A & B\n",
    );
}

#[tokio::test]
async fn group_and_person_roles_bind_identity_and_role_to_one_assignment() {
    for (args, predicate, expected) in [
        (
            &["search", "--maintainer", "-a", "NS:Visible", "group:team"][..],
            "group[@groupid = 'team' and @role = 'maintainer'] and attribute/@name = 'NS:Visible'",
            "team (maintainer)",
        ),
        (
            &["search", "--bugowner", "person:alice"][..],
            "person[@userid = 'alice' and @role = 'bugowner']",
            "alice (bugowner)",
        ),
    ] {
        let server = ScriptedServer::start([
            search("project", predicate, EMPTY),
            search("package", predicate, EMPTY),
        ])
        .await;
        assert_eq!(
            stdout(invoke(&server, args).await),
            format!(
                "No matches found for '{expected}' in projects\nNo matches found for '{expected}' in packages\n",
            ),
        );
    }
}

#[tokio::test]
async fn attribute_only_search_uses_existence_instead_of_default_text_fields() {
    let predicate = "attribute/@name = 'NS:Visible'";
    let server = ScriptedServer::start([
        search("project", predicate, EMPTY),
        search("package", predicate, EMPTY),
    ])
    .await;
    assert_eq!(
        stdout(invoke(&server, &["search", "-a", "NS:Visible", "osc"]).await),
        "No matches found for 'osc' in projects\nNo matches found for 'osc' in packages\n",
    );
}

#[tokio::test]
async fn explicit_scope_keeps_the_name_or_role_grouping_when_filtering_by_attribute() {
    let server = ScriptedServer::start([search(
        "project",
        "(((@name = 'team') and person/@role = 'maintainer') or person[@userid = 'team' and @role = 'maintainer']) and attribute/@name = 'NS:Visible'",
        r#"<collection matches="1"><project name="P"/></collection>"#,
    )])
    .await;
    assert_eq!(
        stdout(
            invoke(
                &server,
                &[
                    "search",
                    "--project",
                    "--maintainer",
                    "--limit-to-attribute",
                    "NS:Visible",
                    "team",
                ],
            )
            .await,
        ),
        "matches for 'team (maintainer)' in projects:\n\n# Project\nP\n",
    );
}

#[tokio::test]
async fn binary_alias_and_implicit_scope_distinguish_version_from_version_release() {
    let server = ScriptedServer::start([search(
        "published/binary/id",
        "@name = 'osc' and path/@project = 'Base:Project' and @version = '1.2'",
        r#"<collection matches="2" limited="true"><binary name="osc" project="Z" package="osc" filepath="Z/osc.rpm"/><binary name="osc" project="A" package="osc" filepath="A/osc.rpm"/></collection>"#,
    )])
    .await;
    assert_eq!(
        stdout(
            invoke(
                &server,
                &[
                    "bse",
                    "--baseproject",
                    "Base:Project",
                    "--binaryversion",
                    "1.2-",
                    "--csv",
                    "osc",
                ],
            )
            .await,
        ),
        "A|osc|A/osc.rpm\nZ|osc|Z/osc.rpm\n",
    );

    let server = ScriptedServer::start([search(
        "published/binary/id",
        "@name = 'osc' and @versrel = '1.2-4'",
        EMPTY,
    )])
    .await;
    assert_eq!(
        stdout(invoke(&server, &["search", "--binaryversion", "1.2-4", "osc"]).await),
        "No matches found for 'osc' in published/binary/ids\n",
    );
}

#[tokio::test]
async fn published_binaries_without_a_source_package_keep_their_filepath_column() {
    let server = ScriptedServer::start([search(
        "published/binary/id",
        "@name = 'osc'",
        r#"<collection matches="1"><binary name="osc" project="P" repository="standard" filepath="P/osc.rpm"/></collection>"#,
    )])
    .await;
    assert_eq!(
        stdout(invoke(&server, &["bse", "--verbose", "--csv", "osc"]).await),
        "P|-|standard|-|-|-|P/osc.rpm\n",
    );
}

#[tokio::test]
async fn source_version_uses_the_latest_history_entry_and_preserves_empty_project_output() {
    let predicate = "@name = 'osc' or title = 'osc' or description = 'osc'";
    let server = ScriptedServer::start([
        search("project", predicate, EMPTY),
        search(
            "package",
            predicate,
            r#"<collection matches="1"><package project="P" name="osc"/></collection>"#,
        ),
        ScriptedStep::new(
            "GET",
            "/source/P/osc/_history",
            200,
            concat!(
                "<revisionlist>",
                r#"<revision rev="2"><srcmd5>d41d8cd98f00b204e9800998ecf8427e</srcmd5><version>1.0</version><time>17</time><user>alice</user></revision>"#,
                r#"<revision rev="1"><srcmd5>00000000000000000000000000000000</srcmd5><version>0.9</version><time>15</time><user>alice</user></revision>"#,
                "</revisionlist>",
            ),
        ),
    ])
    .await;
    assert_eq!(
        stdout(invoke(&server, &["search", "-V", "--csv", "osc"]).await),
        "No matches found for 'osc' in projects\nP|osc|1.0|2|d41d8cd98f00b204e9800998ecf8427e\n",
    );
}

#[tokio::test]
async fn invalid_combinations_fail_before_sending_search_requests() {
    for (args, message) in [
        (
            &["search", "a'\"b"][..],
            "search values cannot contain both single and double quotes",
        ),
        (
            &["search", "--exact", "--substring", "osc"][..],
            "'--substring' and '--exact' are mutually exclusive",
        ),
        (
            &["bse", "--limit-to-attribute", "NS:Flag", "osc"][..],
            "binary search cannot filter by",
        ),
    ] {
        let server = ScriptedServer::start([]).await;
        let result = invoke(&server, args).await;
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stderr.contains(message), "{stderr}");
    }
}

#[tokio::test]
async fn http_failure_is_not_reported_as_an_empty_search() {
    let server = ScriptedServer::start([ScriptedStep::new(
        "GET",
        "/search/project?match=@name = 'osc'",
        400,
        r#"<status code="illegal_xpath_error"><summary>Illegal XPath</summary></status>"#,
    )])
    .await;
    let result = invoke(&server, &["search", "--project", "osc"]).await;
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("Illegal XPath"), "{stderr}");
}
