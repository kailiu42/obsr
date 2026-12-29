//! Run against isolated services only:
//! `cargo test -p obsr-osc --test scc_policy_live -- --ignored --nocapture`.
//!
//! `OBSR_SCC_LIVE_API_URL`, `OBSR_SCC_LIVE_PROJECT`, `OBSR_SCC_LIVE_TARGET`
//! (`PROJECT/REPO/ARCH` configured on that project), `OBSR_SCC_LIVE_WRITE_TOKEN`
//! and `OBSR_SCC_LIVE_READ_TOKEN` target a dedicated project with no explicit
//! policy, all SCC capabilities, and separate write/read-only identities.
//! `OBSR_SCC_DISABLED_{API_URL,PROJECT,WRITE_TOKEN}` target a dedicated project
//! with no explicit policy and bounded mode disabled.
//! `OBSR_SCC_OLD_{API_URL,PROJECT,READ_TOKEN}` target a visible project on a
//! deployment without the SCC policy endpoint. Select individual test names
//! to use only the corresponding fixture. Do not commit bearer credentials.

use std::{env, fs, process::Output, sync::Arc, time::Duration};

use reqwest::{Client, StatusCode, header};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::process::Command;
use url::Url;

struct Project {
    client: Client,
    endpoint: Url,
    name: String,
    config: TempDir,
}

impl Project {
    fn from_env(prefix: &str) -> Self {
        let api = var(&format!("{prefix}_API_URL"));
        let name = var(&format!("{prefix}_PROJECT"));
        let mut endpoint = Url::parse(&api).expect("valid API URL");
        assert!(endpoint.username().is_empty() && endpoint.password().is_none());
        assert!(endpoint.query().is_none() && endpoint.fragment().is_none());
        let loopback_http = endpoint.scheme() == "http"
            && matches!(
                endpoint.host_str(),
                Some("localhost" | "127.0.0.1" | "[::1]")
            );
        assert!(
            endpoint.scheme() == "https" || loopback_http,
            "use HTTPS or loopback HTTP"
        );
        endpoint
            .path_segments_mut()
            .expect("hierarchical API URL")
            .pop_if_empty()
            .extend(["obsr", "v1", "projects", &name, "scc-policy"]);
        let config = tempfile::tempdir().expect("private test directory");
        fs::write(
            config.path().join("oscrc"),
            format!(
                "[general]\napiurl={api}\n[{api}]\nallow_http={}\noidc_token_store=file\n",
                u8::from(loopback_http)
            ),
        )
        .expect("write test config");
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .expect("independent HTTP client");
        Self {
            client,
            endpoint,
            name,
            config,
        }
    }

    async fn read(&self, token: &str) -> Value {
        let response = self
            .client
            .get(self.endpoint.clone())
            .bearer_auth(token)
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .expect("independent policy GET");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "independent policy GET failed"
        );
        let etag = response
            .headers()
            .get(header::ETAG)
            .expect("server ETag")
            .to_str()
            .expect("valid ETag header")
            .to_owned();
        assert!(etag.starts_with('"') && etag.ends_with('"') && etag.len() > 2);
        let mut body: Value =
            serde_json::from_slice(&response.bytes().await.expect("response body"))
                .expect("server policy JSON");
        body["etag"] = json!(etag);
        body
    }

    async fn run(&self, token: &str, operation: &str, options: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_osc"));
        command
            .env_clear()
            .env("HOME", self.config.path())
            .env("OSC_CONFIG", self.config.path().join("oscrc"))
            .env("XDG_STATE_HOME", self.config.path().join("state"))
            .env("OSC_ACCESS_TOKEN", token)
            .current_dir(self.config.path())
            .args(["scc-policy", operation, &self.name, "--json"])
            .args(options)
            .kill_on_drop(true);
        tokio::time::timeout(Duration::from_secs(30), command.output())
            .await
            .expect("osc scc-policy timed out")
            .expect("run osc scc-policy")
    }

    async fn success(&self, token: &str, operation: &str, options: &[&str]) -> Value {
        let output = self.run(token, operation, options).await;
        assert!(
            output.status.success(),
            "{operation}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "{operation}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let document: Value =
            serde_json::from_slice(&output.stdout).expect("single policy JSON object");
        assert_eq!(
            document,
            self.read(token).await,
            "{operation}: CLI result differs from independent GET"
        );
        document
    }

    async fn rejected(&self, token: &str, operation: &str, options: &[&str], diagnostic: &str) {
        let output = self.run(token, operation, options).await;
        assert!(
            !output.status.success(),
            "{operation} unexpectedly succeeded"
        );
        assert!(output.stdout.is_empty(), "{operation}: unexpected stdout");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.to_ascii_lowercase().contains(diagnostic),
            "{operation}: {stderr}"
        );
    }
}

fn var(key: &str) -> String {
    let value = env::var(key).unwrap_or_else(|_| panic!("set {key} before running this live test"));
    assert!(!value.is_empty(), "{key} must not be empty");
    value
}

fn assert_defaults(document: &Value) {
    assert_eq!(document["explicit"], json!({}));
    assert_eq!(
        document["effective"],
        json!({
            "mode": "legacy",
            "max_waves": 2,
            "on_limit": "held",
            "equivalence": "meta",
            "scope": "internal",
            "internal_edges": [],
            "downstream_edges": [],
            "required_local_producers": [],
        })
    );
}

async fn round_trip(project: &Project, write: &str, read: &str, target: &str) {
    let initial = project.success(read, "show", &[]).await;
    let stale = initial["etag"].as_str().expect("initial ETag");
    let internal = json!([{"target": target, "producer": "lib:runtime", "binary": "libdemo1", "consumer": "loop-member"}]);
    let downstream = json!([{"target": target, "producer": "lib:runtime", "binary": "libdemo1", "consumer": "downstream"}]);
    let seeds = json!([{"target": target, "producer": "lib:runtime"}]);
    let mut expected = json!({
        "mode": "bounded", "max_waves": 16, "on_limit": "discard",
        "equivalence": "rpm-interface-v1", "scope": "internal-and-downstream",
        "internal_edges": internal, "downstream_edges": downstream, "required_local_producers": seeds,
    });
    let full = project
        .success(
            write,
            "set",
            &[
                "--mode",
                "bounded",
                "--max-waves",
                "16",
                "--on-limit",
                "discard",
                "--equivalence",
                "rpm-interface-v1",
                "--scope",
                "internal-and-downstream",
                "--internal-edges",
                &internal.to_string(),
                "--downstream-edges",
                &downstream.to_string(),
                "--required-local-producers",
                &seeds.to_string(),
                "--if-match",
                stale,
            ],
        )
        .await;
    assert_eq!(full["explicit"], expected);
    assert_eq!(full["effective"], expected);
    assert_ne!(full["etag"], initial["etag"]);

    let single = project.success(write, "set", &["--max-waves", "1"]).await;
    expected["max_waves"] = json!(1);
    assert_eq!(single["explicit"], expected);
    assert_eq!(single["effective"], expected);
    let mut current = single;
    for (flag, field) in [
        ("--internal-edges", "internal_edges"),
        ("--downstream-edges", "downstream_edges"),
        ("--required-local-producers", "required_local_producers"),
    ] {
        current = project.success(write, "set", &[flag, "[]"]).await;
        expected[field] = json!([]);
        assert_eq!(current["explicit"], expected);
        assert_eq!(current["effective"], expected);
    }

    project
        .rejected(
            write,
            "set",
            &["--max-waves", "3", "--if-match", stale],
            "show",
        )
        .await;
    assert_eq!(project.read(write).await, current);
    project
        .rejected(write, "reset", &["--if-match", stale], "show")
        .await;
    assert_eq!(project.read(write).await, current);
    project
        .rejected(read, "set", &["--max-waves", "3"], "permission denied")
        .await;
    assert_eq!(project.read(write).await, current);
    project
        .rejected(read, "reset", &[], "permission denied")
        .await;
    assert_eq!(project.read(write).await, current);

    let current_tag = current["etag"].as_str().expect("current ETag");
    let reset = project
        .success(write, "reset", &["--if-match", current_tag])
        .await;
    assert_defaults(&reset);
    assert_ne!(reset["etag"], current["etag"]);
}

#[tokio::test]
#[ignore = "requires isolated OBSR API and dedicated project with write/read-only tokens"]
async fn live_policy_round_trip() {
    let project = Arc::new(Project::from_env("OBSR_SCC_LIVE"));
    let write = Arc::<str>::from(var("OBSR_SCC_LIVE_WRITE_TOKEN"));
    let read = var("OBSR_SCC_LIVE_READ_TOKEN");
    let target = var("OBSR_SCC_LIVE_TARGET");
    assert!(
        write.as_ref() != read,
        "use separate write and read-only identities"
    );
    assert!(
        target
            .split_once('/')
            .is_some_and(|(name, _)| name == project.name)
    );
    assert_defaults(&project.read(&write).await);
    let round_trip_project = Arc::clone(&project);
    let round_trip_writer = Arc::clone(&write);
    let result = tokio::spawn(async move {
        round_trip(&round_trip_project, &round_trip_writer, &read, &target).await;
    })
    .await;
    if let Err(failure) = result {
        // Use the independent client for cleanup so a defective osc cannot
        // leave the dedicated fixture modified. Do not retry a concurrent write.
        let current = project.read(&write).await;
        if current["explicit"] != json!({}) {
            let cleanup = project
                .client
                .put(project.endpoint.clone())
                .bearer_auth(write.as_ref())
                .header(
                    header::IF_MATCH,
                    current["etag"].as_str().expect("cleanup ETag"),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body("{}")
                .send()
                .await;
            if !cleanup.is_ok_and(|response| response.status() == StatusCode::OK) {
                eprintln!(
                    "live SCC fixture cleanup failed; reset the dedicated project before rerunning"
                );
            }
        }
        std::panic::resume_unwind(failure.into_panic());
    }
}

#[tokio::test]
#[ignore = "requires isolated OBSR API with bounded SCC capability disabled"]
async fn live_disabled_capability_does_not_mutate_policy() {
    let project = Project::from_env("OBSR_SCC_DISABLED");
    let write = var("OBSR_SCC_DISABLED_WRITE_TOKEN");
    let initial = project.read(&write).await;
    assert_defaults(&initial);
    project
        .rejected(
            &write,
            "set",
            &["--mode", "bounded"],
            "scc_capability_unavailable",
        )
        .await;
    assert_eq!(project.read(&write).await, initial);
}

#[tokio::test]
#[ignore = "requires older API without SCC policy endpoint"]
async fn live_old_api_reports_policy_endpoint_unavailable() {
    let project = Project::from_env("OBSR_SCC_OLD");
    let read = var("OBSR_SCC_OLD_READ_TOKEN");
    project.rejected(&read, "show", &[], "support").await;
}
