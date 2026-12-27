use std::collections::BTreeMap;

use anyhow::{Context as _, Result, ensure};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    Api, Evidence, Osc, PACKAGE, Tools, assert_absent, canonical_xml, create_direct, mcp_text,
    observe_osc, observe_write, remove_project,
};

const READ: &str = "obsr_meta_read";
const WRITE: &str = "obsr_meta_write";
const XML: &str = "application/xml";
const ABSENT: &str = "\"0\"";
const NAME: &str = "Probe";
const BINARY: &str = "differential.rpm";
const EMPTY: &str = "<attributes/>";

async fn assert_xml(api: &Api<'_>, path: &str, expected: &str) -> Result<()> {
    let direct = api.get(path).await?;
    ensure!(
        canonical_xml(&direct.bytes, &[])? == expected,
        "authoritative attribute XML differs from expected state"
    );
    Ok(())
}

struct Target {
    paths: [String; 2],
    selector: Value,
}

impl Target {
    async fn readback(
        &self,
        api: &Api<'_>,
        tools: &Tools<'_>,
        expected: [&str; 2],
    ) -> Result<String> {
        let mcp_expected = canonical_xml(expected[0].as_bytes(), &[])?;
        let direct_expected = canonical_xml(expected[1].as_bytes(), &[])?;
        for (path, expected) in self.paths.iter().zip([&mcp_expected, &direct_expected]) {
            assert_xml(api, path, expected).await?;
        }

        let reply = tools.call(READ, self.selector.clone()).await?;
        let envelope = &reply["structuredContent"];
        let data = &envelope["data"];
        let text = mcp_text(data).context("missing MCP attribute XML")?;
        ensure!(
            envelope["truncated"] != true
                && envelope["next_cursor"].is_null()
                && data["byte_offset"].as_u64() == Some(0)
                && data["total_bytes"].as_u64() == Some(text.len() as u64),
            "incomplete MCP attribute XML"
        );
        ensure!(
            canonical_xml(text.as_bytes(), &[])? == mcp_expected,
            "MCP attribute XML differs from authoritative state"
        );
        let revision = envelope["revision"]
            .as_str()
            .context("missing MCP attribute revision")?;
        ensure!(
            revision.len() > 2 && revision.starts_with('"') && revision.ends_with('"'),
            "invalid MCP attribute revision"
        );
        Ok(revision.to_owned())
    }

    async fn absent(&self, api: &Api<'_>, tools: &Tools<'_>) -> Result<()> {
        for path in &self.paths {
            assert_absent(api, path).await?;
        }
        let response = tools.request(READ, &self.selector).await?;
        ensure!(
            response.upstream_status() == Some(404),
            "MCP did not report absent catalog metadata"
        );
        Ok(())
    }

    async fn write(
        &self,
        api: &Api<'_>,
        tools: &Tools<'_>,
        action: &str,
        method: Method,
        revision: &str,
        body: Option<[&str; 2]>,
    ) -> Result<()> {
        let mut args = self.selector.clone();
        args["action"] = json!(action);
        args["if_match"] = json!(revision);
        let direct_path = &self.paths[1];
        let (path, direct_body) = if let Some([mcp, direct]) = body {
            args["body"] = json!(mcp);
            (direct_path.as_str(), Some((XML, direct)))
        } else {
            (
                direct_path.strip_suffix("/_meta").unwrap_or(direct_path),
                None,
            )
        };
        tools.call(WRITE, args).await?;
        // These public XML endpoints do not expose/enforce MCP validators.
        // Their independently checked before/after state is the write oracle.
        api.body(method, path, direct_body).await?;
        Ok(())
    }
}

struct Catalog {
    target: Target,
    put: &'static str,
    delete: &'static str,
    initial: [String; 2],
    updated: [String; 2],
}

impl Catalog {
    async fn put(&self, api: &Api<'_>, tools: &Tools<'_>) -> Result<()> {
        self.target.absent(api, tools).await?;
        let initial = self.initial.each_ref().map(String::as_str);
        self.target
            .write(api, tools, self.put, Method::PUT, ABSENT, Some(initial))
            .await?;
        let revision = self.target.readback(api, tools, initial).await?;
        ensure!(
            revision != ABSENT,
            "present catalog metadata has no revision"
        );
        let updated = self.updated.each_ref().map(String::as_str);
        self.target
            .write(api, tools, self.put, Method::PUT, &revision, Some(updated))
            .await?;
        let after = self.target.readback(api, tools, updated).await?;
        ensure!(
            after != revision && after != ABSENT,
            "catalog revision did not advance"
        );
        Ok(())
    }

    async fn delete(&self, api: &Api<'_>, tools: &Tools<'_>) -> Result<()> {
        let revision = self
            .target
            .readback(api, tools, self.updated.each_ref().map(String::as_str))
            .await?;
        ensure!(
            revision != ABSENT,
            "present catalog metadata has no revision"
        );
        self.target
            .write(api, tools, self.delete, Method::DELETE, &revision, None)
            .await?;
        self.target.absent(api, tools).await
    }
}

#[derive(Clone, Copy)]
enum Scope {
    Project,
    Package,
    Binary,
}

impl Scope {
    const ALL: [Self; 3] = [Self::Project, Self::Package, Self::Binary];

    fn name(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Package => "package",
            Self::Binary => "binary",
        }
    }

    fn target(self, projects: [&str; 2], namespaces: [&str; 2], named: bool) -> Target {
        let suffix = if named { "_by_name" } else { "" };
        let mut selector = json!({
            "action": format!("show_{}_attributes{suffix}", self.name()), "project": projects[0],
        });
        if !matches!(self, Self::Project) {
            selector["package"] = json!(PACKAGE);
        }
        if matches!(self, Self::Binary) {
            selector["binary"] = json!(BINARY);
        }
        if named {
            selector["attribute"] = json!(format!("{}:{NAME}", namespaces[0]));
        }
        let paths = std::array::from_fn(|index| {
            let mut path = self.collection_path(projects[index]);
            if named {
                path.push_str(&format!("/{}:{NAME}", namespaces[index]));
            }
            path
        });
        Target { paths, selector }
    }

    fn collection_path(self, project: &str) -> String {
        match self {
            Self::Project => format!("/source/{project}/_attribute"),
            Self::Package => format!("/source/{project}/{PACKAGE}/_attribute"),
            Self::Binary => format!("/source/{project}/{PACKAGE}/{BINARY}/_attribute"),
        }
    }

    fn instance(self, namespace: &str, value: &str) -> String {
        let mut body = format!(r#"<attributes><attribute namespace="{namespace}" name="{NAME}""#);
        if matches!(self, Self::Binary) {
            body.push_str(" binary=\"");
            body.push_str(BINARY);
            body.push('"');
        }
        body.push_str("><value>");
        body.push_str(value);
        body.push_str("</value></attribute></attributes>");
        body
    }

    async fn exercise(
        self,
        api: &Api<'_>,
        tools: &Tools<'_>,
        projects: [&str; 2],
        namespaces: [&str; 2],
        evidence: &mut BTreeMap<String, Evidence>,
    ) {
        let collection = self.target(projects, namespaces, false);
        let named = self.target(projects, namespaces, true);
        let initial = namespaces.map(|ns| self.instance(ns, "initial"));
        let updated = namespaces.map(|ns| self.instance(ns, "updated"));
        let initial = initial.each_ref().map(String::as_str);
        let updated = updated.each_ref().map(String::as_str);
        let scope = self.name();
        let cases = [
            (
                false,
                format!("replace_{scope}_attributes"),
                Method::POST,
                [EMPTY; 2],
                Some(initial),
                initial,
            ),
            (
                true,
                format!("replace_{scope}_attributes_by_name"),
                Method::POST,
                initial,
                Some(updated),
                updated,
            ),
            (
                true,
                format!("delete_{scope}_attributes_by_name"),
                Method::DELETE,
                updated,
                None,
                [EMPTY; 2],
            ),
        ];
        for (by_name, action, method, before, body, after) in cases {
            let target = if by_name { &named } else { &collection };
            let outcome = async {
                let revision = target.readback(api, tools, before).await?;
                ensure!(revision != ABSENT, "missing revision for attribute write");
                target
                    .write(api, tools, &action, method, &revision, body)
                    .await?;
                let next = target.readback(api, tools, after).await?;
                ensure!(next != revision, "attribute revision did not advance");
                // A named result alone cannot establish the final state of the collection.
                if by_name {
                    collection.readback(api, tools, after).await?;
                }
                Ok(())
            }
            .await;
            observe_write(evidence, WRITE, &action, outcome);
        }
    }
}

async fn exercise_osc(
    api: &Api<'_>,
    osc: &Osc<'_>,
    project: &str,
    namespace: &str,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let mut cleanup = Ok(());
    let name = format!("{namespace}:{NAME}");
    let empty = canonical_xml(EMPTY.as_bytes(), &[])?;
    for (index, python) in [false, true].into_iter().enumerate() {
        let project = format!("{project}-attr-osc{}", index + 1);
        if let Err(error) = assert_absent(api, &format!("/source/{project}/_meta")).await {
            cleanup = cleanup.and(Err(error));
            continue;
        }
        if create_direct(api, &project).await.is_ok() {
            let cwd = osc.cwd(python);
            for scope in Scope::ALL {
                let path = scope.collection_path(&project);
                let named = format!("{path}/{name}");
                let mut args = vec!["meta", "attribute", &project];
                if !matches!(scope, Scope::Project) {
                    args.push(PACKAGE);
                }
                if matches!(scope, Scope::Binary) {
                    args.push(BINARY);
                }
                args.extend(["--attribute", &name]);
                let common = args.len();
                let replaced = async {
                    assert_xml(api, &path, &empty).await?;
                    args.extend(["--set", "initial"]);
                    osc.command(python, &cwd, &args).await?;
                    let initial = scope.instance(namespace, "initial");
                    let initial = canonical_xml(initial.as_bytes(), &[])?;
                    assert_xml(api, &path, &initial).await
                }
                .await;
                observe_osc(
                    evidence,
                    WRITE,
                    &format!("replace_{}_attributes", scope.name()),
                    index,
                    replaced.is_ok(),
                );
                let deleted = async {
                    // Establish the same deletion input independently of the CLI replace result.
                    let updated = scope.instance(namespace, "updated");
                    api.body(Method::POST, &named, Some((XML, &updated)))
                        .await?;
                    let updated = canonical_xml(updated.as_bytes(), &[])?;
                    assert_xml(api, &named, &updated).await?;
                    args.truncate(common);
                    args.push("--delete");
                    osc.command(python, &cwd, &args).await?;
                    assert_xml(api, &named, &empty).await?;
                    assert_xml(api, &path, &empty).await
                }
                .await;
                observe_osc(
                    evidence,
                    WRITE,
                    &format!("delete_{}_attributes_by_name", scope.name()),
                    index,
                    deleted.is_ok(),
                );
            }
        }
        cleanup = cleanup.and(remove_project(api, &project).await);
    }
    cleanup
}

async fn cleanup_namespace(api: &Api<'_>, name: &str) -> Result<()> {
    let path = format!("/attribute/{name}");
    let meta = format!("{path}/_meta");
    let status = api.request(Method::GET, &meta, None).await?.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(());
    }
    ensure!(
        status.is_success(),
        "attribute cleanup lookup HTTP {status}"
    );
    api.body(Method::DELETE, &path, None).await?;
    assert_absent(api, &meta).await
}

pub(super) async fn run(
    api: &Api<'_>,
    tools: &Tools<'_>,
    projects: [&str; 2],
    osc: Option<&Osc<'_>>,
    evidence: &mut BTreeMap<String, Evidence>,
) -> Result<()> {
    let id = Uuid::new_v4().simple();
    let namespaces = [format!("ObsrDiff{id}Mcp"), format!("ObsrDiff{id}Api")];
    let namespaces = namespaces.each_ref().map(String::as_str);
    let namespace = Catalog {
        target: Target {
            paths: namespaces.map(|ns| format!("/attribute/{ns}/_meta")),
            selector: json!({"action": "show_namespace", "namespace": namespaces[0]}),
        },
        put: "put_namespace",
        delete: "delete_namespace",
        initial: namespaces.map(|ns| format!(r#"<namespace name="{ns}"/>"#)),
        updated: namespaces.map(|ns| {
            format!(r#"<namespace name="{ns}"><modifiable_by user="admin"/></namespace>"#)
        }),
    };
    // Establish ownership before enabling out-of-band cleanup for this global catalog.
    for path in &namespace.target.paths {
        assert_absent(api, path).await?;
    }
    let definition = Catalog {
        target: Target {
            paths: namespaces.map(|ns| format!("/attribute/{ns}/{NAME}/_meta")),
            selector: json!({"action": "show_definition", "namespace": namespaces[0], "name": NAME}),
        },
        put: "put_definition",
        delete: "delete_definition",
        initial: namespaces.map(|ns| format!(r#"<definition namespace="{ns}" name="{NAME}"/>"#)),
        updated: namespaces.map(|ns| format!(
            r#"<definition namespace="{ns}" name="{NAME}"><description>Differential fixture</description><count>1</count></definition>"#
        )),
    };
    let outcome = namespace.put(api, tools).await;
    let namespace_ready = outcome.is_ok();
    observe_write(evidence, WRITE, namespace.put, outcome);
    let mut osc_cleanup = Ok(());
    if namespace_ready {
        let outcome = definition.put(api, tools).await;
        let definition_ready = outcome.is_ok();
        observe_write(evidence, WRITE, definition.put, outcome);
        if definition_ready {
            for scope in Scope::ALL {
                scope
                    .exercise(api, tools, projects, namespaces, evidence)
                    .await;
            }
            if let Some(osc) = osc {
                osc_cleanup = exercise_osc(api, osc, projects[1], namespaces[1], evidence).await;
            }
            observe_write(
                evidence,
                WRITE,
                definition.delete,
                definition.delete(api, tools).await,
            );
        }
        observe_write(
            evidence,
            WRITE,
            namespace.delete,
            namespace.delete(api, tools).await,
        );
    }
    let mcp_cleanup = cleanup_namespace(api, namespaces[0]).await;
    let direct_cleanup = cleanup_namespace(api, namespaces[1]).await;
    osc_cleanup.and(mcp_cleanup).and(direct_cleanup)
}
