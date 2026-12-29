mod auth;
mod client;
mod diag;
mod differential;
mod egress;
mod handoff;
mod inventory;
mod lifecycle;
mod matrix;
mod native;
mod protocol;
mod report;
mod sdk;
mod transfer;
mod write_deadline;

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use clap::{Subcommand, ValueEnum};
use serde_json::{Value, json};

use self::{
    auth::{Audience, Authority, Role},
    client::Client,
    egress::Trace,
};

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Reconcile the frozen contract inventory and QA requirements without an OBSR server.
    Inventory,
    /// Exercise one deployment phase in the disposable MCP environment.
    Run {
        #[arg(long)]
        phase: Stage,
    },
    /// Select the owned native fixture pool for an osc comparison project.
    FixturePolicy {
        project: String,
        #[arg(long)]
        debian: bool,
    },
    /// Mint the disposable API setup credential for a pipe, never a terminal.
    FixtureAdminToken,
    /// Compare the business operations without running unrelated build or fault phases.
    Compare {
        #[arg(long)]
        readonly: bool,
    },
    /// Exercise Gateway rejection of an unrecognized HTTP Host.
    GatewayHost,
    /// Verify cancellation while a real read is still waiting upstream.
    CancelStream,
    /// Verify the unknown outcome of a delivered write whose reply times out.
    WriteDeadline,
    /// Verify actual read-only upstream requests against captured trace IDs.
    Egress {
        #[arg(long, value_enum)]
        phase: ReadStage,
    },
    /// Verify the listener trace for independently observed native diagnostics.
    NativeEgress {
        #[arg(long, value_enum)]
        phase: NativeStage,
    },
    /// Combine evidence; fail for any missing or unsuccessful phase.
    Summarize,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum ReadStage {
    Both,
    Readonly,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum NativeStage {
    FaultsBaseline,
    DevAdmin,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Stage {
    Both,
    Debian,
    Readonly,
    Dev,
    Faults,
    Ingress,
    Disabled,
}

pub(crate) async fn execute(command: Command, root: &Path, report: &Path) -> Result<()> {
    let root = root.canonicalize().context("resolve compat-qa root")?;
    let workspace = root
        .ancestors()
        .nth(2)
        .context("compat-qa must be inside the workspace")?;
    match command {
        Command::Inventory => inventory::run(workspace, &report.join("inventory-diff.json")),
        Command::Run { phase } => run(phase, workspace, report).await,
        Command::FixturePolicy { project, debian } => {
            let fixture = required("OBSR_MCP_PROJECT")?;
            let (suffix, isolation, pool) = if debian {
                ("deb", "any", "qa-pod-worker")
            } else {
                ("rpm", "kvm", "qa-kvm")
            };
            ensure!(
                fixture.strip_prefix("obsr-mcp-").is_some_and(|suffix| {
                    suffix.len() == 16 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                }) && project == format!("{fixture}:rust-{suffix}"),
                "refusing to change a project outside this fixture"
            );
            let ca = std::env::var_os("OBSR_MCP_CA").map(PathBuf::from);
            let client = Client::new(&required("OBSR_MCP_URL")?, ca.as_deref())?;
            let admin = Authority::from_env()?
                .human(Role::Admin, Audience::ReadWrite)
                .await?;
            lifecycle::project_worker(
                &lifecycle::Tools::new(&client, admin.token(), "/"),
                &project,
                isolation,
                pool,
            )
            .await
        }
        Command::FixtureAdminToken => {
            use std::os::unix::fs::FileTypeExt as _;

            ensure!(
                std::fs::metadata("/dev/stdout")?.file_type().is_fifo(),
                "fixture token must be consumed through a pipe"
            );
            let admin = Authority::from_env()?
                .human(Role::Admin, Audience::Api)
                .await?;
            println!("{}", admin.token());
            Ok(())
        }
        Command::GatewayHost => {
            let ca = std::env::var_os("OBSR_MCP_CA").map(PathBuf::from);
            let client = Client::new(&required("OBSR_MCP_URL")?, ca.as_deref())?;
            let mut phase = report::Phase::new("gateway-host".to_owned());
            phase.observe("unrecognized-host", protocol::gateway_host(&client).await);
            phase.finish(report)
        }
        Command::CancelStream => {
            let ca = std::env::var_os("OBSR_MCP_CA").map(PathBuf::from);
            let client = Client::new(&required("OBSR_MCP_URL")?, ca.as_deref())?;
            let authority = Authority::from_env()?;
            protocol::cancel_stream(&client, &authority, report).await
        }
        Command::WriteDeadline => write_deadline::run(report).await,
        Command::Compare { readonly } => {
            let ca = std::env::var_os("OBSR_MCP_CA").map(PathBuf::from);
            let client = Client::new(&required("OBSR_MCP_URL")?, ca.as_deref())?;
            let authority = Authority::from_env()?;
            let admin = authority.human(Role::Admin, Audience::ReadOnly).await?;
            let about = egress_about(&client, admin.token()).await;
            let comparison = differential::run(
                &client,
                &authority,
                &required("OBSR_MCP_PROJECT")?,
                report,
                readonly,
            )
            .await;
            let phase = if readonly { "readonly" } else { "both" };
            let traces = about.and_then(|about| write_egress(phase, about, report));
            match (comparison, traces) {
                (Err(error), Err(trace)) => {
                    Err(error.context(format!("egress collection failed: {trace:#}")))
                }
                (result, traces) => result.and(traces),
            }
        }
        Command::Egress { phase } => {
            let logs = PathBuf::from(required("OBSR_MCP_EGRESS_LOG")?);
            let result = egress::verify(
                report,
                match phase {
                    ReadStage::Both => "both",
                    ReadStage::Readonly => "readonly",
                },
                &logs,
            );
            if matches!(phase, ReadStage::Both) {
                let mut race = report::Phase::new("conditional-race".to_owned());
                race.observe(
                    "independent-precondition-status",
                    differential::verify_conditional_race(report, &logs),
                );
                let race = race.finish(report);
                result.and(race)
            } else {
                result
            }
        }
        Command::NativeEgress { phase } => native::verify(
            report,
            match phase {
                NativeStage::FaultsBaseline => "faults-baseline",
                NativeStage::DevAdmin => "dev-admin",
            },
            &PathBuf::from(required("OBSR_MCP_EGRESS_LOG")?),
        ),
        Command::Summarize => {
            inventory::run(workspace, &report.join("inventory-diff.json"))?;
            report::summarize(report)
        }
    }
}

fn required(name: &str) -> Result<String> {
    std::env::var(name).with_context(|| format!("missing {name}"))
}

async fn run(stage: Stage, root: &Path, evidence: &Path) -> Result<()> {
    let ca = std::env::var_os("OBSR_MCP_CA").map(PathBuf::from);
    let client = Client::new(&required("OBSR_MCP_URL")?, ca.as_deref())?;
    match stage {
        Stage::Faults => faults(&client, evidence).await,
        _ => {
            let authority = Authority::from_env()?;
            match stage {
                Stage::Both => both(&client, &authority, root, evidence).await,
                Stage::Debian => {
                    let mut phase = report::Phase::new("debian".to_owned());
                    artifact_lifecycle(&client, &authority, evidence, &mut phase, true).await?;
                    phase.finish(evidence)
                }
                Stage::Readonly => {
                    let mut phase = report::Phase::new("readonly".to_owned());
                    let admin = authority.human(Role::Admin, Audience::ReadOnly).await?;
                    let about = egress_about(&client, admin.token()).await;
                    phase.observe(
                        "routes",
                        protocol::routes(&client, None, Some(admin.token())).await,
                    );
                    phase.observe(
                        "catalog",
                        catalog(&client, root, "/readonly", admin.token(), true, false).await,
                    );
                    phase.observe(
                        "permissions",
                        permissions(&client, &authority, "readonly", evidence).await,
                    );
                    phase.observe(
                        "differential",
                        differential::run(
                            &client,
                            &authority,
                            &required("OBSR_MCP_PROJECT")?,
                            evidence,
                            true,
                        )
                        .await,
                    );
                    phase.observe(
                        "trace-capture",
                        about.and_then(|trace| write_egress("readonly", trace, evidence)),
                    );
                    phase.finish(evidence)
                }
                Stage::Dev => {
                    let grant = required("OBSR_MCP_DEV_GRANT")?;
                    ensure!(
                        matches!(grant.as_str(), "alice" | "admin"),
                        "invalid diagnostic grant stage"
                    );
                    let name = format!("dev-{grant}");
                    let mut phase = report::Phase::new(name.clone());
                    phase.observe(
                        "permissions",
                        permissions(&client, &authority, &name, evidence).await,
                    );
                    let admin = authority.human(Role::Admin, Audience::ReadOnly).await?;
                    phase.observe(
                        "catalog",
                        catalog(
                            &client,
                            root,
                            "/readonly",
                            admin.token(),
                            true,
                            grant == "admin",
                        )
                        .await,
                    );
                    if grant == "admin" {
                        let mut proofs = Vec::new();
                        phase.observe(
                            "deep-diagnostics",
                            diag::dev(&client, admin.token(), &mut proofs).await,
                        );
                        phase.observe(
                            "kubernetes-diagnostics",
                            async {
                                let admin =
                                    authority.human(Role::Admin, Audience::ReadWrite).await?;
                                diag::dev_kube(&client, admin.token(), &mut proofs).await
                            }
                            .await,
                        );
                        native::write(evidence, "dev-admin", &proofs)?;
                    }
                    phase.finish(evidence)
                }
                Stage::Ingress => {
                    let mut phase = report::Phase::new("ingress".to_owned());
                    let write = authority.human(Role::Alice, Audience::ReadWrite).await?;
                    let read = authority.human(Role::Alice, Audience::ReadOnly).await?;
                    phase.observe(
                        "routes",
                        protocol::routes(&client, Some(write.token()), Some(read.token())).await,
                    );
                    phase.finish(evidence)
                }
                Stage::Disabled => {
                    let mut phase = report::Phase::new("disabled".to_owned());
                    phase.observe(
                        "removed-routes",
                        protocol::routes(&client, None, None).await,
                    );
                    phase.observe("web-and-api", original_routes(&client, &authority).await);
                    phase.finish(evidence)
                }
                Stage::Faults => unreachable!("handled above"),
            }
        }
    }
}

async fn permissions(
    client: &Client,
    authority: &Authority,
    phase: &str,
    evidence: &Path,
) -> Result<()> {
    let rows = matrix::run(client, authority, phase).await?;
    report::write(evidence, &format!("matrix-{phase}.json"), &rows)
}

async fn original_routes(client: &Client, authority: &Authority) -> Result<()> {
    let token = authority.human(Role::Alice, Audience::Api).await?;
    let url = authority.api_url("/source")?;
    client
        .http()
        .get(url)
        .bearer_auth(token.token())
        .send()
        .await?
        .error_for_status()?;
    let session = authority.bff(Role::Alice).await?;
    let result: Value = session
        .http()
        .get(session.url("/ui-api/v1/session")?)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        result["user"]["login"] == "alice",
        "Web session is not authenticated as Alice"
    );
    Ok(())
}

async fn egress_about(client: &Client, token: &str) -> Result<Trace> {
    let reply = about(client, "/readonly", token).await?;
    reply.data()?;
    Ok(Trace {
        id: reply.trace()?,
        read: Some("/internal/mcp/v1/ro/instance/about".to_owned()),
    })
}

fn write_egress(name: &str, about: Trace, evidence: &Path) -> Result<()> {
    let mut traces: Vec<Trace> =
        report::read(evidence, &format!("differential-egress-{name}.json"))?;
    traces.push(about);
    report::write(evidence, &format!("egress-{name}.json"), &traces)
}

async fn about(client: &Client, path: &str, token: &str) -> Result<client::Reply> {
    client
        .rpc(
            path,
            Some(token),
            "tools/call",
            json!({
                "name": "obsr_instance_read", "arguments": {"action":"about"}
            }),
        )
        .await
}

async fn catalog(
    client: &Client,
    root: &Path,
    path: &str,
    token: &str,
    read_only: bool,
    dev: bool,
) -> Result<()> {
    let expected = inventory::expected_actions(root, read_only, true, dev)?;
    let mut seen = BTreeMap::new();
    let mut cursor: Option<String> = None;
    let mut cursors = BTreeSet::new();
    loop {
        let params = cursor
            .as_ref()
            .map_or_else(|| json!({}), |v| json!({"cursor":v}));
        let response = client.rpc(path, Some(token), "tools/list", params).await?;
        let result = response.body.get("result").context("catalog RPC failed")?;
        let tools = result["tools"].as_array().context("missing tools array")?;
        ensure!(
            tools.len() <= protocol::PAGE_SIZE,
            "overlong MCP catalog page"
        );
        for tool in tools {
            let name = tool["name"].as_str().context("missing catalog tool name")?;
            ensure!(expected.contains_key(name), "unexpected tool {name}");
            let actions = tool["inputSchema"]["properties"]["action"]["enum"]
                .as_array()
                .context("missing catalog action enum")?;
            let entries = actions
                .iter()
                .map(|action| {
                    action
                        .as_str()
                        .map(str::to_owned)
                        .context("invalid catalog action")
                })
                .collect::<Result<BTreeSet<_>>>()?;
            ensure!(
                entries.len() == actions.len(),
                "duplicate catalog actions for {name}"
            );
            ensure!(
                seen.insert(name.to_owned(), entries).is_none(),
                "duplicate tool {name}"
            );
        }
        let Some(next) = result["nextCursor"].as_str() else {
            break;
        };
        ensure!(
            tools.len() == protocol::PAGE_SIZE,
            "short catalog page has a cursor"
        );
        ensure!(
            cursors.insert(next.to_owned()) && seen.len() < expected.len(),
            "catalog pagination loop"
        );
        cursor = Some(next.to_owned());
    }
    let changed: Vec<_> = expected
        .iter()
        .filter_map(|(name, required)| (seen.get(name) != Some(required)).then_some(name.as_str()))
        .collect();
    ensure!(
        changed.is_empty(),
        "runtime catalog does not match contract: {}",
        changed.join(", ")
    );
    Ok(())
}

async fn both(client: &Client, auth: &Authority, root: &Path, evidence: &Path) -> Result<()> {
    let project = required("OBSR_MCP_PROJECT")?;
    let api = required("OBSR_MCP_API_URL")?;
    let stage = std::env::var("OBSR_MCP_BOTH_STAGE").unwrap_or_default();
    if !stage.is_empty() {
        let mut phase = report::Phase::new(format!("both-{stage}"));
        phase.observe(
            "expiry",
            expiration(client, auth, &api, &project, &stage).await,
        );
        return phase.finish(evidence);
    }
    let mut phase = report::Phase::new("both".to_owned());
    let writer = auth.human(Role::Alice, Audience::ReadWrite).await?;
    let reader = auth.human(Role::Alice, Audience::ReadOnly).await?;
    let bob = auth.human(Role::Bob, Audience::ReadOnly).await?;
    let admin = auth.human(Role::Admin, Audience::ReadOnly).await?;
    let about = egress_about(client, admin.token()).await;
    phase.observe(
        "protocol",
        protocol::run(client, writer.token(), reader.token()).await,
    );
    phase.observe(
        "cross-subject-cursor",
        protocol::cross_subject(client, reader.token(), bob.token()).await,
    );
    phase.observe(
        "sdk",
        sdk::run(client, writer.token(), reader.token()).await,
    );

    let admin_rw = auth.human(Role::Admin, Audience::ReadWrite).await?;
    let admin_ro = auth.human(Role::Admin, Audience::ReadOnly).await?;
    phase.observe(
        "rw-catalog",
        catalog(client, root, "/", admin_rw.token(), false, false).await,
    );
    phase.observe(
        "ro-catalog",
        catalog(client, root, "/readonly", admin_ro.token(), true, false).await,
    );
    let alice_api = auth.human(Role::Alice, Audience::Api).await?;
    let bob_api = auth.human(Role::Bob, Audience::Api).await?;
    let admin_api = auth.human(Role::Admin, Audience::Api).await?;
    phase.observe(
        "handoff-and-confirmation",
        handoff::run(
            client,
            &api,
            writer.token(),
            alice_api.token(),
            bob_api.token(),
            admin_rw.token(),
            &project,
        )
        .await,
    );
    phase.observe(
        "transfers",
        transfer::run(
            client,
            &api,
            admin_rw.token(),
            admin_api.token(),
            bob_api.token(),
            &project,
        )
        .await,
    );
    phase.observe(
        "differential",
        differential::run(client, auth, &project, evidence, false).await,
    );
    artifact_lifecycle(client, auth, evidence, &mut phase, false).await?;
    phase.observe(
        "trace-capture",
        about.and_then(|trace| write_egress("both", trace, evidence)),
    );
    phase.observe(
        "permissions",
        permissions(client, auth, "both", evidence).await,
    );
    let admin_ro = auth.human(Role::Admin, Audience::ReadOnly).await?;
    phase.observe(
        "diagnostic-quota",
        protocol::diagnostic_quota(client, admin_ro.token()).await,
    );
    phase.finish(evidence)
}

async fn artifact_lifecycle(
    client: &Client,
    auth: &Authority,
    evidence: &Path,
    phase: &mut report::Phase,
    debian: bool,
) -> Result<()> {
    let project = required("OBSR_MCP_PROJECT")?;
    let builder = auth.human(Role::Admin, Audience::ReadWrite).await?;
    let mut artifact_checks = lifecycle::ArtifactChecks {
        authority: auth,
        report: evidence,
        results: Vec::new(),
    };
    phase.observe(
        if debian {
            "debian-lifecycle"
        } else {
            "rpm-lifecycle"
        },
        lifecycle::run(
            client,
            builder.token(),
            &project,
            &mut artifact_checks,
            debian,
        )
        .await,
    );
    for (case, result) in artifact_checks.results {
        phase.observe(case, result);
    }
    Ok(())
}

fn private_file(name: &str) -> Result<PathBuf> {
    Ok(PathBuf::from(required("OBSR_MCP_ARTIFACT_DIR")?).join(name))
}

fn private_write(name: &str, value: &str) -> Result<()> {
    let path = private_file(name)?;
    let mut file = tempfile::NamedTempFile::new_in(path.parent().context("private parent")?)?;
    file.write_all(value.as_bytes())?;
    file.persist(path)?;
    Ok(())
}

fn private_read(name: &str) -> Result<String> {
    std::fs::read_to_string(private_file(name)?).context("read private phase state")
}

async fn expiration(
    client: &Client,
    auth: &Authority,
    api: &str,
    project: &str,
    stage: &str,
) -> Result<()> {
    let token = auth.human(Role::Alice, Audience::ReadWrite).await?;
    match stage {
        "prepare" => {
            let id = handoff::start_expiry(client, token.token()).await?;
            private_write("handoff-id", &id)?;
            let id = transfer::start_expiry(client, token.token(), project).await?;
            private_write("upload-id", &id)
        }
        "verify-expiration" => {
            let api_token = auth.human(Role::Alice, Audience::Api).await?;
            let id = private_read("handoff-id")?;
            let handoff =
                handoff::verify_expiry(client, api, token.token(), api_token.token(), &id).await;
            let id = private_read("upload-id")?;
            let transfer = transfer::verify_expiry(client, token.token(), project, &id).await;
            handoff.and(transfer)
        }
        _ => bail!("invalid both substage"),
    }
}

async fn faults(client: &Client, evidence: &Path) -> Result<()> {
    let stage = required("OBSR_MCP_FAULT")?;
    let mut phase = report::Phase::new(format!("faults-{stage}"));
    match stage.as_str() {
        "api" | "keycloak-warm" | "keycloak-cold" => {
            let rw = private_read("fault-rw.token")?;
            let ro = private_read("fault-ro.token")?;
            let warm = stage == "keycloak-warm";
            for (path, name, token, other) in [("/", "rw", &rw, &ro), ("/readonly", "ro", &ro, &rw)]
            {
                let result = async {
                    ensure!(
                        !auth::access_near_expiry(token)?,
                        "fault fixture token expired or too close to expiry"
                    );
                    let reply = about(client, path, token).await?;
                    let expected = if warm {
                        reqwest::StatusCode::OK
                    } else {
                        reqwest::StatusCode::SERVICE_UNAVAILABLE
                    };
                    ensure!(
                        reply.status == expected,
                        "expected HTTP {expected}, got {}",
                        reply.status
                    );
                    if warm {
                        protocol::check_about(
                            reply.body["result"]["isError"].as_bool(),
                            &reply.body["result"]["structuredContent"],
                        )?;
                    }
                    Ok(())
                }
                .await;
                phase.observe(name, result);
                if warm {
                    let result = async {
                        let reply = about(client, path, other).await?;
                        ensure!(
                            reply.status == reqwest::StatusCode::UNAUTHORIZED,
                            "wrong audience: expected HTTP 401, got {}",
                            reply.status
                        );
                        Ok(())
                    }
                    .await;
                    phase.observe(&format!("{name}-wrong-audience"), result);
                }
            }
        }
        "keycloak-prepare" | "keycloak-recovered" => {
            let result = async {
                let auth = Authority::from_env()?;
                let rw = auth.human(Role::Admin, Audience::ReadWrite).await?;
                let ro = auth.human(Role::Admin, Audience::ReadOnly).await?;
                about(client, "/", rw.token()).await?.data()?;
                about(client, "/readonly", ro.token()).await?.data()?;
                private_write("fault-rw.token", rw.token())?;
                private_write("fault-ro.token", ro.token())
            }
            .await;
            phase.observe("both-endpoints", result);
        }
        "prepare" | "baseline" | "valkey" | "cleanup" => {
            let auth = Authority::from_env()?;
            let audience = if stage == "baseline" {
                Audience::ReadOnly
            } else {
                Audience::ReadWrite
            };
            let token = auth.human(Role::Admin, audience).await?;
            let project = required("OBSR_MCP_PROJECT")?;
            let mut proofs = Vec::new();
            phase.observe(
                "diagnostics",
                diag::run(client, token.token(), &project, &mut proofs).await,
            );
            if stage == "baseline" {
                native::write(evidence, "faults-baseline", &proofs)?;
            }
        }
        _ => bail!("invalid fault substage"),
    }
    phase.finish(evidence)
}
