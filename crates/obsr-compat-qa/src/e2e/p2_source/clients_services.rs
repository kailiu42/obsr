use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use sha2::{Digest, Sha256};
use tokio::time::{Instant, sleep};

use super::{
    Basis, Cli, Lane, Observation, Report, Run, document, next_revision, wc_revision, xml_value,
};
use crate::checksum::lowercase_hex;

const ARCHIVE: &[u8] =
    include_bytes!("../../../scenarios/p2-source/data/services/service-input.tar");
const ARCHIVE_NAME: &str = "service-input.tar";
const PAYLOAD: &[u8] = b"The source-service chain preserves these bytes.\n";
const GENERATED: &str = "_service:extract_file:payload.txt";
const SPEC: &str = "probe.spec";
const UNKNOWN_LOCAL: &str = "obsr_compat_missing_localonly";
const EMPTY_DEFINITION: &str = "<services/>\n";
const EXTRACT: &str =
    r#"<param name="archive">service-input.tar</param><param name="files">q0/payload.txt</param>"#;
const VERIFY: &str = r#"<param name="file">service-input.tar</param><param name="verifier">sha256</param><param name="checksum">a6592db98fa8c93071258cdb3ffd1e48d7752c557ae93f8e454400f064595a87</param>"#;

fn spec(version: &str, release: &str) -> String {
    format!(
        "Name: compat-cli-probe\nVersion: {version}\nRelease: {release}\n\
             Summary: Source service fixture\nLicense: MIT\n%description\nFixture\n"
    )
}

fn step(name: &str, mode: Option<&str>, params: &str) -> String {
    let mode = mode.map_or_else(String::new, |value| format!(" mode=\"{value}\""));
    format!("<service name=\"{name}\"{mode}>{params}</service>")
}

fn set_version(file: &str, mode: Option<&str>) -> String {
    let params = format!("<param name=\"file\">{file}</param><param name=\"version\">2.0</param>");
    step("set_version", mode, &params)
}

fn mixed_definition(active: &str) -> String {
    let mut definition = format!("<services>\n  {active}\n");
    for (name, mode) in [
        ("obsr_compat_missing_manual", "manual"),
        ("obsr_compat_missing_disabled", "disabled"),
        ("obsr_compat_missing_buildtime", "buildtime"),
    ] {
        definition.push_str("  ");
        definition.push_str(&step(
            name,
            Some(mode),
            r#"<param name="fixture">keep &amp; preserve</param>"#,
        ));
        definition.push('\n');
    }
    definition.push_str("</services>\n");
    definition
}

fn files(wc: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(wc)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("non-UTF-8 source filename"))?;
        if name != ".osc" {
            ensure!(
                entry.file_type()?.is_file(),
                "unexpected non-file in service working copy"
            );
            files.insert(name, fs::read(entry.path())?);
        }
    }
    Ok(files)
}

fn source_files<'a>(definition: &'a str, spec: &'a str) -> [(&'static str, &'a [u8]); 3] {
    [
        ("_service", definition.as_bytes()),
        (SPEC, spec.as_bytes()),
        (ARCHIVE_NAME, ARCHIVE),
    ]
}

fn check_working_files(wc: &Path, expected: &[(&str, &[u8])]) -> Result<()> {
    let actual = files(wc)?;
    ensure!(
        actual.len() == expected.len(),
        "working copy file set differs"
    );
    for &(name, bytes) in expected {
        ensure!(
            actual.get(name).map(Vec::as_slice) == Some(bytes),
            "working copy file {name} is missing or has different bytes"
        );
    }
    Ok(())
}

async fn check_remote_files(
    run: &Run,
    lane: &Lane,
    path: &str,
    query: &str,
    expected: &[(&str, &[u8])],
) -> Result<()> {
    let raw = lane.get(run, &format!("{path}?{query}")).await?;
    let doc = document(&raw)?;
    let entries: Vec<_> = doc
        .root_element()
        .children()
        .filter(|node| node.has_tag_name("entry"))
        .map(|node| node.attribute("name"))
        .collect();
    ensure!(
        entries.len() == expected.len()
            && expected
                .iter()
                .all(|(name, _)| entries.contains(&Some(*name))),
        "remote file set differs at {query}"
    );
    for &(name, bytes) in expected {
        ensure!(
            lane.get(run, &format!("{path}/{name}?{query}")).await? == bytes,
            "remote file {name} has different bytes at {query}"
        );
    }
    Ok(())
}

pub(super) async fn matrix(cli: &mut Cli<'_>, basis: &Basis, report: &mut Report) -> Result<()> {
    let definitions = document(&basis.definition)?;
    let modes: Vec<_> = definitions
        .root_element()
        .children()
        .filter(|node| node.is_element())
        .collect();
    let path = cli.lane.package(cli.run, "mode-matrix").await?;
    let rev = cli
        .lane
        .seed(cli.run, &format!("{path}/service-input.tar"), ARCHIVE)
        .await?;

    // The fixed Rust policy excludes arbitrary fixture programs. Repeat the
    // same mode selection with real allowlisted programs; one input spec per
    // mode keeps repeated set_version entries independently observable.
    let mut definition = String::from("<services>");
    let mut single_definition = String::from("<services>");
    let mut inputs = Vec::with_capacity(modes.len());
    for mode in &modes {
        let name = mode.attribute("name").context("mode probe without name")?;
        let filename = format!("{name}.spec");
        definition.push_str(&set_version(&filename, mode.attribute("mode")));
        // Give non-selected steps a different, valid executable, so an
        // accidental run-all is detectable even when they emit no files.
        if name == "mode-buildtime" {
            single_definition.push_str(&set_version(&filename, mode.attribute("mode")));
        } else {
            single_definition.push_str(&step("verify_file", mode.attribute("mode"), VERIFY));
        }
        inputs.push(filename);
    }
    definition.push_str("</services>");
    single_definition.push_str("</services>");
    for (index, sample) in basis.samples.iter().enumerate() {
        let result: Result<()> = async {
            let label = format!("real-mode-co-{index}");
            let wc = cli.checkout(&label, "mode-matrix", &[]).await?;
            let definition = if sample.args.len() == 3 { &single_definition } else { &definition };
            fs::write(wc.join("_service"), definition)?;
            let source = spec("1.0", "1");
            let updated = spec("2.0", "0");
            for file in &inputs {
                fs::write(wc.join(file), &source)?;
            }
            let args: Vec<_> = sample.args.iter().map(|arg| {
                if arg == "mode-buildtime" { "set_version" } else { arg.as_str() }
            }).collect();
            let label = format!("real-mode-{index}");
            let observed = cli.invoke(&label, &wc, &args).await?;
            ensure!(
                observed.exit == Some(sample.exit),
                "service exit {:?}, frozen osc exit {}{}",
                observed.exit,
                sample.exit,
                super::diagnostic(&observed)
            );
            let mut stdout = sample.stdout.clone();
            for mode in &modes {
                let name = mode.attribute("name").context("mode probe without name")?;
                stdout = stdout.replace(
                    &format!("Running source_service '{name}' ..."),
                    "Running source_service 'set_version' ...",
                );
            }
            let mut expected = BTreeMap::from([
                ("_service".to_owned(), definition.as_bytes()),
                ("service-input.tar".to_owned(), ARCHIVE),
            ]);
            for file in &inputs {
                expected.insert(file.clone(), source.as_bytes());
            }
            for (name, recorded_bytes) in &sample.outputs {
                let (prefix, filename) = name.rsplit_once(':').unwrap_or(("", name));
                let stem = filename.strip_suffix(".txt").context("invalid mode sample filename")?;
                ensure!(recorded_bytes == &format!("{stem}\n"), "invalid mode probe contents");
                let name = if prefix.is_empty() {
                    format!("{stem}.spec")
                } else {
                    format!("_service:set_version:{stem}.spec")
                };
                expected.insert(name, updated.as_bytes());
            }
            let actual = files(&wc)?;
            ensure!(
                actual.len() == expected.len() && expected.iter().all(|(name, data)| actual.get(name).is_some_and(|actual| actual.as_slice() == *data)),
                "real service selection produced unexpected file names or bytes"
            );
            ensure!(wc_revision(&wc)? == rev, "local mode run advanced source revision");
            ensure!(
                observed.stdout == stdout.as_bytes() && observed.stderr == sample.stderr.as_bytes(),
                "real service exit/stdout/stderr differs from mode baseline after program-name substitution"
            );
            Ok(())
        }.await;
        report.record(cli.run, cli.lane.surface, &sample.args.join(" "), result);
    }
    Ok(())
}

async fn fixture(
    run: &Run,
    lane: &Lane,
    name: &str,
    include_local: bool,
) -> Result<(String, String)> {
    let path = lane.package(run, name).await?;
    lane.seed(run, &format!("{path}/service-input.tar"), ARCHIVE)
        .await?;
    let initial = lane
        .seed(run, &format!("{path}/{SPEC}"), spec("1.0", "1"))
        .await?;
    let mut services = step("extract_file", Some("serveronly"), EXTRACT);
    if include_local {
        services.push_str(&set_version(SPEC, Some("localonly")));
    }
    let rev = lane
        .seed(
            run,
            &format!("{path}/_service"),
            format!("<services>{services}</services>"),
        )
        .await?;
    ensure!(
        next_revision(&initial, &rev)?,
        "committing service definition did not create the next revision"
    );
    Ok((path, initial))
}

async fn wait_generated(run: &Run, lane: &Lane, path: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let raw = lane.get(run, path).await?;
        let doc = document(&raw)?;
        if let Some(info) = doc
            .root_element()
            .children()
            .find(|node| node.has_tag_name("serviceinfo"))
        {
            match info.attribute("code") {
                Some("succeeded") => break,
                Some("failed" | "broken") => {
                    anyhow::bail!("server source service reported failure")
                }
                _ => {}
            }
        }
        ensure!(
            Instant::now() < deadline,
            "server source service did not publish its fixture output"
        );
        sleep(Duration::from_secs(1)).await;
    }
    ensure!(
        lane.get(run, &format!("{path}/{GENERATED}?expand=1"))
            .await?
            == PAYLOAD,
        "expanded server output did not contain expected payload"
    );
    Ok(())
}

async fn service_status(run: &Run, lane: &Lane, path: &str, command: &str) -> Result<()> {
    let receipt = lane.post(run, &format!("{path}?cmd={command}")).await?;
    ensure!(
        xml_value(&receipt, "/status/@code")? == "ok",
        "{command} did not return an ok receipt"
    );
    Ok(())
}

async fn rerun(run: &Run, lane: &Lane, path: &str) -> Result<String> {
    let before = lane.revision(run, path).await?;
    service_status(run, lane, path, "runservice").await?;
    service_status(run, lane, path, "waitservice").await?;
    wait_generated(run, lane, path).await?;
    let rerun = lane.revision(run, path).await?;
    ensure!(
        next_revision(&before, &rerun)?,
        "remote rerun did not create the next source revision"
    );
    Ok(rerun)
}

pub(super) async fn remote(run: &Run, lane: &Lane) -> Result<()> {
    let (path, _) = fixture(run, lane, "remote-service", false).await?;
    wait_generated(run, lane, &path).await?;

    let rerun = rerun(run, lane, &path).await?;
    service_status(run, lane, &path, "waitservice").await?;
    let receipt = lane.post(run, &format!("{path}?cmd=mergeservice")).await?;
    let merged = lane.revision(run, &path).await?;
    ensure!(
        next_revision(&rerun, &merged)? && xml_value(&receipt, "/revision/@rev")? == merged,
        "merge did not create the next source revision"
    );
    let raw = lane.get(run, &path).await?;
    let doc = document(&raw)?;
    let mut entries: Vec<_> = doc
        .root_element()
        .children()
        .filter_map(|node| {
            node.has_tag_name("entry")
                .then(|| node.attribute("name"))
                .flatten()
        })
        .collect();
    entries.sort_unstable();
    ensure!(
        entries == ["payload.txt", SPEC, "service-input.tar"],
        "merge did not replace service definition with tracked output"
    );
    ensure!(
        lane.get(run, &format!("{path}/payload.txt?rev={merged}"))
            .await?
            == PAYLOAD,
        "merged payload bytes differ"
    );
    ensure!(
        lane.get(run, &format!("{path}/{SPEC}?rev={merged}"))
            .await?
            == spec("1.0", "1").as_bytes(),
        "merge modified the tracked input spec"
    );
    ensure!(
        lane.get(run, &format!("{path}/service-input.tar?rev={merged}"))
            .await?
            == ARCHIVE,
        "merge modified the tracked input archive"
    );
    Ok(())
}

pub(super) async fn remote_mixed(run: &Run, lane: &Lane) -> Result<()> {
    let package = "remote-service-mixed";
    let path = lane.package(run, package).await?;
    lane.seed(run, &format!("{path}/{ARCHIVE_NAME}"), ARCHIVE)
        .await?;
    let input = spec("1.0", "1");
    lane.seed(run, &format!("{path}/{SPEC}"), input.clone())
        .await?;
    let active = step("extract_file", Some("serveronly"), EXTRACT);
    let local = step(UNKNOWN_LOCAL, Some("localonly"), "");
    let definition = mixed_definition(&format!("{active}\n  {local}"));
    let initial = lane
        .seed(run, &format!("{path}/_service"), definition.clone())
        .await?;
    wait_generated(run, lane, &path).await?;
    let rev = rerun(run, lane, &path).await?;

    let [service, spec, archive] = source_files(&definition, &input);
    let raw = [service, spec, archive];
    check_remote_files(run, lane, &path, &format!("rev={initial}"), &raw).await?;
    check_remote_files(run, lane, &path, &format!("rev={rev}"), &raw).await?;
    check_remote_files(
        run,
        lane,
        &path,
        &format!("rev={rev}&expand=1"),
        &[service, spec, archive, (GENERATED, PAYLOAD)],
    )
    .await
}

pub(super) async fn checkout_update(
    cli: &mut Cli<'_>,
    basis: &Basis,
    report: &mut Report,
) -> Result<()> {
    let package = "service-flags";
    let (path, initial) = fixture(cli.run, &cli.lane, package, true).await?;
    wait_generated(cli.run, &cli.lane, &path).await?;
    let raw_rev = cli.lane.revision(cli.run, &path).await?;
    let service = cli
        .lane
        .get(cli.run, &format!("{path}/_service?rev={raw_rev}"))
        .await?;
    let expanded = cli.lane.get(cli.run, &format!("{path}?expand=1")).await?;
    let expanded_rev = xml_value(&expanded, "/directory/@rev")?;
    let expanded_md5 = xml_value(&expanded, "/directory/@srcmd5")?;
    let server_spec = spec("1.0", "1");
    let local_spec = spec("2.0", "0");
    for (mode, flag) in [("local", "-s"), ("server", "-S")] {
        for update in [false, true] {
            let action = if update { "update" } else { "checkout" };
            let label = format!("{action}-{mode}");
            let result = async {
                let (wc, observed) = if update {
                    let old = cli
                        .checkout(&format!("{label}-old"), package, &["-r", &initial])
                        .await?;
                    ensure!(
                        wc_revision(&old)? == initial,
                        "flag update did not start at pinned old revision"
                    );
                    let observed = cli.invoke(&label, &old, &["up", flag]).await?;
                    (old, observed)
                } else {
                    cli.checkout_observed(&label, package, &[flag]).await?
                };
                let actual = files(&wc)?;
                let args: &[_] = if update {
                    &["up", flag]
                } else {
                    &["co", flag, "@origin@", package]
                };
                compare_working_copy(basis, &label, args, &cli.lane.origin, &observed, &actual)?;
                let names: Vec<_> = actual.keys().map(String::as_str).collect();
                let rev = wc_revision(&wc)?;
                if flag == "-s" {
                    ensure!(
                        names == ["_service", SPEC, "service-input.tar"],
                        "-s working copy exposed unexpected generated files"
                    );
                    ensure!(
                        actual[SPEC] == local_spec.as_bytes(),
                        "-s did not run localonly source service"
                    );
                    ensure!(rev == raw_rev, "-s checked out the wrong raw revision");
                } else {
                    ensure!(
                        names == ["_service", GENERATED, SPEC, "service-input.tar"],
                        "-S working copy is missing server result or has unexpected files"
                    );
                    ensure!(
                        actual[GENERATED] == PAYLOAD,
                        "-S produced incorrect server payload"
                    );
                    ensure!(
                        actual[SPEC] == server_spec.as_bytes(),
                        "-S unexpectedly ran a local service"
                    );
                    ensure!(
                        rev == expanded_rev || rev == expanded_md5,
                        "-S checked out the wrong service revision"
                    );
                }
                ensure!(
                    actual["service-input.tar"] == ARCHIVE,
                    "service flag changed input archive bytes"
                );
                ensure!(
                    actual["_service"] == service,
                    "service flag changed tracked service definition"
                );
                ensure!(
                    cli.lane.revision(cli.run, &path).await? == raw_rev,
                    "working-copy command changed server revision"
                );
                Ok(())
            }
            .await;
            report.record(cli.run, cli.lane.surface, &label, result);
        }
    }
    Ok(())
}

async fn commit_case(
    cli: &mut Cli<'_>,
    basis: &Basis,
    label: &str,
    definition: &str,
    skip_local: bool,
    unknown_local: bool,
) -> Result<()> {
    let lane = &cli.lane;
    let path = lane.package(cli.run, label).await?;
    lane.seed(cli.run, &format!("{path}/{ARCHIVE_NAME}"), ARCHIVE)
        .await?;
    let original = spec("1.0", "1");
    lane.seed(cli.run, &format!("{path}/{SPEC}"), original.clone())
        .await?;
    let initial = lane
        .seed(cli.run, &format!("{path}/_service"), EMPTY_DEFINITION)
        .await?;
    let wc = cli.checkout(&format!("{label}-co"), label, &[]).await?;
    ensure!(
        wc_revision(&wc)? == initial,
        "checkout did not start at the seeded revision"
    );
    let original_files = source_files(EMPTY_DEFINITION, &original);
    check_working_files(&wc, &original_files)?;

    let edited = spec("1.1", "1");
    fs::write(wc.join(SPEC), &edited)?;
    fs::write(wc.join("_service"), definition)?;
    let args: &[_] = if skip_local {
        &["ci", "--noservice", "-m", "Skip local service"]
    } else {
        &["ci", "-m", "Run local service"]
    };
    let reject = unknown_local && !skip_local;
    let history_path = format!("{path}/_history");
    let history = if reject {
        Some(cli.lane.get(cli.run, &history_path).await?)
    } else {
        None
    };
    let observed = cli.invoke(label, &wc, args).await?;
    let actual = files(&wc)?;
    compare_working_copy(basis, label, args, &cli.lane.origin, &observed, &actual)?;

    let lane = &cli.lane;
    let committed = lane.revision(cli.run, &path).await?;
    if let Some(history) = history {
        ensure!(
            initial == committed && wc_revision(&wc)? == initial,
            "rejected local service changed the working or remote revision"
        );
        ensure!(
            lane.get(cli.run, &history_path).await? == history,
            "rejected local service changed remote history"
        );
        return check_remote_files(
            cli.run,
            lane,
            &path,
            &format!("rev={initial}"),
            &original_files,
        )
        .await;
    }

    ensure!(
        next_revision(&initial, &committed)? && wc_revision(&wc)? == committed,
        "commit did not advance working and remote revisions exactly once"
    );
    let expected_spec = if skip_local { edited } else { spec("2.0", "0") };
    let expected_files = source_files(definition, &expected_spec);
    check_remote_files(
        cli.run,
        lane,
        &path,
        &format!("rev={committed}"),
        &expected_files,
    )
    .await
}

fn compare_working_copy(
    basis: &Basis,
    label: &str,
    args: &[&str],
    origin: &str,
    observed: &Observation,
    actual: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let sample = basis
        .working_copy
        .get(label)
        .context("missing frozen working-copy command")?;
    ensure!(
        sample
            .args
            .iter()
            .map(String::as_str)
            .eq(args.iter().copied()),
        "working-copy command arguments differ from the frozen basis"
    );
    ensure!(
        observed.exit == Some(sample.exit),
        "working-copy exit {:?}, frozen osc exit {}{}",
        observed.exit,
        sample.exit,
        super::diagnostic(observed)
    );
    if label == "ci-unknown-local" {
        ensure!(
            sample.stdout
                == format!(
                    "ERROR: please install ('obs-service-{UNKNOWN_LOCAL}',) or use the --noservice option\n"
                )
                && sample.stderr.is_empty(),
            "frozen osc missing-service diagnostic changed"
        );
        ensure!(
            unknown_local_service(observed),
            "unknown service did not get the Rust allowlist rejection"
        );
    } else {
        let stdout = std::str::from_utf8(&observed.stdout)?;
        let stdout = stdout.replace(origin, "@origin@");
        ensure!(
            stdout == sample.stdout,
            "working-copy stdout differs from frozen osc"
        );
        // Python's noninteractive download meter prints file paths on stderr.
        // Rust omits the meter, not arbitrary diagnostics.
        let prefix = "@root@/@origin@/service-flags/";
        ensure!(
            sample.stderr.is_empty()
                || (args[0] != "ci"
                    && sample.stderr.split_inclusive('\n').all(|line| {
                        matches!(
                            line.strip_prefix(prefix),
                            Some(
                                ".osc/sources/_service\n"
                                    | ".osc/sources/probe.spec\n"
                                    | ".osc/sources/service-input.tar\n"
                                    | "_service:extract_file:payload.txt\n"
                            )
                        )
                    })),
            "frozen osc stderr includes diagnostics other than the download meter"
        );
        ensure!(
            observed.stderr.is_empty(),
            "unexpected Rust working-copy stderr"
        );
    }
    ensure!(
        actual.len() == sample.files.len(),
        "working-copy file count differs from frozen osc"
    );
    for (name, hash) in &sample.files {
        let data = actual
            .get(name)
            .with_context(|| format!("working-copy file {name} missing"))?;
        ensure!(
            lowercase_hex(&Sha256::digest(data)) == *hash,
            "working-copy file {name} differs from frozen osc"
        );
    }
    Ok(())
}

fn unknown_local_service(observed: &Observation) -> bool {
    // Python reports a missing native service package. Rust uses a fixed
    // allowlist; neither rejection is interchangeable with a transport error.
    observed.exit == Some(1)
        && observed.stdout.is_empty()
        && observed.stderr == b"unsupported source service\n"
}

pub(super) async fn commit(cli: &mut Cli<'_>, basis: &Basis, report: &mut Report) {
    let known = mixed_definition(&set_version(SPEC, Some("localonly")));
    let unknown = mixed_definition(&step(UNKNOWN_LOCAL, Some("localonly"), ""));
    for (label, definition, skip_local, unknown_local) in [
        ("ci-ordinary", &known, false, false),
        ("ci-noservice", &known, true, false),
        ("ci-unknown-local", &unknown, false, true),
        ("ci-unknown-local-noservice", &unknown, true, true),
    ] {
        let result = commit_case(cli, basis, label, definition, skip_local, unknown_local).await;
        report.record(cli.run, cli.lane.surface, label, result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_commit_failures_do_not_count_as_unavailable_service() {
        let expected = b"unsupported source service\n";
        for (exit, stdout, stderr) in [
            (Some(1), &b""[..], &b"connection refused\n"[..]),
            (Some(2), &b""[..], &expected[..]),
            (Some(1), &b"Sending probe.spec\n"[..], &expected[..]),
        ] {
            assert!(!unknown_local_service(&Observation {
                exit,
                stdout: stdout.to_vec(),
                stderr: stderr.to_vec(),
            }));
        }
    }
}
