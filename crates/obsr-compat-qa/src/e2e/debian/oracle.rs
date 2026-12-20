use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};
use reqwest::{Method, StatusCode};
use roxmltree::Document;
use tokio::process::Command;

use super::{BASE, PROJECT, seed};
use crate::e2e::arch::oracle::{
    Differential, Side, binary_list, checkout_fixture, normalize_config, prepare,
    provision_projects, response, upstream, upstream_osc, upstream_text, write_upstream, xml_body,
};
use crate::e2e::{Run, exec};
use crate::{checksum, cpio, rewrite::Rewrites, xml};

const TARGET: &str = "standard/x86_64";
const MISSING: &str = "obsr-oracle-missing";
const ORACLE_DIR: &str = "debian-oracle";
const PACKAGES: &[(&str, &str)] = &[
    ("obsr-support", "obsr-support_1.0.dsc"),
    ("obsr-lib", "obsr-lib_1.0.dsc"),
    ("obsr-app", "debian.control"),
];

fn filename(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .context("invalid Debian fixture filename")
}

fn safe_filename(name: &str) -> bool {
    !name.starts_with('.')
        && !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+_~-".contains(&byte))
}

async fn published(run: &Run, packages: &[(&str, &str)], reports: &Path) -> Result<()> {
    let path = format!("/build/{PROJECT}/_result?repository=standard&arch=x86_64");
    let deadline = Instant::now() + run.build_timeout;
    loop {
        let result = upstream_text(run, &path).await?;
        let document = Document::parse(&result)?;
        if document.descendants().any(|node| {
            node.has_tag_name("result")
                && node.attribute("repository") == Some("standard")
                && node.attribute("arch") == Some("x86_64")
                && node.attribute("code") == Some("published")
                && node.attribute("dirty") != Some("true")
                && packages.iter().all(|(package, _)| {
                    node.children().any(|status| {
                        status.has_tag_name("status")
                            && status.attribute("package") == Some(*package)
                            && status.attribute("code") == Some("succeeded")
                    })
                })
        }) {
            fs::write(reports.join("result.upstream.xml"), run.scrub(&result))?;
            return Ok(());
        }
        if Instant::now() >= deadline {
            fs::write(reports.join("result.upstream.xml"), run.scrub(&result))?;
            for (package, _) in packages {
                let path = format!("/build/{PROJECT}/{TARGET}/{package}/_log?nostream=1");
                if let Ok(log) = upstream_text(run, &path).await {
                    fs::write(
                        reports.join(format!("{package}.upstream.log")),
                        run.scrub(&log),
                    )?;
                }
            }
            anyhow::bail!("pinned upstream did not publish the Debian fixture: {result}");
        }
        tokio::time::sleep(run.poll).await;
    }
}

async fn submit(run: &Run, work: &Path, package: &str) -> Result<()> {
    let checkout = checkout_fixture(run, PROJECT, package, work).await?;
    let mut sources = fs::read_dir(run.private.join("sources").join(package))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    sources.sort_unstable();
    let mut add = vec!["add"];
    for source in &sources {
        let name = filename(source)?;
        fs::copy(source, checkout.join(name))?;
        add.push(name);
    }
    upstream_osc(run, work, &add, &checkout).await?;
    upstream_osc(
        run,
        work,
        &["commit", "-m", "Add Debian lifecycle fixture"],
        &checkout,
    )
    .await?;
    Ok(())
}

fn config(_: Side, body: &[u8]) -> Result<String> {
    let text = str::from_utf8(body)?;
    ensure!(
        text.lines().any(|line| line == "Type: dsc"),
        "effective build configuration does not select dsc"
    );
    normalize_config(text)
}

fn buildinfo(
    body: &[u8],
    recipe: Option<&str>,
    headers: &BTreeMap<&str, String>,
    needs_lib: bool,
) -> Result<String> {
    let text = str::from_utf8(body)?;
    let document = Document::parse(text)?;
    let root = document.root_element();
    ensure!(
        root.has_tag_name("buildinfo") && !root.children().any(|node| node.has_tag_name("error")),
        "not a resolved Debian buildinfo"
    );
    if let Some(recipe) = recipe {
        ensure!(
            root.children()
                .any(|node| node.has_tag_name("file") && node.text() == Some(recipe)),
            "buildinfo did not select {recipe}"
        );
    }
    let mut saw_lib = false;
    let mut checked = text.to_owned();
    for dep in root
        .children()
        .filter(|node| node.has_tag_name("bdep"))
        .rev()
    {
        let name = dep.attribute("name").context("unnamed build dependency")?;
        if name == "obsr-lib" {
            saw_lib = true;
        }
        if let Some(expected) = headers.get(name) {
            let hash = dep
                .attribute_node("hdrmd5")
                .context("missing header digest")?;
            ensure!(
                hash.value() == expected,
                "wrong control archive hash for {name}"
            );
            checked.replace_range(hash.range_value(), "verified-control");
        }
    }
    ensure!(!needs_lib || saw_lib, "missing obsr-lib build dependency");
    xml_body(checked.as_bytes())
}

struct Artifact {
    size: usize,
    md5: [u8; 16],
}

type PackageArtifacts = BTreeMap<String, Artifact>;
type Artifacts = BTreeMap<&'static str, PackageArtifacts>;

fn matches_artifact(body: &[u8], artifact: &Artifact) -> Result<()> {
    ensure!(
        body.len() == artifact.size && <[u8; 16]>::from(Md5::digest(body)) == artifact.md5,
        "download differs from its package-level build artifact"
    );
    Ok(())
}

fn package_files<'a>(artifacts: &'a Artifacts, package: &str) -> Result<&'a PackageArtifacts> {
    artifacts
        .get(package)
        .with_context(|| format!("missing build inventory for {package}"))
}

fn deb<'a>(artifacts: &'a Artifacts, package: &str) -> Result<(&'a str, &'a Artifact)> {
    let prefix = format!("{package}_");
    let mut files = package_files(artifacts, package)?
        .iter()
        .filter(|(name, _)| name.starts_with(&prefix) && name.ends_with(".deb"));
    let (name, artifact) = files
        .next()
        .with_context(|| format!("missing {package} .deb"))?;
    ensure!(files.next().is_none(), "multiple {package} binary builds");
    Ok((name, artifact))
}

fn listing_files(listing: &str, package: &str) -> Result<BTreeMap<String, usize>> {
    let document = Document::parse(listing)?;
    let root = document.root_element();
    ensure!(root.has_tag_name("binarylist"), "not a binary listing");
    let mut files = BTreeMap::new();
    for node in root.children().filter(|node| node.is_element()) {
        ensure!(
            node.has_tag_name("binary"),
            "unexpected build listing entry"
        );
        let name = node
            .attribute("filename")
            .context("missing binary filename")?;
        ensure!(safe_filename(name), "unsafe build filename {name:?}");
        let size = node
            .attribute("size")
            .context("missing download size")?
            .parse()?;
        ensure!(
            files.insert(name.to_owned(), size).is_none(),
            "duplicate build file {package}/{name}"
        );
    }
    Ok(files)
}

async fn snapshot_package<T: AsRef<[u8]>>(
    downloads: &Path,
    package: &str,
    listing: &str,
    mut fetch: impl AsyncFnMut(&str) -> Result<T>,
) -> Result<PackageArtifacts> {
    let files = listing_files(listing, package)?;
    let directory = downloads.join(package);
    fs::create_dir(&directory)?;
    let mut artifacts = PackageArtifacts::new();
    for (name, size) in files {
        let data = fetch(&name).await?;
        let data = data.as_ref();
        ensure!(
            data.len() == size,
            "{package}/{name}: size differs from build listing"
        );
        fs::write(directory.join(&name), data)?;
        artifacts.insert(
            name,
            Artifact {
                size,
                md5: Md5::digest(data).into(),
            },
        );
    }
    Ok(artifacts)
}

fn write_build_manifest(directory: &Path, artifacts: &Artifacts) -> Result<()> {
    let mut manifest = String::new();
    for (package, files) in artifacts {
        for name in files.keys() {
            writeln!(manifest, "{package}\t{name}")?;
        }
    }
    fs::write(directory.join("build.tsv"), manifest)?;
    Ok(())
}

async fn snapshot(run: &Run, side: Side, build: &str, directory: &Path) -> Result<Artifacts> {
    let mut artifacts = Artifacts::new();
    let downloads = directory.join("build");
    fs::create_dir(&downloads)?;
    for &(package, _) in PACKAGES {
        let path = format!("{build}/{package}");
        let listing = response(side.request(run, Method::GET, &path), StatusCode::OK)
            .await?
            .text()
            .await?;
        let files = snapshot_package(&downloads, package, &listing, async |name| {
            Ok(response(
                side.request(run, Method::GET, &format!("{path}/{name}")),
                StatusCode::OK,
            )
            .await?
            .bytes()
            .await?)
        })
        .await?;
        ensure!(
            files.keys().any(|name| name.ends_with(".dsc")),
            "missing {package} source build"
        );
        artifacts.insert(package, files);
        deb(&artifacts, package)?;
    }
    ensure!(
        package_files(&artifacts, "obsr-app")?
            .keys()
            .any(|name| name.starts_with("obsr-app-dbgsym_") && name.ends_with(".ddeb")),
        "missing app debug build"
    );
    write_build_manifest(directory, &artifacts)?;
    Ok(artifacts)
}

async fn headers(
    run: &Run,
    directory: &Path,
    artifacts: &Artifacts,
) -> Result<BTreeMap<&'static str, String>> {
    let mut headers = BTreeMap::new();
    for package in ["obsr-lib", "obsr-support"] {
        let file = directory
            .join("build")
            .join(package)
            .join(deb(artifacts, package)?.0);
        let members = run.exec(Command::new("ar").arg("t").arg(&file)).await?;
        let mut members = members.lines();
        ensure!(members.next() == Some("debian-binary"), "not a Debian ar");
        let control = members.next().context("missing control archive")?;
        ensure!(
            matches!(
                control,
                "control.tar" | "control.tar.gz" | "control.tar.xz" | "control.tar.zst"
            ),
            "invalid Debian control archive {control}"
        );
        let data = exec::capture(
            Command::new("ar").args(["p"]).arg(file).arg(control),
            &run.private,
        )
        .await?;
        ensure!(
            data.status.success(),
            "could not read {package} control archive"
        );
        headers.insert(package, checksum::lowercase_hex(&Md5::digest(&data.stdout)));
    }
    Ok(headers)
}

fn build_list(body: &[u8], artifacts: &Artifacts, package: &str) -> Result<String> {
    let listed = listing_files(str::from_utf8(body)?, package)?;
    let files = package_files(artifacts, package)?;
    ensure!(
        listed
            .iter()
            .map(|(name, size)| (name, *size))
            .eq(files.iter().map(|(name, artifact)| (name, artifact.size))),
        "{package}: package binary inventory changed"
    );
    // Independent builds have distinct byte lengths. Bind the observed lengths
    // to their bytes before comparing the inventory and other attributes.
    Ok(xml::normalize(
        body,
        &xml::Options {
            mask: vec![
                xml::Mask::Required("/binarylist/binary/@mtime".into()),
                xml::Mask::Required("/binarylist/binary/@size".into()),
            ],
            unordered: vec!["/binarylist".into()],
        },
        &Rewrites::default(),
    )?
    .canonical)
}

fn package_archive(
    body: &[u8],
    artifacts: &Artifacts,
    package: &str,
    selected: Option<&str>,
) -> Result<String> {
    let files = package_files(artifacts, package)?;
    let mut names = Vec::new();
    cpio::for_each_member(body, |name, bytes| {
        let artifact = files
            .get(name)
            .with_context(|| format!("unexpected cpio member {package}/{name}"))?;
        matches_artifact(bytes, artifact)?;
        names.push(name);
        Ok(())
    })?;
    ensure!(
        names.iter().copied().eq(files
            .keys()
            .map(String::as_str)
            .filter(|name| selected.is_none_or(|selected| selected == *name))),
        "cpio did not return the package files in filename order"
    );
    Ok(names.join("\n"))
}

fn repository_archive(body: &[u8], artifacts: &Artifacts, packages: &[&str]) -> Result<String> {
    let mut members = Vec::new();
    cpio::for_each_member(body, |name, bytes| {
        if let Some(package) = packages.get(members.len()) {
            ensure!(
                name == format!("{package}.deb"),
                "out-of-order cpio member {name}"
            );
            matches_artifact(bytes, deb(artifacts, package)?.1)?;
            members.push(name);
        } else {
            ensure!(
                members.len() == packages.len()
                    && name == ".errors"
                    && str::from_utf8(bytes)? == format!("{MISSING}: not available\n"),
                "unexpected repository cpio failure or member {name}"
            );
            members.push(str::from_utf8(bytes)?);
        }
        Ok(())
    })?;
    ensure!(
        members.len() == packages.len() + 1,
        "missing repository cpio entries"
    );
    Ok(members.join("\n"))
}

fn upstream_publication_path(file: &str) -> String {
    // OBS publishes a flat Debian repository, not a build-arch subtree.
    format!("/published/{PROJECT}/standard/{file}")
}

async fn indexes(run: &Run, side: Side, fixtures: &Path, directory: &Path) -> Result<String> {
    let obsr_url = match side {
        Side::Upstream => None,
        Side::Obsr => Some(run.debian_url().await?),
    };
    let fetch = |file: &str| {
        if let Some(url) = &obsr_url {
            run.client.get(format!("{url}/{file}"))
        } else {
            upstream(run, "alice", Method::GET, &upstream_publication_path(file))
        }
    };
    for file in [
        "Release",
        "Release.key",
        "Release.gpg",
        "InRelease",
        "Packages",
        "Packages.gz",
        "Sources",
        "Sources.gz",
    ] {
        let downloaded = response(fetch(file), StatusCode::OK).await?.bytes().await?;
        fs::write(directory.join(file), downloaded)?;
    }
    match side {
        Side::Upstream => {
            let meta = upstream_text(run, &format!("/source/{PROJECT}/_meta")).await?;
            let doc = Document::parse(&meta).context("parse upstream Debian project metadata")?;
            let project = doc.root_element();
            let title = project
                .children()
                .find(|node| node.has_tag_name("title"))
                .and_then(|node| node.text());
            let repositories: Vec<_> = project
                .children()
                .filter(|node| node.has_tag_name("repository"))
                .filter_map(|node| node.attribute("name"))
                .collect();
            fs::write(
                run.artifacts
                    .join(ORACLE_DIR)
                    .join("project-meta.upstream.json"),
                serde_json::to_vec_pretty(&serde_json::json!({
                    "project": project.attribute("name"),
                    "title": title,
                    "repositories": repositories,
                }))?,
            )?;
            fs::write(
                directory.join("project.asc"),
                upstream_text(run, &format!("/source/{PROJECT}/_pubkey")).await?,
            )?;
        }
        Side::Obsr => {
            fs::copy(
                run.private.join("apt/project.asc"),
                directory.join("project.asc"),
            )?;
        }
    }
    let script = fixtures.join("oracle/index.py");
    let files = run
        .exec(
            Command::new("python3")
                .arg(&script)
                .args(["list", side.label()])
                .arg(directory),
        )
        .await?;
    for path in files.lines() {
        let (prefix, name) = path.rsplit_once('/').unwrap_or(("", path));
        ensure!(
            matches!(prefix, "" | "src" | "amd64" | "all") && safe_filename(name),
            "unsafe Debian publication path {path:?}"
        );
        fs::create_dir_all(directory.join("published").join(prefix))?;
        let downloaded = response(fetch(path), StatusCode::OK).await?.bytes().await?;
        // Keep published files separate from the build downloads.
        fs::write(directory.join("published").join(path), downloaded)?;
    }
    run.exec(
        Command::new("python3")
            .arg(script)
            .args(["compare", side.label()])
            .arg(directory),
    )
    .await
}

impl Run {
    /// Replay the v1 inputs on pinned upstream OBS and compare the live interfaces.
    pub(in crate::e2e) async fn debian_oracle(&mut self) -> Result<()> {
        let seed = seed::seed_paths(self)?;
        ensure!(
            !seed.is_empty(),
            "Debian oracle needs verified base packages"
        );
        let fixtures = self.root.join("e2e/fixtures/debian");
        let work = self.private.join(ORACLE_DIR);
        let reports = self.artifacts.join(ORACLE_DIR);
        prepare(self, &work, &reports).await?;
        provision_projects(self, &fixtures, BASE, PROJECT, &seed).await?;
        submit(self, &work, PACKAGES[0].0).await?;
        published(self, &PACKAGES[..1], &reports).await?;
        // Upstream's canonical spelling is dsc; the candidate separately
        // exercises its accepted deb alias with the same resulting config.
        write_upstream(
            self,
            "alice",
            Method::PUT,
            &format!("/source/{PROJECT}/_config"),
            "text/plain",
            b"Type: dsc\n".to_vec(),
        )
        .await?;
        for (package, _) in &PACKAGES[1..] {
            submit(self, &work, package).await?;
        }
        published(self, PACKAGES, &reports).await?;

        self.refresh().await?;
        let build = format!("/build/{PROJECT}/{TARGET}");
        let base = format!("/build/{BASE}/{TARGET}/_repository");
        let repo = format!("{build}/_repository");
        let submitted = format!("{repo}/_buildinfo");
        let ok = StatusCode::OK;
        let [up, candidate] = [Side::Upstream, Side::Obsr].map(|side| work.join(side.label()));
        fs::create_dir(&up)?;
        fs::create_dir(&candidate)?;
        let baseline = snapshot(self, Side::Upstream, &build, &up).await?;
        let obsr = snapshot(self, Side::Obsr, &build, &candidate).await?;
        let baseline_headers = headers(self, &up, &baseline).await?;
        let obsr_headers = headers(self, &candidate, &obsr).await?;
        let for_side = |side| match side {
            Side::Upstream => (&baseline, &baseline_headers),
            Side::Obsr => (&obsr, &obsr_headers),
        };
        let mut diff = Differential::new(self, reports);
        let base_config = fs::read(fixtures.join("prjconf"))?;
        diff.probe(
            "base-config",
            Method::GET,
            &format!("/source/{BASE}/_config"),
            ok,
            None,
            |_, body| {
                ensure!(body == base_config, "base config did not round-trip");
                Ok(str::from_utf8(body)?.to_owned())
            },
        )
        .await?;
        diff.osc(
            &work,
            "osc-targets",
            &["repos", PROJECT, "obsr-app"],
            |_, body| {
                ensure!(
                    str::from_utf8(body)?
                        .split_whitespace()
                        .eq(["standard", "x86_64"]),
                    "osc did not select standard/x86_64"
                );
                Ok("standard x86_64".to_owned())
            },
        )
        .await?;
        diff.osc(
            &work,
            "osc-buildconfig",
            &["buildconfig", PROJECT, "standard"],
            config,
        )
        .await?;
        diff.probe(
            "buildconfig",
            Method::GET,
            &format!("/build/{PROJECT}/standard/_buildconfig"),
            ok,
            None,
            config,
        )
        .await?;

        for &(package, recipe) in PACKAGES {
            let info = format!("{build}/{package}/_buildinfo");
            let needs_lib = package == "obsr-app";
            diff.probe(
                &format!("buildinfo-get-{package}"),
                Method::GET,
                &info,
                ok,
                None,
                |side, body| buildinfo(body, Some(recipe), for_side(side).1, needs_lib),
            )
            .await?;
            let bytes = fs::read(diff.run.private.join("sources").join(package).join(recipe))?;
            fs::write(work.join(recipe), &bytes)?;
            diff.probe(
                &format!("buildinfo-raw-{package}"),
                Method::POST,
                &submitted,
                ok,
                Some(&bytes),
                |side, body| buildinfo(body, None, for_side(side).1, needs_lib),
            )
            .await?;
            let archive = exec::capture(
                Command::new("sh").current_dir(&work).args([
                    "-c",
                    "printf '%s\\n' \"$1\" | cpio -o -H newc",
                    "sh",
                    recipe,
                ]),
                &diff.run.private,
            )
            .await?;
            ensure!(archive.status.success(), "packing {recipe} for _buildinfo");
            diff.probe(
                &format!("buildinfo-newc-{package}"),
                Method::POST,
                &submitted,
                ok,
                Some(&archive.stdout),
                |side, body| buildinfo(body, None, for_side(side).1, needs_lib),
            )
            .await?;
            diff.osc(
                &work,
                &format!("osc-buildinfo-newc-{package}"),
                &[
                    "buildinfo",
                    "--no-debug-packages",
                    PROJECT,
                    "_repository",
                    "standard",
                    "x86_64",
                    recipe,
                ],
                |side, body| buildinfo(body, None, for_side(side).1, needs_lib),
            )
            .await?;
            let path = format!("{build}/{package}");
            diff.probe(
                &format!("package-list-{package}"),
                Method::GET,
                &path,
                ok,
                None,
                |side, body| build_list(body, for_side(side).0, package),
            )
            .await?;
            diff.probe(
                &format!("package-cpio-{package}"),
                Method::GET,
                &format!("{path}?view=cpio"),
                ok,
                None,
                |side, body| package_archive(body, for_side(side).0, package, None),
            )
            .await?;
        }
        let app_path = format!("{build}/obsr-app");
        let app = deb(&baseline, "obsr-app")?.0;
        diff.probe(
            "package-cpio-filtered",
            Method::GET,
            &format!("{app_path}?view=cpio&binary={app}&binary={MISSING}.deb"),
            ok,
            None,
            |side, body| package_archive(body, for_side(side).0, "obsr-app", Some(app)),
        )
        .await?;

        // Job outputs are installed in :full under canonical aliases, unlike
        // volatile base uploads which retain their complete filenames.
        for name in ["obsr-app", "obsr-app.deb"] {
            diff.probe(
                &format!("repository-download-{name}"),
                Method::GET,
                &format!("{repo}/{name}"),
                ok,
                None,
                |side, body| {
                    matches_artifact(body, deb(for_side(side).0, "obsr-app")?.1)?;
                    Ok(app.to_owned())
                },
            )
            .await?;
        }

        let missing = fs::read(fixtures.join("oracle/debian.control.missing"))?;
        diff.probe(
            "buildinfo-missing",
            Method::POST,
            &submitted,
            ok,
            Some(&missing),
            |_, body| {
                let document = Document::parse(str::from_utf8(body)?)?;
                ensure!(
                    document.root_element().has_tag_name("buildinfo")
                        && document.root_element().children().any(|node| {
                            node.has_tag_name("error")
                                && node.text().is_some_and(|text| text.contains(MISSING))
                        }),
                    "missing build dependency was not reported"
                );
                xml_body(body)
            },
        )
        .await?;

        diff.probe(
            "repository-base-list",
            Method::GET,
            &base,
            ok,
            None,
            binary_list,
        )
        .await?;
        let base_binary = seed
            .iter()
            .find(|file| filename(file).is_ok_and(|name| name.starts_with("dpkg_")))
            .context("locked Debian seed omitted dpkg")?;
        let locked = fs::read(base_binary)?;
        for (label, name) in [
            ("repository-by-name", "dpkg"),
            ("repository-by-filename", filename(base_binary)?),
        ] {
            diff.probe(
                label,
                Method::GET,
                &format!("{base}/{name}"),
                ok,
                None,
                |_, body| {
                    ensure!(body == locked, "binary differs from locked Debian input");
                    Ok(checksum::lowercase_hex(&Md5::digest(body)))
                },
            )
            .await?;
        }
        diff.probe(
            "repository-provider-list",
            Method::GET,
            &repo,
            ok,
            None,
            |side, body| {
                let artifacts = for_side(side).0;
                let document = Document::parse(str::from_utf8(body)?)?;
                let mut providers = BTreeSet::new();
                for node in document
                    .root_element()
                    .children()
                    .filter(|node| node.is_element())
                {
                    let name = node
                        .attribute("filename")
                        .context("missing provider filename")?;
                    let package = name.strip_suffix(".deb").context("non-Debian provider")?;
                    let (_, built) = deb(artifacts, package)?;
                    ensure!(
                        node.has_tag_name("binary")
                            && providers.insert(name)
                            && node
                                .attribute("size")
                                .context("missing provider size")?
                                .parse::<usize>()?
                                == built.size,
                        "wrong or duplicate provider {name}"
                    );
                }
                ensure!(
                    providers.len() == PACKAGES.len(),
                    "missing Debian providers"
                );
                Ok(providers.into_iter().collect::<Vec<_>>().join("\n"))
            },
        )
        .await?;
        diff.probe(
            "repository-cpio",
            Method::GET,
            &format!("{repo}?view=cpio&binary=obsr-lib&binary=obsr-app&binary={MISSING}"),
            ok,
            None,
            |side, body| repository_archive(body, for_side(side).0, &["obsr-lib", "obsr-app"]),
        )
        .await?;
        for (label, path) in [
            ("repository-error", format!("{repo}/{MISSING}")),
            ("package-error", format!("{build}/obsr-app/{MISSING}.deb")),
        ] {
            diff.probe(
                label,
                Method::GET,
                &path,
                StatusCode::NOT_FOUND,
                None,
                |_, body| xml_body(body),
            )
            .await?;
        }

        diff.run.refresh().await?;
        let left = indexes(diff.run, Side::Upstream, &fixtures, &up).await;
        let right = indexes(diff.run, Side::Obsr, &fixtures, &candidate).await;
        diff.compare_results("indexes", left, right)?;
        diff.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (name, data) in members.iter().copied().chain([("TRAILER!!!", &[][..])]) {
            bytes.extend_from_slice(b"070701");
            for field in [
                0,
                0o100644,
                0,
                0,
                1,
                0,
                data.len(),
                0,
                0,
                0,
                0,
                name.len() + 1,
                0,
            ] {
                bytes.extend_from_slice(format!("{field:08x}").as_bytes());
            }
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
            bytes.resize(bytes.len().next_multiple_of(4), 0);
            bytes.extend_from_slice(data);
            bytes.resize(bytes.len().next_multiple_of(4), 0);
        }
        bytes
    }

    #[tokio::test]
    async fn package_snapshots_keep_shared_names_and_validate_each_archive() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let downloads = directory.path().join("build");
        fs::create_dir(&downloads)?;
        let mut artifacts = Artifacts::new();
        let mut listings = BTreeMap::new();
        for (package, env) in [("obsr-app", b"app"), ("obsr-lib", b"lib")] {
            let deb = format!("{package}_1.deb");
            let listing = format!(
                r#"<binarylist><binary filename="{deb}" size="3" mtime="1"/><binary filename="_buildenv" size="3" mtime="1"/></binarylist>"#
            );
            let files = snapshot_package(&downloads, package, &listing, async |name| {
                Ok(if name == "_buildenv" { env } else { b"deb" })
            })
            .await?;
            artifacts.insert(package, files);
            listings.insert(package, listing);
            assert_eq!(fs::read(downloads.join(package).join("_buildenv"))?, env);
            assert_eq!(
                package_archive(
                    &archive(&[("_buildenv", env), (&deb, b"deb")]),
                    &artifacts,
                    package,
                    None,
                )?,
                format!("_buildenv\n{deb}")
            );
        }
        write_build_manifest(directory.path(), &artifacts)?;
        assert_eq!(
            fs::read_to_string(directory.path().join("build.tsv"))?,
            "obsr-app\t_buildenv\nobsr-app\tobsr-app_1.deb\nobsr-lib\t_buildenv\nobsr-lib\tobsr-lib_1.deb\n"
        );
        for (package, listing) in &listings {
            build_list(listing.as_bytes(), &artifacts, package)?;
        }
        let lib_listing = listings["obsr-lib"].as_bytes();
        assert!(build_list(lib_listing, &artifacts, "obsr-app").is_err());
        let missing =
            br#"<binarylist><binary filename="_buildenv" size="3" mtime="1"/></binarylist>"#;
        assert!(build_list(missing, &artifacts, "obsr-app").is_err());

        let selected = Some("_buildenv");
        let app_archive = archive(&[("_buildenv", b"app")]);
        assert_eq!(
            package_archive(&app_archive, &artifacts, "obsr-app", selected)?,
            "_buildenv"
        );
        assert!(package_archive(&app_archive, &artifacts, "obsr-lib", selected).is_err());
        assert!(package_archive(&app_archive, &artifacts, "obsr-app", None).is_err());
        for (members, filter) in [
            (
                [("obsr-app_1.deb", &b"deb"[..]), ("_buildenv", &b"app"[..])],
                None,
            ),
            (
                [("_buildenv", &b"app"[..]), ("obsr-app_1.deb", &b"deb"[..])],
                selected,
            ),
            (
                [("_buildenv", &b"app"[..]), ("obsr-lib_1.deb", &b"deb"[..])],
                None,
            ),
        ] {
            assert!(package_archive(&archive(&members), &artifacts, "obsr-app", filter).is_err());
        }
        Ok(())
    }

    #[tokio::test]
    async fn invalid_package_listing_fails_before_downloading() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let package = "obsr-app";
        let output = directory.path().join(package);
        fs::create_dir(&output)?;
        fs::write(output.join("_buildenv"), b"original")?;
        for (name, expected) in [
            ("_buildenv", "duplicate build file obsr-app/_buildenv"),
            ("../obsr-lib", "unsafe build filename"),
        ] {
            let listing = format!(
                r#"<binarylist><binary filename="_buildenv" size="3"/><binary filename="{name}" size="3"/></binarylist>"#
            );
            let result = snapshot_package(
                directory.path(),
                package,
                &listing,
                async |_| -> Result<&[u8]> { panic!("invalid listing must not download files") },
            )
            .await;
            let error = result.err().context("accepted invalid package listing")?;
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(fs::read(output.join("_buildenv"))?, b"original");
        }
        Ok(())
    }

    #[test]
    fn upstream_debian_publication_uses_flat_repository_paths() {
        for (file, path) in [
            ("Release", "/published/obsr-e2e:debian/standard/Release"),
            (
                "obsr-lib_1.0.dsc",
                "/published/obsr-e2e:debian/standard/obsr-lib_1.0.dsc",
            ),
            (
                "amd64/obsr-lib_1.0_amd64.deb",
                "/published/obsr-e2e:debian/standard/amd64/obsr-lib_1.0_amd64.deb",
            ),
            (
                "all/obsr-support_1.0_all.deb",
                "/published/obsr-e2e:debian/standard/all/obsr-support_1.0_all.deb",
            ),
        ] {
            assert_eq!(upstream_publication_path(file), path);
        }
    }

    #[test]
    fn buildinfo_keeps_dependency_order_flags_and_seed_checksums() -> Result<()> {
        let info = concat!(
            "<buildinfo><file>debian.control</file>",
            r#"<bdep name="dpkg" hdrmd5="locked" preinstall="1"/>"#,
            r#"<bdep name="obsr-support" hdrmd5="first" notmeta="1"/>"#,
            r#"<bdep name="obsr-lib" hdrmd5="library"/>"#,
            "</buildinfo>"
        );
        let first = BTreeMap::from([
            ("obsr-support", "first".into()),
            ("obsr-lib", "library".into()),
        ]);
        let other = BTreeMap::from([
            ("obsr-support", "second".into()),
            ("obsr-lib", "library".into()),
        ]);
        let normalize = |body: &str, headers: &BTreeMap<_, _>| {
            buildinfo(body.as_bytes(), Some("debian.control"), headers, true)
        };
        let expected = normalize(info, &first)?;
        assert!(normalize(info, &other).is_err());
        let rebuilt = info.replace("first", "second");
        assert_eq!(normalize(&rebuilt, &other)?, expected);
        assert_ne!(
            normalize(&info.replace("locked", "wrong"), &first)?,
            expected
        );
        assert_ne!(
            normalize(&info.replace("notmeta", "vminstall"), &first)?,
            expected
        );
        let reordered = info.replace(
            concat!(
                r#"<bdep name="obsr-support" hdrmd5="first" notmeta="1"/>"#,
                r#"<bdep name="obsr-lib" hdrmd5="library"/>"#
            ),
            concat!(
                r#"<bdep name="obsr-lib" hdrmd5="library"/>"#,
                r#"<bdep name="obsr-support" hdrmd5="first" notmeta="1"/>"#
            ),
        );
        assert_ne!(normalize(&reordered, &first)?, expected);
        Ok(())
    }
}
