//! Check the public native KVM dependency contract without a worker or a VM.

use std::borrow::Cow;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use roxmltree::{Document, Node};

#[path = "native_kvm/evidence.rs"]
mod evidence;
#[path = "native_kvm/install.rs"]
mod install;
#[path = "native_kvm/project_boot.rs"]
mod project_boot;
#[path = "native_kvm/release.rs"]
mod release;

const KERNEL: &str = "kernel-obs-build";
const AGENT: &str = "obsr-guest-agent";
const INSTALL_ONLY: &str = "install-only-buildinfo.xml";
const TRACKED: &str = "tracked-buildinfo.xml";
const MISSING: &str = "missing-buildinfo.xml";
const MISSING_RESULT: &str = "missing-result.xml";
const MISSING_HISTORY: &str = "missing-history.xml";

fn hex_digest(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0xf)]));
    }
    text
}

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../e2e/fixtures/native-kvm/xml/", $name))
    };
}

macro_rules! p1_buildinfo {
    ($name:literal) => {
        include_str!(concat!("../recordings/upstream/p1/buildinfo/", $name))
    };
}

#[test]
fn public_xml_matches_pinned_p1_buildinfo() -> Result<()> {
    let expected = Dependency {
        origin: ("home:alice:compat-base", "standard"),
        epoch: None,
        version: "1",
        release: "1",
        arch: "noarch",
    };
    for (file, xml) in [
        (
            "resolved GET",
            p1_buildinfo!("004-resolved-buildinfo.body.xml"),
        ),
        (
            "submitted POST",
            p1_buildinfo!("005-submitted-buildinfo.body.xml"),
        ),
    ] {
        let document = Document::parse(xml).with_context(|| format!("P1 {file}"))?;
        let vm = resolved_vm_dep(document.root_element(), "compat-libc", "x86_64", true)
            .with_context(|| format!("P1 {file}"))?;
        assert_eq!(vm, expected, "P1 {file}: VMinstall dependency identity");
    }

    let document = Document::parse(p1_buildinfo!("006-unresolvable-buildinfo.body.xml"))?;
    missing_dep(document.root_element(), "compat-absent", "x86_64").context("P1 unresolved GET")
}

#[test]
fn native_kvm_public_xml() -> Result<()> {
    check_kernel_xml(
        "x86_64",
        Some(("home:alice:compat-base", "standard")),
        |file| {
            let xml = match file {
                INSTALL_ONLY => fixture!("install-only-buildinfo.xml"),
                TRACKED => fixture!("tracked-buildinfo.xml"),
                MISSING => fixture!("missing-buildinfo.xml"),
                MISSING_RESULT => fixture!("missing-result.xml"),
                MISSING_HISTORY => fixture!("missing-history.xml"),
                _ => anyhow::bail!("unknown native KVM XML fixture {file}"),
            };
            Ok(Cow::Borrowed(xml))
        },
    )
}

#[test]
fn public_buildinfo_rejects_private_native_boot_fields() -> Result<()> {
    let xml = fixture!("install-only-buildinfo.xml");
    let deps = r#"<bdep name="kernel-obs-build""#;
    for (field, anchor, replacement) in [
        (
            "boot_failure",
            "</buildinfo>",
            "<boot_failure>handshake</boot_failure></buildinfo>",
        ),
        (
            "kernel_sha256",
            deps,
            r#"<bdep kernel_sha256="digest" name="kernel-obs-build""#,
        ),
        (
            "kernel_sha256",
            deps,
            r#"<bdep xmlns:worker="urn:obsr:worker" worker:kernel_sha256="digest" name="kernel-obs-build""#,
        ),
        (
            "project_boot_capable",
            "</buildinfo>",
            r#"<worker:project_boot_capable xmlns:worker="urn:obsr:worker">true</worker:project_boot_capable></buildinfo>"#,
        ),
        (
            "agent_rpm_sha256",
            deps,
            r#"<bdep agent_rpm_sha256="digest" name="kernel-obs-build""#,
        ),
    ] {
        let modified = xml.replacen(anchor, replacement, 1);
        let document = Document::parse(&modified).with_context(|| replacement.to_owned())?;
        let error = public_buildinfo(document.root_element(), "x86_64").expect_err(replacement);
        assert_eq!(
            error.to_string(),
            format!("public buildinfo leaked private field {field}"),
            "{replacement}"
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires public XML captures from an authorized native KVM pool"]
fn live_buildinfo() -> Result<()> {
    let dir = env::var_os("OBSR_QA_KVM_XML_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .context("set OBSR_QA_KVM_XML_DIR to the directory of live public XML captures")?;
    let arch = env::var("OBSR_QA_KVM_ARCH").context("set OBSR_QA_KVM_ARCH to x86_64 or aarch64")?;
    ensure!(
        matches!(arch.as_str(), "x86_64" | "aarch64"),
        "OBSR_QA_KVM_ARCH must be x86_64 or aarch64, got {arch:?}"
    );
    let origin = match env::var("OBSR_QA_KVM_ORIGIN") {
        Ok(origin) => Some(origin),
        Err(env::VarError::NotPresent) => None,
        Err(error) => return Err(error).context("read OBSR_QA_KVM_ORIGIN"),
    };
    let origin = origin
        .as_deref()
        .map(|value| {
            value
                .split_once('/')
                .filter(|(project, repo)| {
                    !project.trim().is_empty() && !repo.trim().is_empty() && !repo.contains('/')
                })
                .context("OBSR_QA_KVM_ORIGIN must be project/repository")
        })
        .transpose()?;

    let read = |file: &str| {
        let path = dir.join(file);
        fs::read_to_string(&path)
            .map(Cow::Owned)
            .with_context(|| format!("read required live XML capture {}", path.display()))
    };
    check_kernel_xml(&arch, origin, read)?;
    check_agent_xml(
        &arch,
        &read("leap-buildinfo.xml")?,
        &read("bootstrap-buildinfo.xml")?,
    )?;
    check_missing_xml(
        &arch,
        AGENT,
        "missing-agent-buildinfo.xml",
        "missing-agent-result.xml",
        "missing-agent-history.xml",
        read,
    )
}

fn check_agent_xml(arch: &str, leap: &str, bootstrap: &str) -> Result<()> {
    let leap = Document::parse(leap)?;
    let leap = leap.root_element();
    let kernel = resolved_vm_dep(leap, KERNEL, arch, true).context("stock Leap boot input")?;
    ensure!(
        kernel.arch == arch,
        "stock Leap {KERNEL} must target {arch}, got {}",
        kernel.arch
    );
    ensure!(
        named_deps(leap, AGENT).next().is_none(),
        "stock Leap must not gain a synthetic {AGENT} dependency"
    );
    let bootstrap = Document::parse(bootstrap)?;
    let bootstrap = bootstrap.root_element();
    let dep = exactly_one(named_deps(bootstrap, AGENT), "bootstrap agent dependency")?;
    let agent = resolved_vm_dep(
        bootstrap,
        AGENT,
        arch,
        dep.attribute("notmeta") == Some("1"),
    )
    .context("bootstrap boot input")?;
    ensure!(
        agent.arch == arch,
        "bootstrap {AGENT} must target {arch}, got {}",
        agent.arch
    );
    Ok(())
}

#[test]
fn public_buildinfo_distinguishes_absent_and_declared_agent() -> Result<()> {
    let leap = fixture!("install-only-buildinfo.xml").replace("x86_64", "aarch64");
    let bootstrap = leap.replace(KERNEL, AGENT);
    check_agent_xml("aarch64", &leap, &bootstrap)?;
    let undeclared = check_agent_xml("aarch64", &leap, &leap)
        .expect_err("dropping the bootstrap agent must not permit an embedded fallback");
    assert_eq!(undeclared.to_string(), "missing bootstrap agent dependency");
    let wrong_isa = bootstrap.replace(r#"arch="aarch64""#, r#"arch="x86_64""#);
    let wrong_isa = check_agent_xml("aarch64", &leap, &wrong_isa)
        .expect_err("a resolved wrong-ISA agent is not a valid bootstrap input");
    assert_eq!(
        wrong_isa.to_string(),
        "bootstrap obsr-guest-agent must target aarch64, got x86_64"
    );
    Ok(())
}

fn check_kernel_xml(
    arch: &str,
    origin: Option<(&str, &str)>,
    read: impl Fn(&str) -> Result<Cow<'static, str>>,
) -> Result<()> {
    let install_only_xml = read(INSTALL_ONLY)?;
    let install_only_doc =
        Document::parse(&install_only_xml).with_context(|| format!("parse {INSTALL_ONLY}"))?;
    let install_only = resolved_vm_dep(install_only_doc.root_element(), KERNEL, arch, true)
        .context(INSTALL_ONLY)?;
    let tracked_xml = read(TRACKED)?;
    let tracked_doc = Document::parse(&tracked_xml).with_context(|| format!("parse {TRACKED}"))?;
    let tracked =
        resolved_vm_dep(tracked_doc.root_element(), KERNEL, arch, false).context(TRACKED)?;
    ensure!(
        install_only == tracked,
        "{KERNEL} must resolve to the same package in {INSTALL_ONLY} and {TRACKED}: \
         {install_only:?} != {tracked:?}"
    );
    ensure!(
        install_only.arch == arch,
        "{KERNEL} binary must target {arch}, got {}",
        install_only.arch
    );
    if let Some(origin) = origin {
        ensure!(
            install_only.origin == origin,
            "{KERNEL} must resolve from {origin:?}, got {:?}",
            install_only.origin
        );
    }

    check_missing_xml(arch, KERNEL, MISSING, MISSING_RESULT, MISSING_HISTORY, read)
}

fn check_missing_xml(
    arch: &str,
    name: &str,
    buildinfo_file: &str,
    result_file: &str,
    history_file: &str,
    read: impl Fn(&str) -> Result<Cow<'static, str>>,
) -> Result<()> {
    let missing_xml = read(buildinfo_file)?;
    let missing_doc =
        Document::parse(&missing_xml).with_context(|| format!("parse {buildinfo_file}"))?;
    let missing_root = missing_doc.root_element();
    missing_dep(missing_root, name, arch).with_context(|| buildinfo_file.to_owned())?;
    let result_xml = read(result_file)?;
    let result_doc =
        Document::parse(&result_xml).with_context(|| format!("parse {result_file}"))?;
    missing_result(missing_root, result_doc.root_element(), arch, name)
        .with_context(|| result_file.to_owned())?;
    let history_xml = read(history_file)?;
    let history_doc =
        Document::parse(&history_xml).with_context(|| format!("parse {history_file}"))?;
    let history = history_doc.root_element();
    ensure!(
        history.has_tag_name("buildhistory"),
        "{history_file}: expected a public <buildhistory> response"
    );
    ensure!(
        !history.children().any(|node| node.is_element()),
        "{history_file}: the unresolved package must have an empty build history"
    );
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct Dependency<'a> {
    origin: (&'a str, &'a str),
    epoch: Option<&'a str>,
    version: &'a str,
    release: &'a str,
    arch: &'a str,
}

fn resolved_vm_dep<'a>(
    root: Node<'a, '_>,
    name: &str,
    target_arch: &str,
    notmeta: bool,
) -> Result<Dependency<'a>> {
    public_buildinfo(root, target_arch)?;
    ensure!(
        !root.children().any(|node| node.has_tag_name("error")),
        "{name} must resolve without a buildinfo error"
    );
    let dep = exactly_one(named_deps(root, name), &format!("bdep for {name}"))?;
    ensure!(
        dep.attribute("vminstall") == Some("1"),
        "{name} must be marked vminstall=\"1\""
    );
    for flag in ["installonly", "noinstall"] {
        ensure!(
            dep.attribute(flag).is_none(),
            "{name}: VMinstall must not set the {flag} directive"
        );
    }
    ensure!(
        dep.attribute("notmeta") == notmeta.then_some("1"),
        "{name} must have notmeta={:?}, got {:?}",
        notmeta.then_some("1"),
        dep.attribute("notmeta")
    );
    let origin = (
        required_attr(dep, "project")?,
        required_attr(dep, "repository")?,
    );
    ensure!(
        root.children().any(|node| {
            node.has_tag_name("path")
                && node.attribute("project") == Some(origin.0)
                && node.attribute("repository") == Some(origin.1)
        }),
        "{name} origin {origin:?} is not on the public buildinfo search path"
    );
    Ok(Dependency {
        origin,
        epoch: dep.attribute("epoch"),
        version: required_attr(dep, "version")?,
        release: required_attr(dep, "release")?,
        arch: required_attr(dep, "arch")?,
    })
}

fn public_buildinfo(root: Node<'_, '_>, arch: &str) -> Result<()> {
    const PRIVATE_FIELDS: &[&str] = &[
        "srcserver",
        "reposerver",
        "job",
        "masterdispatched",
        "object_id",
        "repository_arch",
        "local_path",
        // Native boot identity and worker trace fields. Public XML may still
        // name a source package, its repository, and the target arch.
        "architecture",
        "machine",
        "transport",
        "rpm_sha256",
        "kernel_sha256",
        "initrd_sha256",
        "combined_initrd_sha256",
        "overlay_sha256",
        "agent_sha256",
        "agent_rpm_sha256",
        "tool_closure_sha256",
        "profile_sha256",
        "composition_sha256",
        "cmdline_sha256",
        "console_hint",
        "run",
        "policy",
        "rpm",
        "isa",
        "kernel",
        "initrd",
        "overlay",
        "profile",
        "composition",
        "stage",
        // Private worker protocol fields.
        "boot_failure",
        "project_boot_capable",
    ];

    ensure!(root.has_tag_name("buildinfo"), "expected <buildinfo>");
    let target_arch = exactly_one(
        root.children().filter(|node| node.has_tag_name("arch")),
        "buildinfo arch",
    )?;
    ensure!(
        target_arch.text() == Some(arch),
        "expected buildinfo target arch {arch}, got {:?}",
        target_arch.text()
    );

    for node in root.descendants().filter(Node::is_element) {
        for field in std::iter::once(node.tag_name().name())
            .chain(node.attributes().map(|attribute| attribute.name()))
        {
            ensure!(
                !PRIVATE_FIELDS.contains(&field),
                "public buildinfo leaked private field {field}"
            );
        }
        if node.has_tag_name("bdep") {
            for field in node.attributes().map(|attribute| attribute.name()).chain(
                node.children()
                    .filter(Node::is_element)
                    .map(|child| child.tag_name().name()),
            ) {
                ensure!(
                    !matches!(field, "binary" | "package" | "repoarch"),
                    "public bdep {:?} leaked private field {field}",
                    node.attribute("name")
                );
            }
        }
    }
    Ok(())
}

fn missing_dep(root: Node<'_, '_>, name: &str, arch: &str) -> Result<()> {
    public_buildinfo(root, arch)?;
    let error = exactly_one(
        root.children().filter(|node| node.has_tag_name("error")),
        "buildinfo error",
    )?;
    let error = error.text().unwrap_or_default();
    ensure!(
        error.starts_with("unresolvable:") && mentions_dep(error, name),
        "expected an unresolvable error naming {name}, got {error:?}"
    );
    ensure!(
        named_deps(root, name).next().is_none(),
        "missing {name} must not be emitted as a resolved bdep"
    );
    Ok(())
}

fn missing_result(missing: Node<'_, '_>, root: Node<'_, '_>, arch: &str, name: &str) -> Result<()> {
    ensure!(root.has_tag_name("resultlist"), "expected <resultlist>");
    let project = required_attr(missing, "project")?;
    let repo = required_attr(missing, "repository")?;
    let package = required_attr(missing, "package")?;
    let result = exactly_one(
        root.children().filter(|node| {
            node.has_tag_name("result")
                && node.attribute("project") == Some(project)
                && node.attribute("repository") == Some(repo)
                && node.attribute("arch") == Some(arch)
        }),
        &format!("result for {project}/{repo}/{arch}"),
    )?;
    let status = exactly_one(
        result.children().filter(|node| {
            node.has_tag_name("status") && node.attribute("package") == Some(package)
        }),
        &format!("status for {package}"),
    )?;
    ensure!(
        status.attribute("code") == Some("unresolvable"),
        "{package} must remain unresolvable, got {:?}",
        status.attribute("code")
    );
    let details = exactly_one(
        status
            .children()
            .filter(|node| node.has_tag_name("details")),
        "unresolvable status details",
    )?;
    let details = details.text().unwrap_or_default();
    ensure!(
        mentions_dep(details, name),
        "unresolvable details must identify {name}, got {details:?}"
    );
    Ok(())
}

fn mentions_dep(text: &str, name: &str) -> bool {
    text.split(|ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '-' | '_' | '.'))
        .any(|word| word == name)
}

fn named_deps<'a, 'input>(
    root: Node<'a, 'input>,
    name: &str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    root.children()
        .filter(move |node| node.has_tag_name("bdep") && node.attribute("name") == Some(name))
}

fn required_attr<'a>(node: Node<'a, '_>, name: &str) -> Result<&'a str> {
    node.attribute(name)
        .filter(|value| !value.trim().is_empty())
        .with_context(|| format!("<{}> needs a nonempty {name}", node.tag_name().name()))
}

fn exactly_one<T>(mut nodes: impl Iterator<Item = T>, label: &str) -> Result<T> {
    let node = nodes.next().with_context(|| format!("missing {label}"))?;
    ensure!(nodes.next().is_none(), "duplicate {label}");
    Ok(node)
}

#[test]
fn native_kvm_rpmlist_keeps_vm_install_separate_from_metadata_tracking() -> Result<()> {
    for (file, xml) in [
        (INSTALL_ONLY, fixture!("install-only-buildinfo.xml")),
        (TRACKED, fixture!("tracked-buildinfo.xml")),
    ] {
        let document = Document::parse(xml).context(file)?;
        check_rpmlist(document.root_element(), fixture!("rpmlist.txt")).context(file)?;
    }
    Ok(())
}

fn check_rpmlist(root: Node<'_, '_>, rpmlist: &str) -> Result<()> {
    let deps = || root.children().filter(|node| node.has_tag_name("bdep"));
    let mut lines = rpmlist.lines();
    for dep in deps() {
        let name = required_attr(dep, "name")?;
        let line = lines
            .next()
            .with_context(|| format!("missing rpmlist row for {name}"))?;
        let (listed_name, path) = line
            .split_once(' ')
            .with_context(|| format!("expected rpmlist name and path, got {line:?}"))?;
        ensure!(
            listed_name == name,
            "expected rpmlist row for {name}, got {line:?}"
        );
        let path = Path::new(path);
        let file = format!(
            "{name}-{}-{}.{}.rpm",
            required_attr(dep, "version")?,
            required_attr(dep, "release")?,
            required_attr(dep, "arch")?
        );
        ensure!(
            path.is_absolute()
                && path.file_name().and_then(|name| name.to_str()) == Some(file.as_str()),
            "expected an absolute path to {file}, got {}",
            path.display()
        );
    }
    for flag in [
        "preinstall",
        "vminstall",
        "runscripts",
        "noinstall",
        "installonly",
    ] {
        let line = lines
            .next()
            .with_context(|| format!("missing rpmlist directive {flag}"))?;
        let (listed_flag, names) = line
            .split_once(':')
            .with_context(|| format!("expected rpmlist directive, got {line:?}"))?;
        let expected = deps()
            .filter(|dep| dep.attribute(flag) == Some("1"))
            .filter_map(|dep| dep.attribute("name"));
        ensure!(
            listed_flag == flag && names.split_ascii_whitespace().eq(expected),
            "rpmlist directive differs from buildinfo: expected {flag}, got {line:?}"
        );
    }
    ensure!(
        lines.next().is_none(),
        "unexpected extra rpmlist row or directive"
    );
    Ok(())
}
