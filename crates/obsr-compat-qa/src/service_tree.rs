//! Black-box proof of OBS service tree identities and their HTTP references.

use std::collections::BTreeMap;
use std::ops::Range;

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};
use roxmltree::{Document, Node};

use crate::checksum::lowercase_hex;
use crate::http::Response;
use crate::rewrite::Rewrites;
use crate::scenario::{Body, Scenario, Step};
use crate::xml;

const SCENARIO: &str = "p2-source/service-tree";
const TOKEN_SCENARIO: &str = "p2-source/token-runservice";
const FAILURE_SCENARIO: &str = "p2-source/service-failure";
const PROJECT: &str = "home:alice:q0-services";
const CHAIN: &str = "chain";
const LINK: &str = "linked";
const CHAIN_PACKAGE: Package = Package {
    project: PROJECT,
    name: CHAIN,
};
const LINK_PACKAGE: Package = Package {
    project: PROJECT,
    name: LINK,
};
const TOKEN_PACKAGE: Package = Package {
    project: "home:alice:q0-token-service",
    name: "observed",
};
const FAILED_PACKAGE: Package = Package {
    project: "home:alice:q0-service-failure",
    name: "demo",
};
const FIRST_REV: &str = "2";
const RERUN_REV: &str = "3";
const MERGED_REV: &str = "4";

#[derive(Debug, Default)]
pub(crate) struct Validated {
    replacements: BTreeMap<usize, Vec<Replacement>>,
}

#[derive(Debug)]
struct Replacement {
    range: Range<usize>,
    reference: &'static str,
}

impl Validated {
    /// Returns an XML comparison view of only the references proved by validation.
    ///
    /// The original response is still used for schema checks and recordings.
    pub(crate) fn comparison_body(&self, index: usize, response: &Response) -> Option<Vec<u8>> {
        let replacements = self.replacements.get(&index)?;
        let body = response.body.as_deref()?;
        let mut comparable = Vec::with_capacity(body.len());
        let mut start = 0;
        for replacement in replacements {
            comparable.extend_from_slice(&body[start..replacement.range.start]);
            comparable.extend_from_slice(replacement.reference.as_bytes());
            start = replacement.range.end;
        }
        comparable.extend_from_slice(&body[start..]);
        Some(comparable)
    }

    fn add(&mut self, sample: &XmlSample<'_>, range: Range<usize>, reference: &'static str) {
        self.replacements
            .entry(sample.index)
            .or_default()
            .push(Replacement { range, reference });
    }
}

/// Recompute service and link identities before allowing any cross-target substitutions.
///
/// # Errors
/// Fails if version, file, or revision-history evidence is incomplete or inconsistent.
pub(crate) fn validate(scenario: &Scenario, responses: &[Response]) -> Result<Validated> {
    let verify: fn(&Observed<'_>, &mut Validated) -> Result<()> = match scenario.id.as_str() {
        SCENARIO => verify_service_chain,
        TOKEN_SCENARIO => verify_token_chain,
        FAILURE_SCENARIO => verify_failed_chain,
        _ => return Ok(Validated::default()),
    };
    ensure!(
        scenario.steps.len() == responses.len(),
        "incomplete service tree observations"
    );
    let observed = Observed {
        steps: &scenario.steps,
        responses,
    };
    let mut proof = Validated::default();
    verify(&observed, &mut proof)?;
    for replacements in proof.replacements.values_mut() {
        replacements.sort_unstable_by_key(|replacement| replacement.range.start);
    }
    Ok(proof)
}

fn verify_service_chain(observed: &Observed<'_>, proof: &mut Validated) -> Result<()> {
    let history_sample = observed.xml("tree-history", "revisionlist")?;
    let final_history_sample = observed.xml("tree-merged-history", "revisionlist")?;
    let history = history_sample.history::<3>()?;
    let final_history = final_history_sample.history::<4>()?;
    ensure!(
        history
            .iter()
            .zip(&final_history)
            .all(|(before, after)| before.digest == after.digest && before.time == after.time),
        "merging the service result changed revision history"
    );

    let first = Run::load(observed, "first", FIRST_REV)?;
    let first_tree = first.verify(observed, &history[1], proof, FIRST, None)?;
    let rerun = Run::load(observed, "rerun", RERUN_REV)?;
    let rerun_tree = rerun.verify(observed, &history[2], proof, RERUN, Some(&first_tree))?;

    verify_seed(&first_tree.raw, &history[0])?;
    verify_commit(observed, "tree-seed", "1", &history[0], None, proof)?;
    verify_commit(
        observed,
        "tree-first-commit",
        FIRST_REV,
        &history[1],
        Some(FIRST.raw),
        proof,
    )?;
    ensure!(
        first_tree.raw == rerun_tree.raw,
        "runservice rerun changed the original source files"
    );
    ensure!(
        first_tree.mark != rerun_tree.mark && history[1].digest != history[2].digest,
        "runservice rerun reused the previous tree identity"
    );
    for (index, reference) in [(1, FIRST.raw), (2, RERUN.raw)] {
        proof.add(
            &history_sample,
            history[index].digest_node.range(),
            reference,
        );
        proof.add(
            &final_history_sample,
            final_history[index].digest_node.range(),
            reference,
        );
    }
    verify_link(observed, &rerun_tree, proof)?;
    verify_merge(observed, &rerun_tree, &final_history[3], proof)
}

fn verify_seed(entries: &Entries<'_>, seed: &Revision<'_, '_>) -> Result<()> {
    let digest = tree_digest(digests(entries).filter(|(name, _)| *name != "_service"));
    equals("seed history srcmd5", seed.digest, &digest)
}

fn verify_token_chain(observed: &Observed<'_>, proof: &mut Validated) -> Result<()> {
    let history_sample = observed.xml("token-service-history", "revisionlist")?;
    let history = history_sample.history::<4>()?;
    let raw_samples = [
        observed.xml("settle-initial-run", "directory")?,
        observed.xml("generic-run-produced-new-revision", "directory")?,
        observed.xml("dedicated-run-produced-new-revision", "directory")?,
    ];
    let runs = [
        (
            "2",
            "token-initial-by-mark",
            RunReferences {
                raw: "service-tree:token-initial:raw",
                mark: "service-tree:token-initial:mark",
            },
        ),
        (
            "3",
            "token-generic-by-mark",
            RunReferences {
                raw: "service-tree:token-generic:raw",
                mark: "service-tree:token-generic:mark",
            },
        ),
        (
            "4",
            "token-dedicated-by-mark",
            RunReferences {
                raw: "service-tree:token-dedicated:raw",
                mark: "service-tree:token-dedicated:mark",
            },
        ),
    ];
    let mut previous = None;
    for ((sample, (rev, by_mark, references)), revision) in
        raw_samples.iter().zip(runs).zip(&history[1..])
    {
        let entries = sample.directory(TOKEN_PACKAGE.name, rev)?;
        let mark = verify_raw(
            sample,
            TOKEN_PACKAGE,
            &entries,
            revision,
            ServiceState::Succeeded,
            references,
            proof,
        )?;
        if let Some((previous_entries, previous_mark, previous_digest)) = &previous {
            ensure!(
                *previous_entries == entries,
                "Token service rerun changed the original files"
            );
            ensure!(
                *previous_mark != mark && *previous_digest != revision.digest,
                "Token service rerun reused the previous tree identity"
            );
        } else {
            verify_seed(&entries, &history[0])?;
            observed.verify_files(
                "token-service",
                TOKEN_PACKAGE,
                rev,
                &entries,
                None,
                |_, _| None,
            )?;
        }
        // verify_file only validates its input; the successful result has no
        // generated members and must be an unchanged real-file manifest.
        let by_mark = observed.xml(by_mark, "directory")?;
        verify_result(
            &by_mark,
            TOKEN_PACKAGE.name,
            &entries,
            mark,
            revision,
            references,
            proof,
        )?;
        proof.add(
            &history_sample,
            revision.digest_node.range(),
            references.raw,
        );
        previous = Some((entries, mark, revision.digest));
    }
    Ok(())
}

fn verify_failed_chain(observed: &Observed<'_>, proof: &mut Validated) -> Result<()> {
    let history_sample = observed.xml("failure-history", "revisionlist")?;
    let history = history_sample.history::<2>()?;
    let sample = observed.xml("failure-raw", "directory")?;
    let raw = sample.directory(FAILED_PACKAGE.name, FIRST_REV)?;
    let references = RunReferences {
        raw: "service-tree:failed:raw",
        mark: "service-tree:failed:mark",
    };
    verify_raw(
        &sample,
        FAILED_PACKAGE,
        &raw,
        &history[1],
        ServiceState::Failed,
        references,
        proof,
    )?;
    verify_seed(&raw, &history[0])?;
    observed.verify_files("failure", FAILED_PACKAGE, FIRST_REV, &raw, None, |_, _| {
        None
    })?;
    proof.add(
        &history_sample,
        history[1].digest_node.range(),
        references.raw,
    );
    Ok(())
}

#[derive(Clone, Copy)]
struct Package {
    project: &'static str,
    name: &'static str,
}

struct Observed<'a> {
    steps: &'a [Step],
    responses: &'a [Response],
}

impl<'a> Observed<'a> {
    fn xml(&self, name: &str, element: &str) -> Result<XmlSample<'a>> {
        let (index, step) = self
            .steps
            .iter()
            .enumerate()
            .find(|(_, step)| step.name == name)
            .with_context(|| format!("missing service tree step {name}"))?;
        ensure!(
            matches!(step.body, Body::Xml(_)),
            "{name}: service tree evidence must be compared as XML"
        );
        let body = retained(step, &self.responses[index])?;
        let document = parse_xml(body).with_context(|| format!("parse {name}"))?;
        ensure!(
            document.root_element().has_tag_name(element),
            "{name}: expected <{element}>"
        );
        Ok(XmlSample {
            index,
            step,
            document,
        })
    }

    fn verify_files<'sample>(
        &self,
        label: &str,
        package: Package,
        rev: &str,
        raw: &Entries<'sample>,
        expanded: Option<&Entries<'sample>>,
        previous: impl Fn(&str, &Entry<'_>) -> Option<&'sample [u8]>,
    ) -> Result<BTreeMap<&'sample str, &'sample [u8]>>
    where
        'a: 'sample,
    {
        let step_prefix = format!("{label}-file-");
        let Package {
            project,
            name: package,
        } = package;
        let path_prefix = format!("/source/{project}/{package}/");
        let mut files = BTreeMap::new();
        for (step, response) in self.steps.iter().zip(self.responses) {
            if !step.name.starts_with(&step_prefix) {
                continue;
            }
            let (path, query) =
                step.request.path.split_once('?').with_context(|| {
                    format!("{}: file request must select rev={rev}", step.name)
                })?;
            let name = path.strip_prefix(&path_prefix).with_context(|| {
                format!("{}: file request must be under {path_prefix}", step.name)
            })?;
            let entries = if query.split('&').any(|field| field == "expand=1") {
                expanded.context("file request refers to an unobserved expanded directory")?
            } else {
                raw
            };
            ensure!(
                step.request.method == "GET"
                    && matches!(step.body, Body::Bytes | Body::Text)
                    && query_value(query, "rev") == Some(rev),
                "{}: file request must compare a GET pinned to rev={rev}",
                step.name
            );
            let entry = entries
                .get(name)
                .with_context(|| format!("{}: {name} not in its directory", step.name))?;
            let body = retained(step, response)?;
            let size = body.len() as u64;
            let digest = md5(body);
            ensure!(
                entry.size == size && entry.digest == digest,
                "{}: {name} bytes do not match directory size/MD5",
                step.name
            );
            files.insert(name, body);
        }
        for (&name, entry) in raw.iter().chain(expanded.into_iter().flatten()) {
            if let std::collections::btree_map::Entry::Vacant(file) = files.entry(name) {
                let bytes = previous(name, entry)
                    .with_context(|| format!("missing file bytes for {label} {package}/{name}"))?;
                file.insert(bytes);
            }
        }
        Ok(files)
    }
}

struct XmlSample<'a> {
    index: usize,
    step: &'a Step,
    document: Document<'a>,
}

impl XmlSample<'_> {
    fn root(&self) -> Node<'_, '_> {
        self.document.root_element()
    }

    fn attr(
        &self,
        node: Node<'_, '_>,
        name: &str,
        expected: &str,
        reference: Option<&'static str>,
        proof: &mut Validated,
    ) -> Result<()> {
        let attribute = node.attribute_node(name).with_context(|| {
            format!(
                "{}: missing {}@{name}",
                self.step.name,
                node.tag_name().name()
            )
        })?;
        equals(
            &format!("{} @{name}", self.step.name),
            attribute.value(),
            expected,
        )?;
        if let Some(reference) = reference {
            proof.add(self, attribute.range_value(), reference);
        }
        Ok(())
    }

    fn directory<'a>(&'a self, package: &str, rev: &str) -> Result<Entries<'a>> {
        let root = self.root();
        ensure!(
            root.attribute("name") == Some(package)
                && root.attribute("rev") == Some(rev)
                && root.attribute("error").is_none(),
            "{}: expected successful directory for {package} rev={rev}",
            self.step.name
        );
        let mut entries = Entries::new();
        for entry in root.children().filter(|node| node.has_tag_name("entry")) {
            let name = required(entry, "name")?;
            let digest = required(entry, "md5")?;
            let size = required(entry, "size")?
                .parse()
                .context("invalid entry size")?;
            ensure!(
                !name.is_empty()
                    && !name.contains(['/', '\n', '\r'])
                    && entry.attribute("error").is_none()
                    && valid_digest(digest),
                "{}: invalid real file entry {name:?}",
                self.step.name
            );
            ensure!(
                entries.insert(name, Entry { digest, size }).is_none(),
                "{}: duplicate file {name}",
                self.step.name
            );
        }
        Ok(entries)
    }

    fn history<const N: usize>(&self) -> Result<[Revision<'_, '_>; N]> {
        let mut records: Vec<Revision<'_, '_>> = Vec::with_capacity(N);
        for node in self.root().children().filter(Node::is_element) {
            let expected = records.len() + 1;
            let record = revision(node)?;
            ensure!(
                record.number as usize == expected,
                "{}: expected revision {expected}",
                self.step.name
            );
            if let Some(prior) = records.last() {
                ensure!(prior.time <= record.time, "nonmonotonic revision times");
            }
            records.push(record);
        }
        records.try_into().ok().with_context(|| {
            format!(
                "{}: history must contain exactly {N} revisions",
                self.step.name
            )
        })
    }
}

type Entries<'a> = BTreeMap<&'a str, Entry<'a>>;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Entry<'a> {
    digest: &'a str,
    size: u64,
}

struct Revision<'doc, 'body> {
    number: u32,
    digest: &'doc str,
    digest_node: Node<'doc, 'body>,
    time: u64,
}

fn revision<'doc, 'body>(node: Node<'doc, 'body>) -> Result<Revision<'doc, 'body>> {
    ensure!(node.has_tag_name("revision"), "expected <revision>");
    let number = required(node, "rev")?
        .parse()
        .context("invalid revision number")?;
    let digest = child(node, "srcmd5")?;
    let digest_node = digest.first_child().context("empty revision srcmd5")?;
    ensure!(
        digest_node.is_text() && digest_node.next_sibling().is_none(),
        "invalid revision srcmd5"
    );
    let digest = digest_node.text().context("invalid revision srcmd5")?;
    ensure!(valid_digest(digest), "invalid revision srcmd5");
    let time = child(node, "time")?
        .text()
        .context("missing revision time")?
        .parse()
        .context("invalid revision time")?;
    Ok(Revision {
        number,
        digest,
        digest_node,
        time,
    })
}

fn verify_commit(
    observed: &Observed<'_>,
    step_name: &str,
    rev: &str,
    expected: &Revision<'_, '_>,
    reference: Option<&'static str>,
    proof: &mut Validated,
) -> Result<()> {
    let sample = observed.xml(step_name, "revision")?;
    let root = sample.root();
    equals(step_name, required(root, "rev")?, rev)?;
    let commit = revision(root)?;
    equals(step_name, commit.digest, expected.digest)?;
    ensure!(
        commit.time == expected.time,
        "{step_name}: time differs from history"
    );
    if let Some(reference) = reference {
        proof.add(&sample, commit.digest_node.range(), reference);
    }
    Ok(())
}

struct Run<'a> {
    label: &'static str,
    rev: &'static str,
    raw: XmlSample<'a>,
    expanded: XmlSample<'a>,
    by_mark: XmlSample<'a>,
    info: XmlSample<'a>,
}

struct RunTrees<'a> {
    raw: Entries<'a>,
    expanded: Entries<'a>,
    files: BTreeMap<&'a str, &'a [u8]>,
    mark: &'a str,
}

#[derive(Clone, Copy)]
struct RunReferences {
    raw: &'static str,
    mark: &'static str,
}

const FIRST: RunReferences = RunReferences {
    raw: "service-tree:first:raw",
    mark: "service-tree:first:mark",
};
const RERUN: RunReferences = RunReferences {
    raw: "service-tree:rerun:raw",
    mark: "service-tree:rerun:mark",
};
const EXPANDED_LINK: &str = "service-tree:linked:expanded";

impl<'a> Run<'a> {
    fn load(observed: &Observed<'a>, label: &'static str, rev: &'static str) -> Result<Self> {
        Ok(Self {
            label,
            rev,
            raw: observed.xml(&format!("tree-{label}-raw"), "directory")?,
            expanded: observed.xml(&format!("tree-{label}-expanded"), "directory")?,
            by_mark: observed.xml(&format!("tree-{label}-by-mark"), "directory")?,
            info: observed.xml(&format!("tree-{label}-info"), "sourceinfo")?,
        })
    }

    fn verify<'doc>(
        &'doc self,
        observed: &Observed<'doc>,
        history: &Revision<'_, '_>,
        proof: &mut Validated,
        references: RunReferences,
        previous_run: Option<&RunTrees<'doc>>,
    ) -> Result<RunTrees<'doc>> {
        let raw = self.raw.directory(CHAIN, self.rev)?;
        let expanded = self.expanded.directory(CHAIN, self.rev)?;
        ensure!(
            raw.iter()
                .all(|(name, entry)| expanded.get(name) == Some(entry))
                && expanded.keys().any(|name| generated(name)),
            "{}: service expansion must preserve input files and add generated output",
            self.label
        );
        let mark = verify_raw(
            &self.raw,
            CHAIN_PACKAGE,
            &raw,
            history,
            ServiceState::Succeeded,
            references,
            proof,
        )?;
        check_unlinked(self.expanded.root())?;

        let expanded_info = serviceinfo(self.expanded.root(), ServiceState::Succeeded)?;
        self.expanded.attr(
            self.expanded.root(),
            "srcmd5",
            mark,
            Some(references.mark),
            proof,
        )?;
        self.expanded.attr(
            expanded_info,
            "lsrcmd5",
            history.digest,
            Some(references.raw),
            proof,
        )?;
        verify_result(
            &self.by_mark,
            CHAIN,
            &expanded,
            mark,
            history,
            references,
            proof,
        )?;

        let files = observed.verify_files(
            &format!("tree-{}", self.label),
            CHAIN_PACKAGE,
            self.rev,
            &raw,
            Some(&expanded),
            |name, entry| {
                let run = previous_run?;
                run.verified_file(&run.raw, name, entry)
            },
        )?;
        verify_info(
            &self.info,
            CHAIN,
            self.rev,
            &expanded,
            (mark, references.mark),
            None,
            proof,
        )?;
        Ok(RunTrees {
            raw,
            expanded,
            files,
            mark,
        })
    }
}

fn verify_raw<'doc>(
    sample: &'doc XmlSample<'_>,
    package: Package,
    files: &Entries<'_>,
    history: &Revision<'_, '_>,
    state: ServiceState,
    references: RunReferences,
    proof: &mut Validated,
) -> Result<&'doc str> {
    check_unlinked(sample.root())?;
    ensure!(
        files.contains_key("_service") && files.keys().all(|name| !generated(name)),
        "{}: raw revision must contain its service definition and no generated files",
        sample.step.name
    );
    let ordinary_info = serviceinfo(sample.root(), state)?;
    let attribute = ordinary_info
        .attribute_node("xsrcmd5")
        .context("missing serviceinfo@xsrcmd5")?;
    let mark = attribute.value();
    // The mark writer and revision writer read wall time separately; a commit
    // crossing a second boundary may use the preceding second for its mark.
    let previous = history.number.checked_sub(1).filter(|number| *number != 0);
    ensure!(
        [history.time, history.time.saturating_sub(1)]
            .into_iter()
            .any(|second| mark == service_mark(package, second, previous, digests(files))),
        "{}: service mark does not match project, revision time, previous rev and files",
        sample.step.name
    );
    let raw_digest = original_tree(mark, digests(files));
    equals("history srcmd5", history.digest, &raw_digest)?;
    sample.attr(
        sample.root(),
        "srcmd5",
        &raw_digest,
        Some(references.raw),
        proof,
    )?;
    proof.add(sample, attribute.range_value(), references.mark);
    Ok(mark)
}

fn verify_result(
    sample: &XmlSample<'_>,
    package: &str,
    expected_files: &Entries<'_>,
    mark: &str,
    history: &Revision<'_, '_>,
    references: RunReferences,
    proof: &mut Validated,
) -> Result<()> {
    // Unlike numeric expand=1, a direct lookup reads the stored /LSERVICE
    // back-reference instead of filling it from the selected user revision.
    check_unlinked(sample.root())?;
    let stored = sample.directory(package, mark)?;
    ensure!(
        stored == *expected_files,
        "{}: numeric and mark trees differ",
        sample.step.name
    );
    let info = serviceinfo(sample.root(), ServiceState::Stored)?;
    sample.attr(info, "lsrcmd5", history.digest, Some(references.raw), proof)?;
    for name in ["rev", "srcmd5"] {
        sample.attr(sample.root(), name, mark, Some(references.mark), proof)?;
    }
    Ok(())
}

fn verify_info(
    sample: &XmlSample<'_>,
    package: &str,
    rev: &str,
    entries: &Entries<'_>,
    effective: (&str, &'static str),
    local: Option<&str>,
    proof: &mut Validated,
) -> Result<()> {
    let root = sample.root();
    ensure!(
        root.attribute("package") == Some(package)
            && root.attribute("rev") == Some(rev)
            && optional_child(root, "error")?.is_none(),
        "{}: invalid sourceinfo for {package} rev={rev}",
        sample.step.name
    );
    sample.attr(root, "srcmd5", effective.0, Some(effective.1), proof)?;
    equals(
        "real-file verifymd5",
        required(root, "verifymd5")?,
        &tree_digest(digests(entries)),
    )?;
    ensure!(
        root.attribute("lsrcmd5") == local,
        "{}: wrong local source reference",
        sample.step.name
    );
    Ok(())
}

fn verify_link(
    observed: &Observed<'_>,
    target: &RunTrees<'_>,
    proof: &mut Validated,
) -> Result<()> {
    let raw_sample = observed.xml("tree-linked-raw", "directory")?;
    let expanded_sample = observed.xml("tree-linked-expanded", "directory")?;
    let info = observed.xml("tree-linked-info", "sourceinfo")?;
    let raw = raw_sample.directory(LINK, "1")?;
    let local_digest = tree_digest(digests(&raw));
    let expanded_digest = linked_tree(target.mark, &local_digest);
    let expanded = expanded_sample.directory(LINK, &expanded_digest)?;
    let files = observed.verify_files(
        "tree-linked",
        LINK_PACKAGE,
        "1",
        &raw,
        Some(&expanded),
        |name, entry| target.verified_file(&target.expanded, name, entry),
    )?;
    let link = parse_xml(files.get("_link").context("missing _link file")?)?;
    let definition = link.root_element();
    ensure!(
        definition.has_tag_name("link")
            && definition.attribute("package") == Some(CHAIN)
            && definition.attribute("project").unwrap_or(PROJECT) == PROJECT
            && definition.attribute("rev") == Some(RERUN_REV)
            && !definition.children().any(|node| node.is_element()),
        "linked fixture must select the unpatched rerun tree"
    );
    let mut overlay: Entries<'_> = target.expanded.clone();
    overlay.extend(raw.iter().filter(|(name, _)| **name != "_link"));
    ensure!(
        overlay == expanded,
        "link expansion differs from the target tree and local overlay"
    );

    raw_sample.attr(raw_sample.root(), "srcmd5", &local_digest, None, proof)?;
    let raw_link = linkinfo(raw_sample.root())?;
    raw_sample.attr(raw_link, "lsrcmd5", &local_digest, None, proof)?;
    raw_sample.attr(raw_link, "srcmd5", target.mark, Some(RERUN.mark), proof)?;
    raw_sample.attr(
        raw_link,
        "xsrcmd5",
        &expanded_digest,
        Some(EXPANDED_LINK),
        proof,
    )?;
    expanded_sample.attr(
        expanded_sample.root(),
        "srcmd5",
        &expanded_digest,
        Some(EXPANDED_LINK),
        proof,
    )?;
    expanded_sample.attr(
        expanded_sample.root(),
        "rev",
        &expanded_digest,
        Some(EXPANDED_LINK),
        proof,
    )?;
    let expanded_link = linkinfo(expanded_sample.root())?;
    expanded_sample.attr(expanded_link, "lsrcmd5", &local_digest, None, proof)?;
    expanded_sample.attr(
        expanded_link,
        "srcmd5",
        target.mark,
        Some(RERUN.mark),
        proof,
    )?;
    verify_info(
        &info,
        LINK,
        "1",
        &expanded,
        (&expanded_digest, EXPANDED_LINK),
        Some(&local_digest),
        proof,
    )
}

fn verify_merge(
    observed: &Observed<'_>,
    run: &RunTrees<'_>,
    final_revision: &Revision<'_, '_>,
    proof: &mut Validated,
) -> Result<()> {
    let sample = observed.xml("tree-merged-raw", "directory")?;
    let merged = sample.directory(CHAIN, MERGED_REV)?;
    check_unlinked(sample.root())?;
    ensure!(
        optional_child(sample.root(), "serviceinfo")?.is_none(),
        "merge scheduled another service run"
    );
    let mut expected = run.expanded.clone();
    for (&name, entry) in &run.expanded {
        if generated(name) {
            expected.remove(name);
            let unprefixed = name
                .rsplit_once(':')
                .context("malformed generated filename")?
                .1;
            expected.insert(unprefixed, *entry);
        }
    }
    // The service definition is rewritten and is checked structurally below.
    expected.remove("_service");
    ensure!(
        expected
            .iter()
            .eq(merged.iter().filter(|(name, _)| **name != "_service")),
        "merge did not promote the generated files to ordinary files"
    );
    let files = observed.verify_files(
        "tree-merged",
        CHAIN_PACKAGE,
        MERGED_REV,
        &merged,
        None,
        |_, _| None,
    )?;
    verify_buildtime(
        run.files
            .get("_service")
            .context("missing original _service file")?,
        files
            .get("_service")
            .context("merge lost the buildtime service definition")?,
    )?;
    let digest = tree_digest(digests(&merged));
    equals("merge history srcmd5", final_revision.digest, &digest)?;
    sample.attr(sample.root(), "srcmd5", &digest, None, proof)?;
    verify_commit(
        observed,
        "tree-merge",
        MERGED_REV,
        final_revision,
        None,
        proof,
    )
}

impl<'a> RunTrees<'a> {
    fn verified_file(
        &self,
        entries: &Entries<'_>,
        name: &str,
        entry: &Entry<'_>,
    ) -> Option<&'a [u8]> {
        if entries.get(name)? == entry {
            self.files.get(name).copied()
        } else {
            None
        }
    }
}

fn verify_buildtime(original: &[u8], merged: &[u8]) -> Result<()> {
    let original_doc = parse_xml(original)?;
    let merged_doc = parse_xml(merged)?;
    let original_root = original_doc.root_element();
    let merged_root = merged_doc.root_element();
    ensure!(
        original_root.has_tag_name("services") && merged_root.has_tag_name("services"),
        "invalid _service definition"
    );
    let mut expected = original_root
        .children()
        .filter(|node| node.has_tag_name("service") && node.attribute("mode") == Some("buildtime"));
    ensure!(
        expected.clone().next().is_some(),
        "fixture has no buildtime service"
    );
    for service in merged_root.children().filter(Node::is_element) {
        let original_service = expected
            .next()
            .context("merge kept a non-buildtime service")?;
        let normalize = |body| xml::normalize(body, &xml::Options::default(), &Rewrites::default());
        ensure!(
            normalize(&original[original_service.range()])?.canonical
                == normalize(&merged[service.range()])?.canonical,
            "merge changed the buildtime service definition"
        );
    }
    ensure!(
        expected.next().is_none(),
        "merge lost a buildtime service definition"
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum ServiceState {
    Succeeded,
    Failed,
    Stored,
}

fn serviceinfo<'doc, 'body>(
    node: Node<'doc, 'body>,
    state: ServiceState,
) -> Result<Node<'doc, 'body>> {
    let info = child(node, "serviceinfo")?;
    let error = optional_child(info, "error")?;
    let (code, correct_error) = match state {
        ServiceState::Succeeded => (Some("succeeded"), error.is_none()),
        ServiceState::Failed => (
            Some("failed"),
            error
                .and_then(|node| node.text())
                .is_some_and(|text| !text.trim().is_empty()),
        ),
        ServiceState::Stored => (None, error.is_none()),
    };
    ensure!(
        info.attribute("code") == code && correct_error,
        "invalid serviceinfo for expected code {code:?}"
    );
    Ok(info)
}

fn linkinfo<'doc, 'body>(node: Node<'doc, 'body>) -> Result<Node<'doc, 'body>> {
    let info = child(node, "linkinfo")?;
    ensure!(
        info.attribute("project") == Some(PROJECT)
            && info.attribute("package") == Some(CHAIN)
            && info.attribute("rev") == Some(RERUN_REV)
            && info.attribute("error").is_none()
            && optional_child(node, "serviceinfo")?.is_none(),
        "invalid linkinfo for service-backed target"
    );
    Ok(info)
}

fn check_unlinked(node: Node<'_, '_>) -> Result<()> {
    ensure!(
        optional_child(node, "linkinfo")?.is_none(),
        "unexpected link in service tree"
    );
    Ok(())
}

fn generated(name: &str) -> bool {
    name.starts_with("_service:") || name.starts_with("_service_")
}

fn required<'doc>(node: Node<'doc, '_>, attribute: &str) -> Result<&'doc str> {
    node.attribute(attribute)
        .with_context(|| format!("missing {}@{attribute}", node.tag_name().name()))
}

fn child<'doc, 'body>(node: Node<'doc, 'body>, name: &str) -> Result<Node<'doc, 'body>> {
    optional_child(node, name)?.with_context(|| format!("missing <{name}>"))
}

fn optional_child<'doc, 'body>(
    node: Node<'doc, 'body>,
    name: &str,
) -> Result<Option<Node<'doc, 'body>>> {
    let mut children = node.children().filter(|node| node.has_tag_name(name));
    let first = children.next();
    ensure!(children.next().is_none(), "duplicate <{name}>");
    Ok(first)
}

fn parse_xml(bytes: &[u8]) -> Result<Document<'_>> {
    Document::parse(std::str::from_utf8(bytes)?).context("invalid source tree XML")
}

fn retained<'a>(step: &Step, response: &'a Response) -> Result<&'a [u8]> {
    ensure!(
        response.status == 200,
        "{}: HTTP {}",
        step.name,
        response.status
    );
    response
        .body
        .as_deref()
        .with_context(|| format!("{}: missing retained response body", step.name))
}

fn query_value<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|field| {
        let (name, value) = field.split_once('=')?;
        (name == key).then_some(value)
    })
}

fn equals(field: &str, actual: &str, expected: &str) -> Result<()> {
    ensure!(
        actual == expected,
        "{field}: expected {expected:?}, got {actual:?}"
    );
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn md5(bytes: &[u8]) -> String {
    lowercase_hex(&Md5::digest(bytes))
}

fn digests<'a>(entries: &'a Entries<'_>) -> impl Iterator<Item = (&'a str, &'a str)> {
    entries.iter().map(|(&name, entry)| (name, entry.digest))
}

fn line(hash: &mut Md5, name: &str, digest: &str) {
    hash.update(digest);
    hash.update(b"  ");
    hash.update(name);
    hash.update(b"\n");
}

fn file_lines<'a>(hash: &mut Md5, files: impl IntoIterator<Item = (&'a str, &'a str)>) {
    for (name, digest) in files {
        line(hash, name, digest);
    }
}

// OBS BSSrcServer/Service.pm:76–116. A previous rev, if present, is not
// terminated by a delimiter; the very next byte is the first file's MD5.
fn service_mark<'a>(
    package: Package,
    second: u64,
    previous: Option<u32>,
    files: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> String {
    let mut hash = Md5::new();
    let Package { project, name } = package;
    hash.update(format!("sourceservice/{project}/{name}/{second}\n"));
    if let Some(previous) = previous {
        hash.update(previous.to_string());
    }
    file_lines(&mut hash, files);
    lowercase_hex(&hash.finalize())
}

fn tree_digest<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut hash = Md5::new();
    file_lines(&mut hash, files);
    lowercase_hex(&hash.finalize())
}

fn original_tree<'a>(mark: &str, files: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut hash = Md5::new();
    let mut mark = Some(mark);
    for (name, digest) in files {
        if name > "/SERVICE"
            && let Some(mark) = mark.take()
        {
            line(&mut hash, "/SERVICE", mark);
        }
        line(&mut hash, name, digest);
    }
    if let Some(mark) = mark {
        line(&mut hash, "/SERVICE", mark);
    }
    lowercase_hex(&hash.finalize())
}

fn linked_tree(target: &str, local: &str) -> String {
    // OBS BSSrcServer/Link.pm:638–645. Only the two tree references are hashed.
    tree_digest([("/LINK", target), ("/LOCAL", local)])
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde::Deserialize;

    use super::*;
    use crate::recording::{self, Recording};
    use crate::scenario;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Vectors {
        chain_second: u64,
        previous_rev: u32,
        chain_files: BTreeMap<String, String>,
        outputs: BTreeMap<String, String>,
        first_mark: String,
        rerun_mark: String,
        raw_srcmd5: String,
        verifymd5: String,
        raw_manifest: String,
        result_manifest: String,
        result_manifest_md5: String,
        linked_second: u64,
        linked_files: BTreeMap<String, String>,
        linked_mark: String,
        linked_raw_srcmd5: String,
        linked_lxservicemd5: String,
        linked_result_manifest: String,
        linked_result_manifest_md5: String,
        linked_final_srcmd5: String,
        outer_files: BTreeMap<String, String>,
        outer_srcmd5: String,
    }

    type FileHashes<'a> = BTreeMap<&'a str, String>;

    fn file_hashes(files: &BTreeMap<String, String>) -> FileHashes<'_> {
        files
            .iter()
            .map(|(name, bytes)| (name.as_str(), md5(bytes.as_bytes())))
            .collect()
    }

    fn rows<'a>(files: &'a FileHashes<'_>) -> impl Iterator<Item = (&'a str, &'a str)> {
        files.iter().map(|(&name, digest)| (name, digest.as_str()))
    }

    // BSSrcrep::addmeta_service's physical manifest is not exposed over HTTP.
    // Only the fixture needs the complete serialization, including /LXSERVICE.
    fn result_manifest(files: &FileHashes<'_>, raw: &str, linked: Option<&str>) -> String {
        use std::fmt::Write as _;
        let mut manifest = String::new();
        for (name, digest) in files {
            writeln!(manifest, "{digest}  {name}").expect("writing to a String");
        }
        writeln!(manifest, "{raw}  /LSERVICE").expect("writing to a String");
        if let Some(digest) = linked {
            writeln!(manifest, "{digest}  /LXSERVICE").expect("writing to a String");
        }
        manifest
    }

    #[test]
    fn pinned_obs_service_tree_vectors() -> Result<()> {
        let fixed: Vectors = toml::from_str(include_str!(
            "../tests/fixtures/p2-source/tree-vectors.toml"
        ))?;
        let mut chain = file_hashes(&fixed.chain_files);
        let first = service_mark(CHAIN_PACKAGE, fixed.chain_second, None, rows(&chain));
        let rerun = service_mark(
            CHAIN_PACKAGE,
            fixed.chain_second,
            Some(fixed.previous_rev),
            rows(&chain),
        );
        assert_eq!(first, fixed.first_mark);
        assert_eq!(
            rerun, fixed.rerun_mark,
            "same-second rerun must include the previous rev"
        );
        let raw = original_tree(&rerun, rows(&chain));
        assert_eq!(raw, fixed.raw_srcmd5);
        assert_eq!(raw, md5(fixed.raw_manifest.as_bytes()));
        chain.extend(file_hashes(&fixed.outputs));
        assert_eq!(tree_digest(rows(&chain)), fixed.verifymd5);
        let manifest = result_manifest(&chain, &raw, None);
        assert_eq!(manifest, fixed.result_manifest);
        assert_eq!(md5(manifest.as_bytes()), fixed.result_manifest_md5);
        assert_ne!(
            fixed.result_manifest_md5, rerun,
            "the result tree is keyed by the mark"
        );

        let mut linked = file_hashes(&fixed.linked_files);
        let linked_mark = service_mark(LINK_PACKAGE, fixed.linked_second, None, rows(&linked));
        assert_eq!(linked_mark, fixed.linked_mark);
        let linked_raw = original_tree(&linked_mark, rows(&linked));
        assert_eq!(linked_raw, fixed.linked_raw_srcmd5);
        let pre_service_link = linked_tree(&rerun, &linked_raw);
        assert_eq!(pre_service_link, fixed.linked_lxservicemd5);
        linked.extend(file_hashes(&fixed.outputs));
        let manifest = result_manifest(&linked, &linked_raw, Some(&pre_service_link));
        assert_eq!(manifest, fixed.linked_result_manifest);
        assert_eq!(md5(manifest.as_bytes()), fixed.linked_result_manifest_md5);
        let final_link = linked_tree(&rerun, &linked_mark);
        assert_eq!(final_link, fixed.linked_final_srcmd5);
        let outer_raw = tree_digest(rows(&file_hashes(&fixed.outer_files)));
        assert_eq!(linked_tree(&final_link, &outer_raw), fixed.outer_srcmd5);
        Ok(())
    }

    fn recorded_tree(id: &str) -> Result<(Scenario, Recording)> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let scenario = scenario::load(root, id)?
            .into_iter()
            .find(|scenario| scenario.id == id)
            .with_context(|| format!("missing {id} scenario"))?;
        let recording = recording::load(&root.join("recordings/upstream"), &scenario)?;
        Ok((scenario, recording))
    }

    fn response_index(scenario: &Scenario, step: &str) -> Result<usize> {
        scenario
            .steps
            .iter()
            .position(|candidate| candidate.name == step)
            .with_context(|| format!("missing step {step}"))
    }

    #[test]
    fn offline_tree_rejects_corruption_with_matching_recording_digests() -> Result<()> {
        let (scenario, mut recording) = recorded_tree(SCENARIO)?;
        let dir = tempfile::tempdir()?;
        let empty_canonicals = vec![None; scenario.steps.len()];
        for (step, field, expected_error) in [
            (
                "tree-rerun-raw",
                Some(("serviceinfo", Some("xsrcmd5"))),
                "service mark does not match",
            ),
            (
                "tree-first-by-mark",
                Some(("serviceinfo", Some("lsrcmd5"))),
                "tree-first-by-mark @lsrcmd5",
            ),
            (
                "tree-rerun-by-mark",
                Some(("serviceinfo", None)),
                "missing <serviceinfo>",
            ),
            (
                "tree-linked-raw",
                Some(("linkinfo", Some("srcmd5"))),
                "tree-linked-raw @srcmd5",
            ),
            (
                "tree-first-info",
                Some(("sourceinfo", Some("verifymd5"))),
                "real-file verifymd5",
            ),
            (
                "tree-first-file-spec",
                None,
                "bytes do not match directory size/MD5",
            ),
        ] {
            let index = response_index(&scenario, step)?;
            let original = &recording.steps[index];
            let mut body = original.body.clone().context("missing recorded body")?;
            if let Some((element, attribute)) = field {
                let document = parse_xml(&body)?;
                let node = document
                    .descendants()
                    .find(|node| node.has_tag_name(element))
                    .context("missing element in known-good oracle recording")?;
                if let Some(attribute) = attribute {
                    let range = node
                        .attribute_node(attribute)
                        .context("missing reference in known-good oracle recording")?
                        .range_value();
                    body[range].fill(b'0');
                } else {
                    let range = node.range();
                    body.drain(range);
                }
            } else {
                *body.first_mut().context("empty recorded file")? ^= 1;
            }
            let changed = Response {
                status: original.status,
                media_type: original.media_type.clone(),
                headers: original.headers.clone(),
                md5: md5(&body),
                size: body.len() as u64,
                body: Some(body),
            };
            let original = std::mem::replace(&mut recording.steps[index], changed);
            recording::save(
                dir.path(),
                &scenario,
                &recording.steps,
                &empty_canonicals,
                &recording.provenance,
                &recording.rewrites,
            )?;
            let error = recording::load(dir.path(), &scenario)
                .err()
                .with_context(|| format!("corrupted {step} was accepted"))?;
            assert!(
                format!("{error:#}").contains(expected_error),
                "corrupted {step} must fail a tree assertion, got {error:#}"
            );
            recording.steps[index] = original;
        }
        Ok(())
    }

    #[test]
    fn token_service_rejects_an_older_mark_at_the_expected_revision() -> Result<()> {
        let (scenario, mut recording) = recorded_tree(TOKEN_SCENARIO)?;
        let initial = response_index(&scenario, "settle-initial-run")?;
        let dedicated = response_index(&scenario, "dedicated-run-produced-new-revision")?;
        let [initial, dedicated] = recording.steps.get_disjoint_mut([initial, dedicated])?;
        let initial = parse_xml(initial.body.as_deref().context("missing initial tree")?)?;
        let initial_info = child(initial.root_element(), "serviceinfo")?;
        let stale = required(initial_info, "xsrcmd5")?;
        let body = dedicated
            .body
            .as_mut()
            .context("missing dedicated-trigger tree")?;
        let dedicated = parse_xml(body)?;
        let dedicated_info = child(dedicated.root_element(), "serviceinfo")?;
        let mark = dedicated_info
            .attribute_node("xsrcmd5")
            .context("missing dedicated-trigger mark")?;
        let range = mark.range_value();
        body[range].copy_from_slice(stale.as_bytes());
        let error = validate(&scenario, &recording.steps)
            .err()
            .context("expected revision with stale mark was accepted")?;
        assert!(format!("{error:#}").contains("service mark does not match"));
        Ok(())
    }

    #[test]
    fn comparison_equates_independently_valid_runs_with_different_times() -> Result<()> {
        const CLOCK_SHIFT: u64 = 500;
        let (scenario, mut recording) = recorded_tree(SCENARIO)?;
        let steps = &scenario.steps;
        let observed = Observed {
            steps,
            responses: &recording.steps,
        };
        let history_sample = observed.xml("tree-history", "revisionlist")?;
        let history = history_sample.history::<3>()?;
        let first_sample = observed.xml("tree-first-raw", "directory")?;
        let first = first_sample.directory(CHAIN, FIRST_REV)?;
        let rerun_sample = observed.xml("tree-rerun-raw", "directory")?;
        let rerun = rerun_sample.directory(CHAIN, RERUN_REV)?;
        let link_sample = observed.xml("tree-linked-raw", "directory")?;
        let link = link_sample.directory(LINK, "1")?;
        let first_mark = service_mark(
            CHAIN_PACKAGE,
            history[1].time + CLOCK_SHIFT,
            Some(1),
            digests(&first),
        );
        let rerun_mark = service_mark(
            CHAIN_PACKAGE,
            history[2].time + CLOCK_SHIFT - 1,
            Some(2),
            digests(&rerun),
        );
        let changed = BTreeMap::from([
            (FIRST.raw, original_tree(&first_mark, digests(&first))),
            (RERUN.raw, original_tree(&rerun_mark, digests(&rerun))),
            (
                EXPANDED_LINK,
                linked_tree(&rerun_mark, &tree_digest(digests(&link))),
            ),
            (FIRST.mark, first_mark),
            (RERUN.mark, rerun_mark),
        ]);
        let mut original_cmp = BTreeMap::new();
        for (index, patches) in &recording.tree.replacements {
            let response = &mut recording.steps[*index];
            let Body::Xml(options) = &steps[*index].body else {
                anyhow::bail!("tree references must belong to XML observations");
            };
            let view = recording
                .tree
                .comparison_body(*index, response)
                .context("missing comparison")?;
            original_cmp.insert(
                *index,
                xml::normalize(&view, options, &recording.rewrites)?.canonical,
            );
            let body = response.body.as_mut().context("missing recorded XML")?;
            for patch in patches.iter().rev() {
                body.splice(patch.range.clone(), changed[patch.reference].bytes());
            }
        }
        for (step, response) in steps.iter().zip(&mut recording.steps) {
            if !matches!(step.body, Body::Xml(_)) {
                continue;
            }
            let body = response.body.as_mut().context("missing recorded XML")?;
            let document = parse_xml(body)?;
            let mut times = Vec::new();
            for node in document
                .descendants()
                .filter(|node| node.has_tag_name("time"))
            {
                let text = node.first_child().context("missing time")?;
                let second: u64 = text.text().context("missing time")?.parse()?;
                times.push((text.range(), (second + CLOCK_SHIFT).to_string()));
            }
            for (range, new_time) in times.into_iter().rev() {
                body.splice(range, new_time.bytes());
            }
        }
        let shifted = validate(&scenario, &recording.steps)?;
        for (index, original) in original_cmp {
            let response = &recording.steps[index];
            let Body::Xml(options) = &steps[index].body else {
                anyhow::bail!("tree references must belong to XML observations");
            };
            let view = shifted
                .comparison_body(index, response)
                .context("missing comparison")?;
            let shifted = xml::normalize(&view, options, &recording.rewrites)?.canonical;
            assert_eq!(original, shifted, "comparison in {}", steps[index].name);
        }
        Ok(())
    }
}
