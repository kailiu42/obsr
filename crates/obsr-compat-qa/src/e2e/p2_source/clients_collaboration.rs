use std::time::Duration;

use anyhow::{Result, ensure};
use tokio::time::{Instant, sleep};

use super::{
    AGGREGATE_REPOSITORY, ATTRIBUTE, Checks, Expected, NS, REPOSITORY, View, document,
    next_revision,
};

const OLD: &[u8] = b"historical content\n";
const NEW: &[u8] = b"current content\n";

pub(super) async fn exercise(checks: &mut Checks<'_>) {
    let result = copy(checks).await;
    checks.record("historical copy direction", result);
    let result = rdiff(checks).await;
    checks.record("rev-0 diff", result);
    let result = link(checks).await;
    checks.record("pinned source link", result);
    let result = branch(checks).await;
    checks.record("independent branches and conflict", result);
    let result = aggregate(checks).await;
    checks.record("aggregate descriptor", result);
    let result = flavors(checks).await;
    checks.record("multibuild flavor selection", result);
    let result = attributes(checks).await;
    checks.record("attribute CRUD and search", result);
}

async fn history(checks: &Checks<'_>, name: &str) -> Result<(String, String, String)> {
    let lane = checks.lane;
    let path = lane.package(checks.run, name).await?;
    let old = lane
        .seed(checks.run, &format!("{path}/message.txt"), OLD)
        .await?;
    let new = lane
        .seed(checks.run, &format!("{path}/message.txt"), NEW)
        .await?;
    ensure!(
        next_revision(&old, &new)?,
        "fixture source history did not advance by one revision"
    );
    Ok((path, old, new))
}

async fn copy(checks: &mut Checks<'_>) -> Result<()> {
    let lane = checks.lane;
    let (path, old, new) = history(checks, "copy-input").await?;
    checks
        .invoke(
            "copy-pinned",
            &lane.home,
            &[
                "copypac",
                "-r",
                &old,
                "-m",
                "Copy pinned CLI fixture",
                &lane.origin,
                "copy-input",
                &lane.target,
                "copied",
            ],
            View::CopyReceipt,
            Expected::Success,
            None,
        )
        .await?;
    let target = format!("/source/{}/copied", lane.target);
    let revision = lane.revision(checks.run, &target).await?;
    ensure!(
        revision == "1",
        "copy did not create the first target revision"
    );
    ensure!(
        lane.get(checks.run, &format!("{target}/message.txt?rev={revision}"))
            .await?
            == OLD,
        "copy did not use pinned origin revision"
    );
    ensure!(
        lane.revision(checks.run, &path).await? == new
            && lane.get(checks.run, &format!("{path}/message.txt")).await? == NEW,
        "copy changed the source package"
    );

    Ok(())
}

async fn rdiff(checks: &mut Checks<'_>) -> Result<()> {
    let lane = checks.lane;
    let (_, old, _) = history(checks, "revision-diff").await?;
    let range = format!("0:{old}");
    let output = checks
        .command(
            "rdiff-from-zero",
            &lane.home,
            &["rdiff", "-r", &range, &lane.origin, "revision-diff"],
        )
        .await?;
    let text = std::str::from_utf8(output)?;
    ensure!(
        text.lines().any(|line| line == "+historical content")
            && !text
                .lines()
                .any(|line| line == "-historical content" || line == "+current content"),
        "rdiff from revision zero did not report only the pinned source addition"
    );
    Ok(())
}

async fn link(checks: &mut Checks<'_>) -> Result<()> {
    let lane = checks.lane;
    let (_, old, _) = history(checks, "link-input").await?;
    checks
        .command(
            "link-pinned",
            &lane.home,
            &[
                "linkpac",
                "-r",
                &old,
                &lane.origin,
                "link-input",
                &lane.target,
                "linked",
            ],
        )
        .await?;
    let target = format!("/source/{}/linked", lane.target);
    let rev = lane.revision(checks.run, &target).await?;
    let descriptor = lane
        .get(checks.run, &format!("{target}/_link?rev={rev}"))
        .await?;
    let doc = document(&descriptor)?;
    let link = doc.root_element();
    ensure!(
        link.has_tag_name("link")
            && link.attribute("project") == Some(lane.origin.as_str())
            && link.attribute("package") == Some("link-input")
            && link.attribute("rev") == Some(old.as_str()),
        "link descriptor did not point to the pinned source"
    );
    ensure!(
        lane.get(
            checks.run,
            &format!("{target}/message.txt?rev={rev}&expand=1")
        )
        .await?
            == OLD,
        "expanded source link did not expose pinned bytes"
    );
    Ok(())
}

async fn branch(checks: &mut Checks<'_>) -> Result<()> {
    let lane = checks.lane;
    let (path, old, new) = history(checks, "branch-input").await?;
    for (label, package, rev) in [("branch-old", "older", &old), ("branch-new", "newer", &new)] {
        checks
            .command(
                label,
                &lane.home,
                &[
                    "branch",
                    "--nodevelproject",
                    "-r",
                    rev,
                    &lane.origin,
                    "branch-input",
                    &lane.target,
                    package,
                ],
            )
            .await?;
    }
    let older = format!("/source/{}/older", lane.target);
    let newer = format!("/source/{}/newer", lane.target);
    let old_rev = lane.revision(checks.run, &older).await?;
    let new_rev = lane.revision(checks.run, &newer).await?;
    let old_link = lane.get(checks.run, &format!("{older}/_link")).await?;
    let new_link = lane.get(checks.run, &format!("{newer}/_link")).await?;
    checks
        .invoke(
            "branch-conflict",
            &lane.home,
            &[
                "branch",
                "--nodevelproject",
                "-r",
                &new,
                &lane.origin,
                "branch-input",
                &lane.target,
                "older",
            ],
            View::Exact,
            Expected::Conflict,
            None,
        )
        .await?;
    ensure!(
        lane.revision(checks.run, &older).await? == old_rev
            && lane.revision(checks.run, &newer).await? == new_rev
            && lane.revision(checks.run, &path).await? == new
            && lane.get(checks.run, &format!("{older}/_link")).await? == old_link
            && lane.get(checks.run, &format!("{newer}/_link")).await? == new_link,
        "rejected branch changed existing branch or origin revisions"
    );
    ensure!(
        lane.get(checks.run, &format!("{older}/message.txt?expand=1"))
            .await?
            == OLD
            && lane
                .get(checks.run, &format!("{newer}/message.txt?expand=1"))
                .await?
                == NEW,
        "independent branches did not retain their distinct pinned source contents"
    );
    Ok(())
}

async fn aggregate(checks: &mut Checks<'_>) -> Result<()> {
    let lane = checks.lane;
    let (path, _, tip) = history(checks, "aggregate-input").await?;
    let mapping = format!("{REPOSITORY}={AGGREGATE_REPOSITORY}");
    checks
        .command(
            "aggregate",
            &lane.home,
            &[
                "aggregatepac",
                "--nosources",
                "-m",
                &mapping,
                &lane.origin,
                "aggregate-input",
                &lane.target,
                "aggregated",
            ],
        )
        .await?;
    let target = format!("/source/{}/aggregated", lane.target);
    let rev = lane.revision(checks.run, &target).await?;
    let data = lane
        .get(checks.run, &format!("{target}/_aggregate?rev={rev}"))
        .await?;
    let doc = document(&data)?;
    let root = doc.root_element();
    let aggregate = root
        .children()
        .find(|node| node.has_tag_name("aggregate"))
        .ok_or_else(|| anyhow::anyhow!("missing aggregate descriptor"))?;
    let packages: Vec<_> = aggregate
        .children()
        .filter(|node| node.has_tag_name("package"))
        .collect();
    let repositories: Vec<_> = aggregate
        .children()
        .filter(|node| node.has_tag_name("repository"))
        .collect();
    ensure!(
        root.has_tag_name("aggregatelist")
            && root.children().filter(|node| node.is_element()).count() == 1
            && aggregate.attribute("project") == Some(lane.origin.as_str())
            && packages.len() == 1
            && packages[0].text() == Some("aggregate-input")
            && repositories.len() == 1
            && repositories[0].attribute("source") == Some(REPOSITORY)
            && repositories[0].attribute("target") == Some(AGGREGATE_REPOSITORY)
            && aggregate
                .children()
                .any(|node| node.has_tag_name("nosources")),
        "aggregate descriptor did not preserve source, package, repository map and nosources"
    );
    ensure!(
        lane.revision(checks.run, &path).await? == tip,
        "aggregate changed its source"
    );
    Ok(())
}

async fn flavors(checks: &mut Checks<'_>) -> Result<()> {
    const PACKAGE: &str = "multiflavor";
    let lane = checks.lane;
    let path = lane.package(checks.run, PACKAGE).await?;
    let fixture =
        include_str!("../../../scenarios/p2-source/data/source-multibuild/multiflavor.spec");
    lane.seed(checks.run, &format!("{path}/{PACKAGE}.spec"), fixture)
        .await?;
    let manifest = "<multibuild buildemptyflavor=\"false\"><flavor>extras</flavor><flavor>tools</flavor></multibuild>";
    let rev = lane
        .seed(checks.run, &format!("{path}/_multibuild"), manifest)
        .await?;
    ensure!(
        lane.get(checks.run, &format!("{path}/_multibuild?rev={rev}"))
            .await?
            == manifest.as_bytes(),
        "flavor fixture did not retain its manifest"
    );
    let result_path = format!(
        "/build/{}/_result?repository={REPOSITORY}&arch=x86_64&package={PACKAGE}&multibuild=1",
        lane.origin
    );
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        let data = lane.get(checks.run, &result_path).await?;
        let doc = document(&data)?;
        let expected = ["multiflavor:extras", "multiflavor:tools"];
        if doc.descendants().any(|result| {
            result.has_tag_name("result")
                && result.attribute("repository") == Some(REPOSITORY)
                && result.attribute("arch") == Some("x86_64")
                && result.attribute("dirty").is_none()
                && expected.iter().all(|flavor| {
                    result.children().any(|status| {
                        status.has_tag_name("status")
                            && status.attribute("package") == Some(*flavor)
                            && status.attribute("code") == Some("unresolvable")
                    })
                })
        }) {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "scheduler did not expose both named flavors as unresolvable"
        );
        sleep(Duration::from_secs(1)).await;
    }
    let stdout = checks
        .command(
            "flavor-tools",
            &lane.home,
            &[
                "results",
                "--csv",
                "--format",
                "repository,arch,package,code",
                "-M",
                "tools",
                "-r",
                REPOSITORY,
                "-a",
                "x86_64",
                &lane.origin,
                PACKAGE,
            ],
        )
        .await?;
    ensure!(
        stdout == b"\"standard\",\"x86_64\",\"multiflavor:tools\",\"unresolvable\"\n",
        "flavor results did not isolate the requested named flavor"
    );
    Ok(())
}

async fn attributes(checks: &mut Checks<'_>) -> Result<()> {
    let lane = checks.lane;
    let setup = lane.namespace(checks.run).await;
    let result = match setup {
        Ok(()) => attribute_workflow(checks).await,
        Err(error) => Err(error),
    };
    let cleanup = lane
        .remove(checks.run, &format!("/attribute/{NS}/_meta"))
        .await;
    checks.record("attribute namespace cleanup", cleanup);
    result
}

async fn attribute_workflow(checks: &mut Checks<'_>) -> Result<()> {
    const PACKAGE: &str = "obsr-p2cli-attribute-probe";
    let lane = checks.lane;
    let path = lane.package(checks.run, PACKAGE).await?;
    for (label, flag, values) in [
        ("attribute-set", "--set", "zeta,alpha"),
        ("attribute-add", "--add", "alpha,added"),
    ] {
        checks
            .command(
                label,
                &lane.home,
                &[
                    "meta",
                    "attribute",
                    &lane.origin,
                    PACKAGE,
                    "-a",
                    ATTRIBUTE,
                    flag,
                    values,
                ],
            )
            .await?;
    }
    let data = checks
        .invoke(
            "attribute-get",
            &lane.home,
            &["meta", "attribute", &lane.origin, PACKAGE, "-a", ATTRIBUTE],
            View::AttributeXml,
            Expected::Success,
            None,
        )
        .await?;
    attribute_values(data, &["zeta", "alpha", "added"])?;
    let source = format!("{path}/_attribute/{ATTRIBUTE}");
    attribute_values(
        &lane.get(checks.run, &source).await?,
        &["zeta", "alpha", "added"],
    )?;
    // Search indexes may lag the public attribute mutation. Gate on the same
    // indexed predicate the real CLI will consume, not a fixed sleep.
    wait_search(checks, PACKAGE, true).await?;
    let stdout = checks
        .command(
            "search-attribute-present",
            &lane.home,
            &[
                "search",
                "--package",
                "--exact",
                "--csv",
                "-a",
                ATTRIBUTE,
                PACKAGE,
            ],
        )
        .await?;
    ensure!(
        stdout == format!("@origin@|{PACKAGE}\n").as_bytes(),
        "attribute-constrained search did not return exactly the fixture package"
    );
    checks
        .command(
            "attribute-delete",
            &lane.home,
            &[
                "meta",
                "attribute",
                &lane.origin,
                PACKAGE,
                "-a",
                ATTRIBUTE,
                "--delete",
            ],
        )
        .await?;
    let data = checks
        .invoke(
            "attribute-after-delete",
            &lane.home,
            &["meta", "attribute", &lane.origin, PACKAGE, "-a", ATTRIBUTE],
            View::AttributeXml,
            Expected::Success,
            None,
        )
        .await?;
    ensure!(
        document(data)?
            .root_element()
            .children()
            .all(|node| !node.is_element()),
        "deleted attribute is still present"
    );
    wait_search(checks, PACKAGE, false).await?;
    let stdout = checks
        .command(
            "search-attribute-absent",
            &lane.home,
            &[
                "search",
                "--package",
                "--exact",
                "--csv",
                "-a",
                ATTRIBUTE,
                PACKAGE,
            ],
        )
        .await?;
    ensure!(
        std::str::from_utf8(stdout)? == format!("No matches found for '{PACKAGE}' in packages\n"),
        "search did not report zero matches after deleting attribute"
    );
    Ok(())
}

fn attribute_values(data: &[u8], expected: &[&str]) -> Result<()> {
    let doc = document(data)?;
    let attributes: Vec<_> = doc
        .root_element()
        .children()
        .filter(|node| node.is_element())
        .collect();
    ensure!(
        doc.root_element().has_tag_name("attributes")
            && attributes.len() == 1
            && attributes[0].has_tag_name("attribute")
            && attributes[0].attribute("namespace") == Some(NS)
            && attributes[0].attribute("name") == Some("Ordered"),
        "unexpected attribute identity or number of instances"
    );
    let values: Vec<_> = attributes[0]
        .children()
        .filter(|node| node.has_tag_name("value"))
        .filter_map(|node| node.text())
        .collect();
    ensure!(
        values == expected,
        "attribute values lost order, duplicates were appended, or values are missing"
    );
    Ok(())
}

async fn wait_search(checks: &Checks<'_>, package: &str, present: bool) -> Result<()> {
    let lane = checks.lane;
    let deadline = Instant::now() + Duration::from_secs(10);
    let path = format!(
        "/search/package/id?match=%40name%3D%27{package}%27%20and%20attribute%2F%40name%3D%27{ATTRIBUTE}%27"
    );
    loop {
        let data = lane.get(checks.run, &path).await?;
        let doc = document(&data)?;
        let found = doc.root_element().children().any(|node| {
            node.has_tag_name("package")
                && node.attribute("project") == Some(lane.origin.as_str())
                && node.attribute("name") == Some(package)
        });
        if found == present {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "attribute search index did not reach expected state"
        );
        sleep(Duration::from_secs(1)).await;
    }
}
