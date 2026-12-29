use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use reqwest::{Method, StatusCode, header};
use tokio::time::{Instant, sleep};

use crate::{rewrite::Rewrites, xml};

use super::{
    AGGREGATE_REPOSITORY, ATTRIBUTE, Lane, NS, REPOSITORY, Report, Run, document, next_revision,
    response, xml_value,
};

const OLD: &[u8] = b"historical content\n";
const NEW: &[u8] = b"current content\n";

pub(super) async fn exercise(run: &mut Run, lane: &Lane, report: &mut Report) -> Option<String> {
    macro_rules! check {
        ($name:literal, $workflow:ident) => {
            let result = async {
                run.refresh().await?;
                $workflow(run, lane).await
            }
            .await;
            report.record(run, lane.surface, $name, result);
        };
    }
    let copy = match copy(run, lane).await {
        Ok(receipt) => {
            report.record(run, lane.surface, "historical copy direction", Ok(()));
            Some(receipt)
        }
        Err(error) => {
            report.record(run, lane.surface, "historical copy direction", Err(error));
            None
        }
    };
    check!("rev-0 diff", rdiff);
    check!("pinned source link", link);
    check!("independent branches and conflict", branch);
    check!("aggregate descriptor", aggregate);
    check!("multibuild flavor selection", flavors);
    check!("attribute CRUD and search", attributes);
    copy
}

async fn history(run: &Run, lane: &Lane, name: &str) -> Result<(String, String, String)> {
    let path = lane.package(run, name).await?;
    let old = lane.seed(run, &format!("{path}/message.txt"), OLD).await?;
    let new = lane.seed(run, &format!("{path}/message.txt"), NEW).await?;
    ensure!(
        next_revision(&old, &new)?,
        "fixture source history did not advance by one revision"
    );
    Ok((path, old, new))
}

async fn copy(run: &Run, lane: &Lane) -> Result<String> {
    let (path, old, new) = history(run, lane, "copy-input").await?;
    let target = format!("/source/{}/copied", lane.target);
    let receipt = lane.post(run, &format!("{target}?cmd=copy&oproject={}&opackage=copy-input&orev={old}&comment=Copy%20pinned%20CLI%20fixture", lane.origin)).await?;
    let revision = lane.revision(run, &target).await?;
    ensure!(
        revision == "1" && xml_value(&receipt, "/revision/@rev")? == revision,
        "copy did not create the first target revision"
    );
    ensure!(
        xml_value(&receipt, "/revision/user")? == lane.surface.user(),
        "copy revision identifies the wrong actor"
    );
    ensure!(
        xml_value(&receipt, "/revision/comment")? == "Copy pinned CLI fixture",
        "copy revision lost commit comment"
    );
    let raw = lane.get(run, &format!("{path}?rev={old}")).await?;
    ensure!(
        xml_value(&receipt, "/revision/srcmd5")? == xml_value(&raw, "/directory/@srcmd5")?,
        "copy receipt does not identify the pinned source tree"
    );
    xml_value(&receipt, "/revision/time")?.parse::<u64>()?;
    ensure!(
        lane.get(run, &format!("{target}/message.txt?rev={revision}"))
            .await?
            == OLD,
        "copy did not use pinned origin revision"
    );
    ensure!(
        lane.revision(run, &path).await? == new
            && lane.get(run, &format!("{path}/message.txt")).await? == NEW,
        "copy changed the source package"
    );
    let options = xml::Options {
        mask: vec![
            xml::Mask::Required("/revision/time".to_owned()),
            xml::Mask::Required("/revision/user".to_owned()),
        ],
        ..Default::default()
    };
    Ok(xml::normalize(&receipt, &options, &Rewrites::default())?.canonical)
}

async fn rdiff(run: &Run, lane: &Lane) -> Result<()> {
    let (path, old, _) = history(run, lane, "revision-diff").await?;
    let output = lane
        .post(
            run,
            &format!("{path}?cmd=diff&orev=0&rev={old}&unified=1&filelimit=0&tarlimit=0"),
        )
        .await?;
    let text = std::str::from_utf8(&output)?;
    ensure!(
        text.lines().any(|line| line == "+historical content")
            && !text
                .lines()
                .any(|line| line == "-historical content" || line == "+current content"),
        "diff from revision zero did not report only the pinned source addition"
    );
    Ok(())
}

async fn link(run: &Run, lane: &Lane) -> Result<()> {
    let (_, old, _) = history(run, lane, "link-input").await?;
    let target = lane.create_package(run, &lane.target, "linked").await?;
    let rev = lane
        .seed(
            run,
            &format!("{target}/_link"),
            format!(
                "<link project=\"{}\" package=\"link-input\" rev=\"{old}\"/>",
                lane.origin
            ),
        )
        .await?;
    let descriptor = lane.get(run, &format!("{target}/_link?rev={rev}")).await?;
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
        lane.get(run, &format!("{target}/message.txt?rev={rev}&expand=1"))
            .await?
            == OLD,
        "expanded source link did not expose pinned bytes"
    );
    Ok(())
}

async fn branch(run: &Run, lane: &Lane) -> Result<()> {
    let (path, old, new) = history(run, lane, "branch-input").await?;
    let branch_path = |name: &str, rev: &str| {
        format!(
            "{path}?cmd=branch&target_project={}&target_package={name}&rev={rev}&ignoredevel=1",
            lane.target
        )
    };
    for (package, rev) in [("older", &old), ("newer", &new)] {
        let receipt = lane.post(run, &branch_path(package, rev)).await?;
        let doc = document(&receipt)?;
        let root = doc.root_element();
        ensure!(
            root.has_tag_name("status") && root.attribute("code") == Some("ok"),
            "branch did not return an ok status"
        );
        for (field, expected) in [
            ("target_project", lane.target.as_str()),
            ("target_package", package),
            ("project", lane.origin.as_str()),
            ("package", "branch-input"),
        ] {
            ensure!(
                root.children().any(|node| node.has_tag_name("data")
                    && node.attribute("name") == Some(field)
                    && node.text() == Some(expected)),
                "branch receipt did not identify {field}"
            );
        }
    }
    let older = format!("/source/{}/older", lane.target);
    let newer = format!("/source/{}/newer", lane.target);
    let old_rev = lane.revision(run, &older).await?;
    let new_rev = lane.revision(run, &newer).await?;
    let old_history = lane.get(run, &format!("{older}/_history")).await?;
    let new_history = lane.get(run, &format!("{newer}/_history")).await?;
    let origin_history = lane.get(run, &format!("{path}/_history")).await?;
    let old_link = lane.get(run, &format!("{older}/_link")).await?;
    let new_link = lane.get(run, &format!("{newer}/_link")).await?;
    let conflict_path = branch_path("older", &new);
    let conflict = response(
        lane.request(run, Method::POST, &conflict_path, false)
            .header(header::ACCEPT, "application/xml"),
        StatusCode::BAD_REQUEST,
    )
    .await?;
    ensure!(
        conflict
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            == Some("application/xml"),
        "branch conflict has the wrong response media type"
    );
    ensure!(
        conflict
            .headers()
            .get("x-opensuse-errorcode")
            .is_some_and(|code| code == "double_branch_package"),
        "branch conflict has the wrong error header"
    );
    ensure!(
        xml_value(&conflict.bytes().await?, "/status/@code")? == "double_branch_package",
        "branch conflict has the wrong XML error code"
    );
    ensure!(
        lane.revision(run, &older).await? == old_rev
            && lane.revision(run, &newer).await? == new_rev
            && lane.revision(run, &path).await? == new
            && lane.get(run, &format!("{older}/_history")).await? == old_history
            && lane.get(run, &format!("{newer}/_history")).await? == new_history
            && lane.get(run, &format!("{path}/_history")).await? == origin_history
            && lane.get(run, &format!("{older}/_link")).await? == old_link
            && lane.get(run, &format!("{newer}/_link")).await? == new_link,
        "rejected branch changed links, revisions or history"
    );
    ensure!(
        lane.get(run, &format!("{older}/message.txt?expand=1"))
            .await?
            == OLD
            && lane
                .get(run, &format!("{newer}/message.txt?expand=1"))
                .await?
                == NEW,
        "independent branches did not retain their distinct pinned source contents"
    );
    Ok(())
}

async fn aggregate(run: &Run, lane: &Lane) -> Result<()> {
    let (path, _, tip) = history(run, lane, "aggregate-input").await?;
    let target = lane.create_package(run, &lane.target, "aggregated").await?;
    let descriptor = format!(
        "<aggregatelist><aggregate project=\"{}\"><package>aggregate-input</package>\
        <nosources/><repository source=\"{REPOSITORY}\" target=\"{AGGREGATE_REPOSITORY}\"/>\
        </aggregate></aggregatelist>",
        lane.origin
    );
    let rev = lane
        .seed(run, &format!("{target}/_aggregate"), descriptor.clone())
        .await?;
    let data = lane
        .get(run, &format!("{target}/_aggregate?rev={rev}"))
        .await?;
    ensure!(
        data == descriptor.as_bytes(),
        "aggregate descriptor did not preserve source, package, repository map and nosources"
    );
    ensure!(
        lane.revision(run, &path).await? == tip,
        "aggregate changed its source"
    );
    Ok(())
}

async fn flavors(run: &Run, lane: &Lane) -> Result<()> {
    const PACKAGE: &str = "multiflavor";
    let path = lane.package(run, PACKAGE).await?;
    let spec = include_str!("../../../scenarios/p2-source/data/source-multibuild/multiflavor.spec");
    lane.seed(run, &format!("{path}/{PACKAGE}.spec"), spec)
        .await?;
    let manifest = "<multibuild buildemptyflavor=\"false\"><flavor>extras</flavor><flavor>tools</flavor></multibuild>";
    let rev = lane
        .seed(run, &format!("{path}/_multibuild"), manifest)
        .await?;
    ensure!(
        lane.get(run, &format!("{path}/_multibuild?rev={rev}"))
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
        let data = lane.get(run, &result_path).await?;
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
    let data = lane
        .get(
            run,
            &format!(
                "/build/{}/_result?repository={REPOSITORY}&arch=x86_64&package=multiflavor%3Atools",
                lane.origin
            ),
        )
        .await?;
    let doc = document(&data)?;
    let mut statuses = doc.descendants().filter(|node| node.has_tag_name("status"));
    let status = statuses.next().context("missing named flavor result")?;
    ensure!(
        status.attribute("package") == Some("multiflavor:tools")
            && status.attribute("code") == Some("unresolvable")
            && statuses.next().is_none(),
        "flavor results did not isolate the requested named flavor"
    );
    Ok(())
}

async fn attributes(run: &Run, lane: &Lane) -> Result<()> {
    let result = match lane.namespace(run).await {
        Ok(()) => attribute_workflow(run, lane).await,
        Err(error) => Err(error),
    };
    let cleanup = lane.remove(run, &format!("/attribute/{NS}/_meta")).await;
    result.and(cleanup)
}

async fn attribute_workflow(run: &Run, lane: &Lane) -> Result<()> {
    const PACKAGE: &str = "obsr-p2cli-attribute-probe";
    let path = lane.package(run, PACKAGE).await?;
    let source = format!("{path}/_attribute/{ATTRIBUTE}");
    for values in [&["zeta", "alpha"][..], &["zeta", "alpha", "added"]] {
        let mut payload = format!("<attributes><attribute namespace=\"{NS}\" name=\"Ordered\">");
        for value in values {
            payload.push_str(&format!("<value>{value}</value>"));
        }
        payload.push_str("</attribute></attributes>");
        response(
            lane.request(run, Method::POST, &source, false)
                .header(header::CONTENT_TYPE, "application/xml")
                .body(payload),
            StatusCode::OK,
        )
        .await?;
        attribute_values(&lane.get(run, &source).await?, values)?;
    }
    wait_search(run, lane, PACKAGE, true).await?;
    response(
        lane.request(run, Method::DELETE, &source, false),
        StatusCode::OK,
    )
    .await?;
    let data = lane.get(run, &source).await?;
    let doc = document(&data)?;
    ensure!(
        doc.root_element().has_tag_name("attributes")
            && doc.root_element().children().all(|node| !node.is_element()),
        "deleted attribute is still present"
    );
    wait_search(run, lane, PACKAGE, false).await
}

fn attribute_values(data: &[u8], expected: &[&str]) -> Result<()> {
    let doc = document(data)?;
    let root = doc.root_element();
    let mut attributes = root.children().filter(|node| node.is_element());
    let attribute = attributes.next().context("missing attribute instance")?;
    ensure!(
        root.has_tag_name("attributes")
            && attributes.next().is_none()
            && attribute.has_tag_name("attribute")
            && attribute.attribute("namespace") == Some(NS)
            && attribute.attribute("name") == Some("Ordered"),
        "unexpected attribute identity or number of instances"
    );
    let values = attribute.children().filter(|node| node.is_element());
    ensure!(
        values
            .map(|node| node.has_tag_name("value").then(|| node.text()).flatten())
            .eq(expected.iter().copied().map(Some)),
        "attribute values lost order, duplicates were appended, or values are missing"
    );
    Ok(())
}

async fn wait_search(run: &Run, lane: &Lane, package: &str, present: bool) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let path = format!(
        "/search/package/id?match=%40name%3D%27{package}%27%20and%20attribute%2F%40name%3D%27{ATTRIBUTE}%27"
    );
    loop {
        let data = lane.get(run, &path).await?;
        let doc = document(&data)?;
        let root = doc.root_element();
        let mut entries = root.children().filter(|node| node.is_element());
        let matches = if present {
            entries.next().is_some_and(|node| {
                node.has_tag_name("package")
                    && node.attribute("project") == Some(lane.origin.as_str())
                    && node.attribute("name") == Some(package)
            }) && entries.next().is_none()
        } else {
            entries.next().is_none()
        };
        if root.has_tag_name("collection") && matches {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "attribute search index did not reach expected state"
        );
        sleep(Duration::from_secs(1)).await;
    }
}
