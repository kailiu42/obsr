pub mod common;

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use obsr_model::types::RepoStateCode;
use obsr_publisher::Publisher;
use roxmltree::Document;
use sha2::{Digest as _, Sha256};

use common::{FIRST, Fixture, PACKAGE, SECOND, X86, verify_metadata};

#[tokio::test]
async fn real_metadata_indexes_only_the_current_rpm_and_verifies_with_the_served_key() -> Result<()>
{
    match Command::new("createrepo_c").arg("--version").output() {
        Err(e)
            if e.kind() == ErrorKind::NotFound
                && std::env::var_os("OBSR_REQUIRE_CREATEREPO_C").is_none() =>
        {
            eprintln!("skipping: createrepo_c not found (OBSR_REQUIRE_CREATEREPO_C is unset)");
            return Ok(());
        }
        result => ensure!(
            result.context("starting createrepo_c")?.status.success(),
            "createrepo_c --version failed"
        ),
    }
    let f = Fixture::start().await?;
    let publisher = f.with_tool("createrepo_c");
    f.import(X86, 1).await?;
    publisher.publish(f.id, None).await?;
    let first = f.current()?.join("tree");
    check_primary(&first, Some(FIRST))?;
    f.import(X86, 2).await?;
    publisher.publish(f.id, None).await?;
    check_primary(&f.current()?.join("tree"), Some(SECOND))?;
    f.replace(X86, 3, &[], RepoStateCode::Finished).await?;
    publisher.publish(f.id, None).await?;
    let empty = f.current()?.join("tree");
    assert!(f.status().await?.served_empty);
    check_primary(&empty, None)?;
    check_primary(&first, Some(FIRST))?;
    f.close().await;
    Ok(())
}

fn check_primary(tree: &Path, expected: Option<&str>) -> Result<()> {
    verify_metadata(tree)?;
    let xml = fs::read_to_string(tree.join("repodata/repomd.xml"))?;
    let repomd = Document::parse(&xml)?;
    let primary = repomd
        .descendants()
        .find(|n| n.has_tag_name("data") && n.attribute("type") == Some("primary"))
        .context("primary metadata entry")?;
    let href = primary
        .children()
        .find(|n| n.has_tag_name("location"))
        .and_then(|n| n.attribute("href"))
        .context("primary metadata location")?;
    let path = tree.join(href);
    let checksum = primary
        .children()
        .find(|n| n.has_tag_name("checksum") && n.attribute("type") == Some("sha256"))
        .and_then(|n| n.text())
        .context("primary metadata checksum")?;
    assert_eq!(hex::encode(Sha256::digest(fs::read(&path)?)), checksum);
    let decoded = Command::new("gzip").arg("-dc").arg(path).output()?;
    ensure!(decoded.status.success(), "cannot decompress {href}");
    let primary = Document::parse(std::str::from_utf8(&decoded.stdout)?)?;
    let mut packages = primary.descendants().filter(|n| n.has_tag_name("package"));
    let Some(expected) = expected else {
        assert_eq!(primary.root_element().attribute("packages"), Some("0"));
        assert!(packages.next().is_none(), "empty snapshot indexes an RPM");
        return Ok(());
    };
    let rpm = packages.next().context("indexed package")?;
    assert!(packages.next().is_none(), "stale RPM remains indexed");
    assert_eq!(
        rpm.children()
            .find(|n| n.has_tag_name("name"))
            .and_then(|n| n.text()),
        Some(PACKAGE)
    );
    let location = rpm
        .children()
        .find(|n| n.has_tag_name("location"))
        .and_then(|n| n.attribute("href"))
        .context("RPM location")?;
    assert_eq!(location, format!("noarch/{expected}"));
    let checksum = rpm
        .children()
        .find(|n| n.has_tag_name("checksum"))
        .and_then(|n| n.text())
        .context("RPM checksum")?;
    assert_eq!(
        hex::encode(Sha256::digest(fs::read(tree.join(location))?)),
        checksum
    );
    Ok(())
}
