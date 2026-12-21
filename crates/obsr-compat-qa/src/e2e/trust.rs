//! Pin client images and project keys independently of the public download tree.
use super::Run;
use anyhow::{Context, Result, ensure};
use reqwest::Method;
use roxmltree::Document;
use std::fs;
use tokio::process::Command;

pub(super) fn project_fingerprint(project: &str, xml: &str, listing: &str) -> Result<String> {
    let doc = Document::parse(xml)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("keyinfo") && root.attribute("project") == Some(project),
        "expected a project key, not a fallback"
    );
    let mut keys = root.children().filter(|node| node.has_tag_name("pubkey"));
    let fingerprint = keys
        .next()
        .and_then(|k| k.attribute("fingerprint"))
        .context("missing project fingerprint")?
        .replace(' ', "")
        .to_ascii_uppercase();
    ensure!(
        keys.next().is_none()
            && fingerprint.len() == 40
            && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected one full OpenPGP v4 fingerprint"
    );
    let mut primary = listing.lines().filter(|line| line.starts_with("pub:"));
    let actual = listing
        .lines()
        .find(|line| line.starts_with("fpr:"))
        .and_then(|line| line.split(':').nth(9));
    ensure!(
        primary.next().is_some() && primary.next().is_none() && actual == Some(&fingerprint),
        "_pubkey does not match _keyinfo"
    );
    Ok(fingerprint)
}

impl Run {
    pub(super) async fn pin_project_key(&mut self, project: &str, client: &str) -> Result<()> {
        self.refresh().await?;
        let status = self
            .request(Method::POST, &format!("/source/{project}?cmd=createkey"))
            .send()
            .await?
            .status();
        ensure!(
            status.is_success(),
            "creating {project} project key: {status}"
        );
        let info = self.get(&format!("/source/{project}/_keyinfo")).await?;
        let key = self.get(&format!("/source/{project}/_pubkey")).await?;
        let work = self.private.join(client);
        fs::create_dir(&work)?;
        fs::copy(self.ca.as_ref().context("missing CA")?, work.join("ca.pem"))?;
        let path = work.join("project.asc");
        fs::write(&path, key)?;
        let home = tempfile::tempdir_in(&self.private)?;
        let listing = self
            .exec(
                Command::new("gpg")
                    .args(["--batch", "--no-options", "--homedir"])
                    .arg(home.path())
                    .args(["--with-colons", "--show-keys"])
                    .arg(path),
            )
            .await?;
        let fingerprint = project_fingerprint(project, &info, &listing)?;
        fs::write(work.join("fingerprint"), &fingerprint)?;
        fs::write(self.artifacts.join("project-fingerprint.txt"), fingerprint)?;
        Ok(())
    }

    pub(super) fn pinned_image(&self, name: &str) -> Result<String> {
        let images: toml::Table =
            toml::from_str(&fs::read_to_string(self.root.join("e2e/images.toml"))?)?;
        let image = images
            .get(name)
            .and_then(toml::Value::as_str)
            .with_context(|| format!("missing {name} client image"))?;
        ensure!(
            image.split_once("@sha256:").is_some_and(
                |(_, hash)| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
            ),
            "{name} image must be digest-pinned"
        );
        Ok(image.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PROJECT: &str = "test";
    #[test]
    fn pin_rejects_fallback_second_key_and_subkey_match() -> Result<()> {
        let fp = "0123456789ABCDEF0123456789ABCDEF01234567";
        let xml = format!(r#"<keyinfo project="{PROJECT}"><pubkey fingerprint="{fp}"/></keyinfo>"#);
        let listing = format!("pub:\nfpr:::::::::{fp}:\n");
        assert_eq!(project_fingerprint(PROJECT, &xml, &listing)?, fp);
        assert!(project_fingerprint(PROJECT, &xml.replace(PROJECT, "parent"), &listing).is_err());
        assert!(project_fingerprint(PROJECT, &xml, &listing.repeat(2)).is_err());
        let sub = format!("pub:\nfpr:::::::::BAD:\nsub:\nfpr:::::::::{fp}:");
        assert!(project_fingerprint(PROJECT, &xml, &sub).is_err());
        Ok(())
    }
}
