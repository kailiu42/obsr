//! Detached OpenPGP signature and matching repository key (P5).

use std::path::Path;

use anyhow::Result;
use obsr_model::types::ProjectName;
use obsr_storage_client::sign::{SignClient, proto::SignatureType};
use tokio::fs;

pub(crate) async fn repomd(signer: &SignClient, project: &ProjectName, tree: &Path) -> Result<()> {
    let repodata = tree.join("repodata");
    let bytes = fs::read(repodata.join("repomd.xml")).await?;
    let signature = signer
        .prepare(project.as_str(), SignatureType::Binary, None)
        .await?
        .digest(&bytes)?
        .sign(signer)
        .await?;
    // Export the key that verified this signature, never a second lookup
    // that could observe a rotation between RPCs.
    let key = signature
        .public_key()
        .to_armored_string(Default::default())?;
    fs::write(repodata.join("repomd.xml.asc"), signature.to_armored()?).await?;
    fs::write(repodata.join("repomd.xml.key"), key).await?;
    Ok(())
}
