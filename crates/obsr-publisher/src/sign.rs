//! Detached OpenPGP signature and matching repository key (P5).

use std::fs::File;
use std::path::Path;

use anyhow::Result;
use obsr_model::types::ProjectName;
use obsr_storage_client::sign::{
    SignClient, openpgp::verify_armored_detached, proto::SignatureType,
};
use tokio::{fs, task};

pub(crate) struct Identity {
    pub(crate) key_id: i64,
    pub(crate) fingerprint: String,
}

pub(crate) async fn repomd(
    signer: &SignClient,
    project: &ProjectName,
    tree: &Path,
) -> Result<Identity> {
    let repodata = tree.join("repodata");
    let prepared = signer
        .prepare(project.as_str(), SignatureType::Binary, None)
        .await?;
    let source = repodata.join("repomd.xml");
    let digest = task::spawn_blocking({
        let source = source.clone();
        move || -> Result<_> { Ok(prepared.digest_reader(&mut File::open(source)?)?) }
    })
    .await??;
    let signature = digest.sign(signer).await?;
    let (armor, key, identity) = task::spawn_blocking(move || -> Result<_> {
        // Export the key that verified this signature, never a second lookup
        // that could observe a rotation between RPCs.
        let key = signature
            .public_key()
            .to_armored_string(Default::default())?;
        let armor = signature.to_armored()?;
        verify_armored_detached(
            &mut File::open(source)?,
            &armor,
            &key,
            signature.fingerprint(),
        )?;
        let identity = Identity {
            key_id: signature.key_id(),
            fingerprint: signature.fingerprint().to_owned(),
        };
        Ok((armor, key, identity))
    })
    .await??;
    fs::write(repodata.join("repomd.xml.asc"), armor).await?;
    fs::write(repodata.join("repomd.xml.key"), key).await?;
    Ok(identity)
}
