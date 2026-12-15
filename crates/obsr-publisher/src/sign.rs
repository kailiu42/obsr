//! Detached OpenPGP signature and matching repository key (P5).

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};
use obsr_model::types::ProjectName;
use obsr_storage_client::sign::{
    SignClient,
    openpgp::{verify_armored_detached, verify_binary_detached_with_key},
    proto::SignatureType,
};
use tokio::{fs, sync::Semaphore, task};

// Decoder work must not occupy signer slots, or vice versa.
static ARCH_SIGNERS: Semaphore = Semaphore::const_new(4);

pub(crate) struct Identity {
    pub(crate) key_id: i64,
    pub(crate) fingerprint: String,
}

pub(crate) async fn arch(
    signer: &SignClient,
    project: &ProjectName,
    tree: &Path,
    indexes: Vec<PathBuf>,
) -> Result<Identity> {
    let prepared = {
        let _permit = ARCH_SIGNERS.acquire().await?;
        signer
            .prepare(project.as_str(), SignatureType::Binary, None)
            .await?
    };
    for path in indexes {
        let source = tree.join(path);
        let digest = task::spawn_blocking({
            let source = source.clone();
            let params = prepared.clone();
            move || -> Result<_> { Ok(params.digest_reader(&mut File::open(source)?)?) }
        })
        .await??;
        let signature = {
            let _permit = ARCH_SIGNERS.acquire().await?;
            digest.sign(signer).await?
        };
        task::spawn_blocking(move || -> Result<()> {
            let packet = signature.to_binary()?;
            verify_binary_detached_with_key(
                &mut File::open(&source)?,
                &packet,
                signature.public_key(),
            )?;
            let sig = source.with_added_extension("sig");
            File::create_new(&sig)?.write_all(&packet)?;
            // Remove only .tar.gz; project and repository names can contain dots.
            let short = source.with_extension("").with_extension("");
            std::fs::hard_link(source, &short)?;
            std::fs::hard_link(sig, short.with_added_extension("sig"))?;
            if short.extension().is_some_and(|ext| ext == "db") {
                let key = signature
                    .public_key()
                    .to_armored_string(Default::default())?;
                File::create_new(short.with_extension("key"))?.write_all(key.as_bytes())?;
            }
            Ok(())
        })
        .await??;
    }
    Ok(Identity {
        key_id: prepared.key_id(),
        fingerprint: prepared.fingerprint().to_owned(),
    })
}

pub(crate) async fn release(
    signer: &SignClient,
    project: &ProjectName,
    tree: &Path,
) -> Result<Identity> {
    // Release only describes the four indices. Pin its bytes across both RPCs.
    let source = fs::read(tree.join("Release")).await?;
    let binary = signer
        .prepare(project.as_str(), SignatureType::Binary, None)
        .await?;
    let detached = binary
        .digest_reader(&mut source.as_slice())?
        .sign(signer)
        .await?;
    let text = signer
        .prepare(
            project.as_str(),
            SignatureType::Text,
            Some(detached.created()),
        )
        .await?;
    ensure!(
        text.created() == detached.created()
            && text.key_id() == detached.key_id()
            && text
                .fingerprint()
                .eq_ignore_ascii_case(detached.fingerprint()),
        "Release signing parameters changed between signatures"
    );
    let clear = text
        .digest_cleartext_reader(&mut source.as_slice())?
        .sign(signer)
        .await?;
    let tree = tree.to_owned();
    task::spawn_blocking(move || {
        let key = detached
            .public_key()
            .to_armored_string(Default::default())?;
        let armor = detached.to_armored()?;
        verify_armored_detached(
            &mut File::open(tree.join("Release"))?,
            &armor,
            &key,
            detached.fingerprint(),
        )?;
        // write_cleartext rechecks the original bytes as well as the canonical digest.
        clear.write_cleartext(
            &mut source.as_slice(),
            &mut File::create_new(tree.join("InRelease"))?,
        )?;
        std::fs::write(tree.join("Release.gpg"), armor)?;
        std::fs::write(tree.join("Release.key"), key)?;
        Ok(Identity {
            key_id: detached.key_id(),
            fingerprint: detached.fingerprint().to_owned(),
        })
    })
    .await?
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
