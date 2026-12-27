//! Repository index signatures and matching public keys.

use std::fs::{self as sync_fs, File};
use std::io::{self, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use obsr_model::types::ProjectName;
use obsr_storage_client::sign::{
    SignClient,
    apk::{ApkPublicKey, read_index_signature},
    openpgp::{Detached, SigParams, verify_armored_detached, verify_binary_detached_with_key},
    proto::{ApkV2Purpose, SignatureType},
};
use sha2::{Digest as _, Sha256};
use tokio::{fs, sync::Semaphore, task};

use crate::policy::PolicyKey;

// Decoder work must not occupy signer slots, or vice versa.
static INDEX_SIGNERS: Semaphore = Semaphore::const_new(4);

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
        let _permit = INDEX_SIGNERS.acquire().await?;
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
            let _permit = INDEX_SIGNERS.acquire().await?;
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

pub(crate) async fn apk(
    signer: &SignClient,
    project: &ProjectName,
    key: ApkPublicKey,
    indexes: Vec<PathBuf>,
) -> Result<Identity> {
    let prepared = {
        let _permit = INDEX_SIGNERS.acquire().await?;
        signer
            .prepare(project.as_str(), SignatureType::Binary, None)
            .await?
    };
    let key = Arc::new((key.to_pem()?, key));
    for source in indexes {
        let (source, digest) = task::spawn_blocking(move || -> Result<_> {
            let digest = apk_digest(File::open(&source)?)?;
            Ok((source, digest))
        })
        .await??;
        let signature = {
            let _permit = INDEX_SIGNERS.acquire().await?;
            signer
                .sign_apk_v2_digest(project.as_str(), &prepared, ApkV2Purpose::Index, digest)
                .await?
        };
        let key = Arc::clone(&key);
        task::spawn_blocking(move || {
            let (pem, key) = &*key;
            install_apk_index(&source, key, pem, &signature)
        })
        .await??;
    }
    Ok(Identity {
        key_id: prepared.key_id(),
        fingerprint: prepared.fingerprint().to_owned(),
    })
}

fn apk_digest(mut source: impl io::Read) -> io::Result<[u8; 32]> {
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let len = source.read(&mut buffer)?;
        if len == 0 {
            break;
        }
        digest.update(&buffer[..len]);
    }
    Ok(digest.finalize().into())
}

fn install_apk_index(source: &Path, key: &ApkPublicKey, pem: &str, signature: &[u8]) -> Result<()> {
    let signed = source.with_added_extension("signed");
    {
        let mut output = File::create_new(&signed)?;
        output.write_all(&key.signature_member(signature)?)?;
        io::copy(&mut File::open(source)?, &mut output)?;
    }
    // Authenticate the exact assembled bytes and the embedded name against
    // the same captured key that authenticated every package in the index.
    let mut input = BufReader::new(File::open(&signed)?);
    let signature = read_index_signature(&mut input, key)?;
    key.verify(&apk_digest(input)?, &signature)?;
    sync_fs::rename(signed, source)?;
    let directory = source.parent().context("APK index has no directory")?;
    File::create_new(directory.join(key.key_name()))?.write_all(pem.as_bytes())?;
    Ok(())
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
    detached(signer, project, [tree.join("repodata/repomd.xml")], true).await
}

pub(crate) async fn yocto(
    signer: &SignClient,
    project: &ProjectName,
    tree: &Path,
    paths: Vec<PathBuf>,
) -> Result<Identity> {
    detached(
        signer,
        project,
        paths.into_iter().map(|path| tree.join(path)),
        false,
    )
    .await
}

pub(crate) async fn feed(
    signer: &SignClient,
    project: &ProjectName,
    key: &PolicyKey,
    indexes: Vec<(PathBuf, bool)>,
) -> Result<()> {
    if indexes.is_empty() {
        return Ok(());
    }
    let prepared = signer
        .prepare(project.as_str(), SignatureType::Binary, None)
        .await?;
    ensure!(
        prepared.key_id() == key.id
            && prepared
                .fingerprint()
                .eq_ignore_ascii_case(&key.fingerprint),
        "feed signing key changed"
    );
    for (source, rpm) in indexes {
        // opkg verifies Packages after decompression, including when its
        // configured source type is src/gz.
        sign_detached(
            signer,
            prepared.clone(),
            source,
            if rpm { "asc" } else { "sig" },
            rpm,
        )
        .await?;
    }
    Ok(())
}

async fn detached(
    signer: &SignClient,
    project: &ProjectName,
    sources: impl IntoIterator<Item = PathBuf>,
    export_key: bool,
) -> Result<Identity> {
    let prepared = signer
        .prepare(project.as_str(), SignatureType::Binary, None)
        .await?;
    let identity = Identity {
        key_id: prepared.key_id(),
        fingerprint: prepared.fingerprint().to_owned(),
    };
    for source in sources {
        sign_detached(signer, prepared.clone(), source, "asc", export_key).await?;
    }
    Ok(identity)
}

async fn sign_detached(
    signer: &SignClient,
    prepared: Detached<SigParams>,
    source: PathBuf,
    extension: &'static str,
    export_key: bool,
) -> Result<()> {
    let (source, digest) = task::spawn_blocking(move || -> Result<_> {
        let mut file = File::open(&source).with_context(|| format!("open {}", source.display()))?;
        let digest = prepared.digest_reader(&mut file)?;
        Ok((source, digest))
    })
    .await??;
    let signature = digest.sign(signer).await?;
    task::spawn_blocking(move || -> Result<_> {
        // Export the key that verified this signature, never a second lookup
        // that could observe a rotation between RPCs.
        let key = signature
            .public_key()
            .to_armored_string(Default::default())?;
        let armor = signature.to_armored()?;
        verify_armored_detached(
            &mut File::open(&source)?,
            &armor,
            &key,
            signature.fingerprint(),
        )?;
        File::create_new(source.with_added_extension(extension))?.write_all(armor.as_bytes())?;
        if export_key {
            File::create_new(source.with_added_extension("key"))?.write_all(key.as_bytes())?;
        }
        Ok(())
    })
    .await?
}
