use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{self, Seek as _, Write as _};
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use obsr_model::types::ProjectName;
use obsr_storage_client::sign::{SignClient, proto::SignatureType, rpm::RpmHeaders};
use rpm_version::Evr;
use tokio::task;

pub(super) struct Package {
    pub(super) name: String,
    pub(super) arch: String,
    pub(super) version: String,
}

pub(super) fn read(file: &Path) -> Result<Option<Package>> {
    read_package(file).with_context(|| format!("reading RPM identity from {}", file.display()))
}

fn read_package(path: &Path) -> Result<Option<Package>> {
    let (_, headers) = open(path)?;
    let rpm = &headers.metadata;
    if headers.is_source_package() {
        return Ok(None);
    }
    let arch = rpm.get_arch()?;
    if matches!(arch, "src" | "nosrc") {
        return Ok(None);
    }
    let name = rpm.get_name()?;
    let version = rpm.get_version()?;
    let release = rpm.get_release()?;
    ensure!(
        !name.is_empty()
            && !arch.is_empty()
            && !version.is_empty()
            && !release.is_empty()
            && !version.contains([':', '-'])
            && !release.contains([':', '-']),
        "invalid binary RPM identity"
    );
    let epoch = headers.epoch()?;
    Ok(Some(Package {
        name: name.to_owned(),
        arch: arch.to_owned(),
        version: format!("{epoch}:{version}-{release}"),
    }))
}

pub(super) fn compare(a: &str, b: &str) -> Ordering {
    Evr::parse(a).cmp(&Evr::parse(b))
}

fn open(path: &Path) -> Result<(File, RpmHeaders)> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let headers = RpmHeaders::read(&mut file, len)?;
    Ok((file, headers))
}

/// Write and verify an independent RPM, then replace the private staging link.
pub(super) async fn sign(
    path: &Path,
    signer: &SignClient,
    project: &ProjectName,
    expected_fingerprint: &str,
    expected_key_id: i64,
) -> Result<()> {
    let (mut payload, headers) = task::spawn_blocking({
        let path = path.to_owned();
        move || open(&path).with_context(|| format!("opening staged RPM {}", path.display()))
    })
    .await??;
    let requested = u32::try_from(headers.metadata.get_build_time()?)
        .context("RPM build time is outside the OpenPGP timestamp range")?;
    let key = signer
        .prepare(project.as_str(), SignatureType::Binary, Some(requested))
        .await?;
    ensure!(
        key.key_id() == expected_key_id
            && key.fingerprint().eq_ignore_ascii_case(expected_fingerprint),
        "signing key changed while preparing Yocto RPM feed"
    );
    let (digest, mut headers) = task::spawn_blocking(move || -> Result<_> {
        let digest = key.digest(&headers.header)?;
        Ok((digest, headers))
    })
    .await??;
    let signed = digest.sign(signer).await?;
    let path = path.to_owned();
    task::spawn_blocking(move || -> Result<()> {
        let prefix = headers.signed_prefix(signed.to_binary()?)?;
        let replacement = path.with_added_extension("signed");
        let mut output = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&replacement)?;
        output.write_all(&prefix)?;
        output.write_all(&headers.header)?;
        drop(headers);
        io::copy(&mut payload, &mut output)?;
        let len = output.stream_position()?;
        output.rewind()?;
        let written = RpmHeaders::read(&mut output, len)?;
        ensure!(
            written.verifies_signature(signed.public_key(), signed.created()),
            "embedded signature does not match staged RPM {}",
            path.display()
        );
        fs::rename(replacement, path)?;
        Ok(())
    })
    .await?
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use obsr_storage_client::sign::testing::TestSigner;
    use rpm::{Header, HeaderEntry, IndexData, IndexTag, PackageMetadata};

    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../../../../obsr-repostore/tests/data/fixture-1.rpm");

    #[test]
    fn identity_comes_from_the_header_not_the_filename() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let path = staging.path().join("unrelated-8-9.aarch64.rpm");
        fs::write(&path, FIXTURE)?;
        let package = read(&path)?.context("fixture should be a binary RPM")?;
        assert_eq!(package.name, "obsr-repostore-fixture");
        assert_eq!(package.arch, "noarch");
        assert_eq!(package.version, "0:1-1");
        Ok(())
    }

    fn write_with_tag(
        path: &Path,
        tag: IndexTag,
        data: IndexData,
        remove: &[IndexTag],
    ) -> Result<()> {
        let mut fixture = FIXTURE;
        let mut package = PackageMetadata::parse(&mut fixture)?;
        package.header = Header::from_entries(
            package
                .header
                .get_all_entries()?
                .into_iter()
                .filter(|(id, _)| {
                    *id != rpm::HEADER_IMMUTABLE
                        && *id != u32::from(tag)
                        && !remove.iter().any(|&tag| *id == u32::from(tag))
                })
                .map(|(tag, data)| HeaderEntry::new(tag, data))
                .chain([HeaderEntry::new(tag.into(), data)]),
            IndexTag::RPMTAG_HEADERIMMUTABLE,
        );
        package.write(&mut File::create(path)?)?;
        Ok(())
    }

    #[test]
    fn source_tag_excludes_an_rpm_with_a_binary_architecture() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let path = staging.path().join("binary.noarch.rpm");
        write_with_tag(
            &path,
            IndexTag::RPMTAG_SOURCEPACKAGE,
            IndexData::Int32(vec![1]),
            &[],
        )?;
        assert!(read(&path)?.is_none());
        write_with_tag(
            &path,
            IndexTag::RPMTAG_DIRNAMES,
            IndexData::StringArray(vec![String::new()]),
            &[IndexTag::RPMTAG_SOURCERPM, IndexTag::RPMTAG_SOURCEPACKAGE],
        )?;
        assert!(
            read(&path)?.is_none(),
            "legacy RPM with one empty directory"
        );
        Ok(())
    }

    #[test]
    fn explicit_epoch_is_preserved_and_an_invalid_epoch_is_rejected() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let path = staging.path().join("binary.noarch.rpm");
        write_with_tag(
            &path,
            IndexTag::RPMTAG_EPOCH,
            IndexData::Int32(vec![12]),
            &[],
        )?;
        assert_eq!(
            read(&path)?.context("expected binary RPM")?.version,
            "12:1-1"
        );
        write_with_tag(
            &path,
            IndexTag::RPMTAG_EPOCH,
            IndexData::StringTag("invalid".into()),
            &[],
        )?;
        assert!(read(&path).is_err());
        Ok(())
    }

    #[test]
    fn compare_uses_rpm_epoch_version_and_release_order() {
        assert_eq!(compare("1:1-1", "0:99-1"), Ordering::Greater);
        assert_eq!(compare("0:2~rc1-1", "0:2-1"), Ordering::Less);
        assert_eq!(compare("0:2^git1-1", "0:2-1"), Ordering::Greater);
        assert_eq!(compare("0:2-10", "0:2-9"), Ordering::Greater);
        assert_eq!(compare("0:2-01", "0:2-1"), Ordering::Equal);
    }

    #[tokio::test]
    async fn sign_binds_both_key_identifiers_and_preserves_the_rpm_data() -> Result<()> {
        let staging = tempfile::tempdir()?;
        let path = staging.path().join("staged.rpm");
        fs::write(&path, FIXTURE)?;
        let mut original_payload = FIXTURE;
        let original = RpmHeaders::read(&mut original_payload, FIXTURE.len() as u64)?;
        let project: ProjectName = "Test".parse()?;
        let server = TestSigner::new().await?;
        let signer = server.client();
        let key = signer
            .prepare(
                project.as_str(),
                SignatureType::Binary,
                Some(original.metadata.get_build_time()?.try_into()?),
            )
            .await?;
        for (fingerprint, id) in [
            (key.fingerprint(), key.key_id() + 1),
            ("0000000000000000000000000000000000000000", key.key_id()),
        ] {
            let error = sign(&path, &signer, &project, fingerprint, id)
                .await
                .expect_err("a different key must not be accepted");
            assert!(error.to_string().contains("signing key changed"));
            assert_eq!(fs::read(&path)?, FIXTURE);
        }
        sign(&path, &signer, &project, key.fingerprint(), key.key_id()).await?;
        let (mut payload, written) = open(&path)?;
        assert!(written.verifies_signature(key.public_key(), key.created()));
        assert_eq!(written.lead, original.lead);
        assert_eq!(written.header, original.header);
        let mut bytes = Vec::new();
        payload.read_to_end(&mut bytes)?;
        assert_eq!(bytes, original_payload);
        Ok(())
    }
}
