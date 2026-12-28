//! Offline checks of the Leap fixture and the acceptance criteria for its products.

#[path = "../src/checksum.rs"]
mod checksum;
#[path = "../src/e2e/p2_source/leap.rs"]
mod leap;

use std::fs;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::GzEncoder};
use sha2::{Digest, Sha256};
use tar::{Builder, EntryType, Header};

const TOP: &str = "dracut-059+suse.732.g39fc900f5";
const LOCK: &str = include_str!("fixtures/p2-source/leap/source.lock");

#[test]
fn reduced_inputs_preserve_pinned_upstream_member_and_submit_no_tar() -> Result<()> {
    fn check_pin(kind: &str, name: &str, bytes: &[u8]) -> Result<()> {
        let digest = LOCK
            .lines()
            .find_map(|line| {
                let mut fields = line.split_ascii_whitespace();
                let (pin_kind, digest, file) = (fields.next()?, fields.next()?, fields.next()?);
                (pin_kind == kind && file == name).then_some(digest)
            })
            .with_context(|| format!("no {kind} pin for {name}"))?;
        assert_eq!(
            checksum::lowercase_hex(&Sha256::digest(bytes)),
            digest,
            "{name}"
        );
        Ok(())
    }

    check_pin(
        "sha256",
        &format!("{TOP}/docs/README.generic"),
        leap::PAYLOAD,
    )?;
    for format in leap::Format::ALL {
        let inputs = leap::inputs(format)?;
        let [
            (service_name, service),
            (info_name, info),
            (cpio_name, cpio),
            (_, spec),
        ] = &inputs;
        check_pin("sha256", info_name, info)?;
        check_pin("reduced_sha256", cpio_name, cpio)?;
        assert!(inputs.iter().all(|(name, _)| !name.contains(".tar")));
        assert_eq!(service_name, "_service");
        let xml = roxmltree::Document::parse(std::str::from_utf8(service)?)?;
        let steps: Vec<_> = xml
            .root_element()
            .children()
            .filter(|node| node.is_element())
            .collect();
        assert_eq!(
            steps
                .iter()
                .map(|step| (step.attribute("name"), step.attribute("mode")))
                .collect::<Vec<_>>(),
            [
                (Some("obs_scm"), Some("manual")),
                (Some("tar"), Some("buildtime")),
                (Some("recompress"), Some("buildtime")),
            ]
        );
        assert!(
            steps[2]
                .children()
                .any(|node| node.attribute("name") == Some("compression")
                    && node.text() == Some(format.suffix()))
        );
        assert!(
            std::str::from_utf8(spec)?
                .lines()
                .any(|line| line == format!("Source0: {}", format.archive()))
        );
    }
    Ok(())
}

fn compressed_tar(top: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut tar = Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    for dir in [format!("{top}/"), format!("{top}/docs/")] {
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Directory);
        header.set_mode(0o755);
        header.set_size(0);
        tar.append_data(&mut header, dir, &[][..])?;
    }
    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(bytes.len() as u64);
    tar.append_data(&mut header, format!("{top}/docs/README.generic"), bytes)?;
    Ok(tar.into_inner()?.finish()?)
}

#[tokio::test]
async fn source_archive_checks_actual_compression_tree_and_bytes() -> Result<()> {
    let work = tempfile::tempdir()?;
    let gzip = leap::Format::Gzip;
    let path = work.path().join(gzip.archive());
    let correct = compressed_tar(TOP, leap::PAYLOAD)?;
    fs::write(&path, &correct)?;
    gzip.verify_archive(&path).await?;

    fs::create_dir_all(work.path().join(TOP).join("docs"))?;
    fs::write(
        work.path().join(TOP).join("docs/README.generic"),
        leap::PAYLOAD,
    )?;
    for (format, codec) in [(leap::Format::Xz, "--xz"), (leap::Format::Zstd, "--zstd")] {
        let archive = work.path().join(format.archive());
        let result = Command::new("tar")
            .current_dir(work.path())
            .env_remove("TAR_OPTIONS")
            .args([codec, "-cf"])
            .arg(&archive)
            .arg(TOP)
            .output()?;
        ensure!(
            result.status.success(),
            "create {codec} archive: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        format.verify_archive(&archive).await?;

        fs::write(&archive, &correct)?;
        assert!(
            format
                .verify_archive(&archive)
                .await
                .expect_err("gzip bytes cannot pass as a different codec")
                .to_string()
                .contains("wrong compression")
        );
    }
    fs::write(&path, compressed_tar("different-root", leap::PAYLOAD)?)?;
    assert!(
        gzip.verify_archive(&path)
            .await
            .unwrap_err()
            .to_string()
            .contains("unexpected tar members")
    );
    fs::write(&path, compressed_tar(TOP, b"wrong file contents")?)?;
    assert!(
        gzip.verify_archive(&path)
            .await
            .unwrap_err()
            .to_string()
            .contains("unexpected contents")
    );
    fs::remove_file(&path)?;
    assert!(
        gzip.verify_archive(&path)
            .await
            .unwrap_err()
            .to_string()
            .contains("missing source archive")
    );
    Ok(())
}

#[test]
fn rpm_products_must_be_a_complete_pair_with_the_expected_installed_file() -> Result<()> {
    let format = leap::Format::Xz;
    let binary = "obsr-p2-leap-xz-1.0-1.noarch.rpm";
    let source = "obsr-p2-leap-xz-1.0-1.src.rpm";
    let names = leap::rpm_names(format, [source, binary])?;
    assert_eq!((names.source, names.binary), (source, binary));
    assert!(leap::rpm_names(format, [binary]).is_err());
    assert!(leap::rpm_names(format, [source]).is_err());
    assert!(leap::rpm_names(format, [source, binary, "obsr-p2-leap-xz-1.0-2.src.rpm"]).is_err());
    assert!(leap::rpm_names(format, [binary, "obsr-p2-leap-xz-1.0-2.src.rpm"]).is_err());
    leap::verify_installed(&format!(".{}", leap::INSTALLED), leap::PAYLOAD)?;
    assert!(leap::verify_installed("/wrong/README.generic", leap::PAYLOAD).is_err());
    assert!(leap::verify_installed(leap::INSTALLED, b"wrong file contents").is_err());
    Ok(())
}

#[test]
fn source_submission_or_an_old_build_cannot_pass_the_terminal_gate() -> Result<()> {
    let package = leap::package(leap::Format::Gzip);
    let matching = |history: &str| leap::revision_job(history, &package, "2", "specific-digest");
    assert_eq!(matching("<jobhistlist/>")?, None);
    let xml = |revision, digest, status| {
        format!(
            r#"<jobhistlist><jobhist package="{package}" rev="{revision}" srcmd5="{digest}" bcnt="1" code="{status}"/></jobhistlist>"#
        )
    };
    assert_eq!(matching(&xml("1", "specific-digest", "succeeded"))?, None);
    assert_eq!(matching(&xml("2", "previous-digest", "succeeded"))?, None);
    assert_eq!(
        matching(&xml("2", "specific-digest", "failed"))?,
        Some((1, "failed".into()))
    );
    assert_eq!(
        matching(&xml("2", "specific-digest", "succeeded"))?,
        Some((1, "succeeded".into()))
    );
    Ok(())
}
