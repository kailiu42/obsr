use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    process::Command,
};

use anyhow::{Context, Result, ensure};

const MAGIC: &[u8] = b"~Module signature appended~\n";
const FOOTER_LEN: u64 = 12;
const MAX_MODULE: u64 = 256 * 1024 * 1024;
const MAX_CMS: u64 = 64 * 1024;

pub(super) fn verify(cert: &Path, module: &Path) -> Result<()> {
    let mut file = File::open(module).with_context(|| format!("open {}", module.display()))?;
    let (content_len, cms_len) = lengths(&mut file)
        .with_context(|| format!("read Linux PKCS#7 signature in {}", module.display()))?;
    let mut content = tempfile::NamedTempFile::new()?;
    let mut signature = tempfile::NamedTempFile::new()?;
    file.seek(SeekFrom::Start(0))?;
    ensure!(
        io::copy(&mut (&mut file).take(content_len), &mut content)? == content_len
            && io::copy(&mut file.take(cms_len), &mut signature)? == cms_len,
        "module changed while reading"
    );

    // Pin the signer to the supplied certificate, not one supplied by the CMS.
    let output = Command::new("openssl")
        .args(["cms", "-verify", "-binary", "-inform", "DER", "-in"])
        .arg(signature.path())
        .arg("-content")
        .arg(content.path())
        .args(["-nointern", "-noverify", "-certfile"])
        .arg(cert)
        .args(["-out", "/dev/null"])
        .output()
        .context("run openssl cms")?;
    ensure!(
        output.status.success(),
        "{}: {}",
        module.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn lengths(file: &mut File) -> Result<(u64, u64)> {
    let len = file.metadata()?.len();
    let trailer_len = FOOTER_LEN + MAGIC.len() as u64;
    ensure!(
        (trailer_len + 2..=MAX_MODULE).contains(&len),
        "invalid signed module size: {len}"
    );
    let trailer_offset = len - trailer_len;
    file.seek(SeekFrom::Start(trailer_offset))?;
    let mut prefix = [0; 8];
    let mut size = [0; 4];
    let mut magic = [0; MAGIC.len()];
    file.read_exact(&mut prefix)?;
    file.read_exact(&mut size)?;
    file.read_exact(&mut magic)?;
    ensure!(magic == MAGIC, "missing Linux module signature marker");
    ensure!(
        prefix == [0, 0, 2, 0, 0, 0, 0, 0],
        "invalid Linux PKCS#7 module signature footer"
    );
    let cms_len = u64::from(u32::from_be_bytes(size));
    ensure!(
        (1..=MAX_CMS).contains(&cms_len) && cms_len < trailer_offset,
        "invalid module CMS length: {cms_len}"
    );
    Ok((trailer_offset - cms_len, cms_len))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn openssl(dir: &Path, args: &[&str]) -> Result<()> {
        let output = Command::new("openssl")
            .current_dir(dir)
            .args(args)
            .output()?;
        ensure!(
            output.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[test]
    fn verifies_the_module_bytes_and_pinned_signer() -> Result<()> {
        let work = tempfile::tempdir()?;
        let dir = work.path();
        let data = b"module bytes";
        fs::write(dir.join("unsigned"), data)?;
        for (cn, cert) in [("/CN=expected", "cert"), ("/CN=other", "wrong")] {
            openssl(
                dir,
                &[
                    "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-subj", cn, "-keyout", "key",
                    "-out", cert,
                ],
            )?;
            if cert == "cert" {
                openssl(
                    dir,
                    &[
                        "cms", "-sign", "-binary", "-in", "unsigned", "-signer", cert, "-inkey",
                        "key", "-nocerts", "-noattr", "-md", "sha256", "-outform", "DER", "-out",
                        "cms",
                    ],
                )?;
            }
        }

        let cms = fs::read(dir.join("cms"))?;
        let mut signed = data.to_vec();
        signed.extend_from_slice(&cms);
        signed.extend_from_slice(&[0, 0, 2, 0, 0, 0, 0, 0]);
        signed.extend_from_slice(&u32::try_from(cms.len())?.to_be_bytes());
        signed.extend_from_slice(MAGIC);
        let module = dir.join("module");
        let cert = dir.join("cert");
        fs::write(&module, &signed)?;
        verify(&cert, &module)?;
        assert!(
            verify(&dir.join("wrong"), &module).is_err(),
            "a different certificate must not verify the module"
        );
        for (index, description) in [
            (0, "modified original content"),
            (data.len() + cms.len() - 1, "modified signature"),
            (signed.len() - 1, "missing kernel signature marker"),
        ] {
            signed[index] ^= 1;
            fs::write(&module, &signed)?;
            assert!(
                verify(&cert, &module).is_err(),
                "{description} must not verify"
            );
            signed[index] ^= 1;
        }
        Ok(())
    }
}
