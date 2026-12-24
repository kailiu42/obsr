//! Verify and safely export the signing inputs from an OBS pesign archive.

mod module;
mod newc;
mod targets;
#[cfg(test)]
mod tests;

use std::env;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

use anyhow::{Context, Result, bail, ensure};

use newc::{Archive, Member};

const MAX_MEMBER_SIZE: u64 = 256 << 20;
const MAX_SIGNATURE_SIZE: u64 = 16 << 10;
const REQUEST_SUFFIX: &str = ".cpio.rsasign";

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pesign: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[OsString]) -> Result<()> {
    let mut out = BufWriter::new(io::stdout().lock());
    match args {
        [mode, cert, request, signature, tail @ ..] if mode == "archive" && tail.len() <= 1 => {
            let summary = verify_archive(
                Path::new(cert),
                Path::new(request),
                Path::new(signature),
                tail.first().map(Path::new),
                &mut out,
            )?;
            out.flush()?;
            let reference = if tail.is_empty() {
                "not-compared"
            } else {
                "matched"
            };
            eprintln!(
                "pesign archive: {} members ({} modules, {} PE attributes, {} other), \
                 {} request bytes, reference={reference}",
                summary.counts.iter().sum::<usize>(),
                summary.counts[0],
                summary.counts[1],
                summary.counts[2],
                summary.bytes
            );
        }
        [mode, request, directory] if mode == "members" => {
            export_members(Path::new(request), Path::new(directory), &mut out)?;
        }
        [mode, cert, file] if mode == "module" => {
            module::verify(Path::new(cert), Path::new(file))?;
        }
        [mode, cert, rpm_dir] if mode == "targets" => {
            let sbverify = env::var_os("OBSR_PESIGN_SBVERIFY")
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "sbverify".into());
            targets::verify(
                io::stdin().lock(),
                Path::new(cert),
                Path::new(rpm_dir),
                &sbverify,
                |rpm| {
                    let mut command = Command::new("rpm2cpio");
                    command.arg(rpm);
                    command
                },
            )?;
        }
        _ => bail!(
            "usage: pesign archive CERT REQUEST SIGNATURE [REFERENCE]\n\
             \x20      pesign members REQUEST DIRECTORY\n\
             \x20      pesign module CERT MODULE\n\
             \x20      pesign targets CERT RPM_DIR < VALIDATED_TARGETS.tsv"
        ),
    }
    Ok(())
}

fn request_basename(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| {
            name.strip_suffix(REQUEST_SUFFIX)
                .is_some_and(|base| !base.is_empty())
        })
        .with_context(|| {
            format!(
                "request basename must end in {REQUEST_SUFFIX}: {}",
                path.display()
            )
        })
}

fn open_archive(path: &Path, max_member_size: u64) -> Result<Archive<BufReader<File>>> {
    let metadata = archive_metadata(path)?;
    ensure!(
        metadata.is_file(),
        "not an archive file: {}",
        path.display()
    );
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    Ok(Archive::new(BufReader::new(file), max_member_size))
}

fn archive_metadata(path: &Path) -> Result<fs::Metadata> {
    fs::metadata(path).with_context(|| format!("stat {}", path.display()))
}

#[derive(Default)]
struct Summary {
    counts: [usize; 3],
    bytes: u64,
}

enum Kind {
    Module,
    PeAttributes,
    Other,
}

impl Kind {
    fn from_name(name: &str) -> Self {
        let kernel_image = name.rsplit_once('/').is_some_and(|(directory, basename)| {
            (directory.starts_with("lib/modules/") || directory.contains("/lib/modules/"))
                && matches!(
                    basename,
                    "vmlinuz" | "vmlinux" | "Image" | "image" | "zImage" | "zimage"
                )
        });
        if name.ends_with(".ko") {
            Self::Module
        } else if name.starts_with("boot/") || name.ends_with(".efi") || kernel_image {
            Self::PeAttributes
        } else {
            Self::Other
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::PeAttributes => "pe-attributes",
            Self::Other => "other",
        }
    }
}

fn verify_archive(
    cert: &Path,
    request: &Path,
    signature: &Path,
    reference: Option<&Path>,
    out: &mut impl Write,
) -> Result<Summary> {
    let sign_basename = format!("{}.sig", request_basename(request)?);
    for path in [Some(signature), reference].into_iter().flatten() {
        ensure!(
            path.file_name().and_then(|name| name.to_str()) == Some(sign_basename.as_str()),
            "signature basename must be {sign_basename}: {}",
            path.display()
        );
    }
    if let Some(reference) = reference {
        let actual = archive_metadata(signature)?;
        let expected = archive_metadata(reference)?;
        ensure!(
            (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()),
            "signature and reference must be separate files"
        );
    }
    let mut request = open_archive(request, MAX_MEMBER_SIZE)?;
    let mut signature = open_archive(signature, MAX_SIGNATURE_SIZE)?;
    let mut reference = reference
        .map(|path| open_archive(path, MAX_SIGNATURE_SIZE))
        .transpose()?;

    let work = tempfile::tempdir().context("create private pesign verification workspace")?;
    let key = work.path().join("public.pem");
    let input = work.path().join("member");
    let raw_signature = work.path().join("signature");
    openssl(
        Command::new("openssl")
            .args(["x509", "-pubkey", "-noout", "-in"])
            .arg(cert)
            .arg("-out")
            .arg(&key),
    )
    .context("extract public key from project certificate")?;

    let mut summary = Summary::default();
    let mut actual_sig = Vec::new();
    let mut expected_sig = Vec::new();
    while let Some(member) = request.next().context("read request archive")? {
        read_signature(&mut signature, &member, &mut actual_sig)
            .context("read signature archive")?;
        if let Some(reference) = &mut reference {
            read_signature(reference, &member, &mut expected_sig)
                .context("read reference signature archive")?;
            ensure!(
                actual_sig == expected_sig,
                "{}: raw signature differs from reference",
                member.name
            );
        }
        fs::write(&raw_signature, &actual_sig)?;
        request.copy_body(&member, &mut File::create(&input)?)?;
        openssl(
            Command::new("openssl")
                .args([
                    "dgst",
                    "-sha256",
                    "-sigopt",
                    "rsa_padding_mode:pkcs1",
                    "-verify",
                ])
                .arg(&key)
                .arg("-signature")
                .arg(&raw_signature)
                .arg(&input),
        )
        .with_context(|| format!("{}: invalid RSA SHA-256 signature", member.name))?;
        let digest = openssl(
            Command::new("openssl")
                .args(["dgst", "-sha256", "-binary"])
                .arg(&input),
        )?;
        ensure!(
            digest.len() == 32,
            "openssl returned an invalid SHA-256 digest"
        );
        let kind = Kind::from_name(&member.name);
        write!(out, "{}\t{}\t{}\t", member.name, kind.label(), member.size)?;
        for byte in digest {
            write!(out, "{byte:02x}")?;
        }
        writeln!(out)?;
        summary.counts[kind as usize] += 1;
        summary.bytes += member.size;
    }
    ensure!(
        signature
            .next()
            .context("read signature trailer")?
            .is_none(),
        "extra signature member"
    );
    if let Some(reference) = &mut reference {
        ensure!(
            reference
                .next()
                .context("read reference signature trailer")?
                .is_none(),
            "extra reference signature member"
        );
    }
    Ok(summary)
}

fn read_signature(
    archive: &mut Archive<BufReader<File>>,
    request: &Member,
    dest: &mut Vec<u8>,
) -> Result<()> {
    let member = archive
        .next()?
        .with_context(|| format!("missing signature for {}", request.name))?;
    ensure!(
        member
            .name
            .strip_suffix(".sig")
            .is_some_and(|name| name == request.name),
        "expected {}.sig, found {}",
        request.name,
        member.name
    );
    ensure!(member.size != 0, "{}: empty raw signature", member.name);
    dest.clear();
    archive.copy_body(&member, dest)
}

fn export_members(request: &Path, directory: &Path, out: &mut impl Write) -> Result<()> {
    request_basename(request)?;
    let mut archive = open_archive(request, MAX_MEMBER_SIZE)?;
    // The caller supplies a parent it controls. Never extract into an existing tree.
    DirBuilder::new()
        .mode(0o700)
        .create(directory)
        .with_context(|| format!("create fresh private directory {}", directory.display()))?;
    let result: Result<()> = (|| {
        let mut names = Vec::new();
        while let Some(member) = archive.next().context("read request archive")? {
            let path = directory.join(&member.name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .with_context(|| format!("create extracted member {}", path.display()))?;
            archive.copy_body(&member, &mut file)?;
            names.push(member.name);
        }
        for name in names {
            writeln!(out, "{name}")?;
        }
        out.flush()?;
        Ok(())
    })();
    if let Err(error) = result {
        fs::remove_dir_all(directory).with_context(|| {
            format!(
                "{error:#}; remove incomplete extraction at {}",
                directory.display()
            )
        })?;
        return Err(error);
    }
    Ok(())
}

fn openssl(command: &mut Command) -> Result<Vec<u8>> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .context("run openssl")?;
    ensure!(
        output.status.success(),
        "openssl exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}
