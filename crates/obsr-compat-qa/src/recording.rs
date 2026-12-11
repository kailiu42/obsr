use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};

use crate::checksum::lowercase_hex;
use crate::http::Response;
use crate::scenario::{Body, Scenario, Step};

const FORMAT: u32 = 1;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Provenance {
    pub(crate) target: String,
    pub(crate) harness: String,
    pub(crate) upstream: Option<String>,
    pub(crate) images: Option<serde_json::Value>,
}

impl Provenance {
    pub(crate) fn new(root: &Path, target: &str, images: Option<&Path>) -> Result<Self> {
        let oracle = target == "upstream" || images.is_some();
        Ok(Self {
            target: target.to_owned(),
            harness: env!("CARGO_PKG_VERSION").to_owned(),
            upstream: oracle
                .then(|| {
                    fs::read_to_string(root.join("upstream/UPSTREAM_REF"))
                        .map(|sha| sha.trim().to_owned())
                })
                .transpose()?,
            images: images
                .map(|file| {
                    let input = File::open(file)
                        .with_context(|| format!("open image inventory {}", file.display()))?;
                    serde_json::from_reader(input).context("parse oracle image inventory")
                })
                .transpose()?,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    scenario: String,
    provenance: Provenance,
    rewrites: Vec<(String, String)>,
    steps: Vec<RecordedStep>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RecordedStep {
    name: String,
    method: String,
    path: String,
    identity: String,
    request_md5: String,
    status: u16,
    media_type: Option<String>,
    headers: BTreeMap<String, Vec<String>>,
    md5: String,
    size: u64,
    retained: bool,
}

pub(crate) struct Recording {
    pub(crate) provenance: Provenance,
    pub(crate) rewrites: Vec<(String, String)>,
    pub(crate) steps: Vec<Response>,
}

pub(crate) fn manifest_path(directory: &Path, scenario: &Scenario) -> std::path::PathBuf {
    directory.join(&scenario.id).join("manifest.json")
}

pub(crate) fn save(
    directory: &Path,
    scenario: &Scenario,
    responses: &[Response],
    canonicals: &[Option<String>],
    provenance: &Provenance,
    rewrites: &[(&str, &str)],
) -> Result<()> {
    ensure!(
        responses.len() == scenario.steps.len() && canonicals.len() == responses.len(),
        "cannot record an incomplete scenario"
    );
    let directory = directory.join(&scenario.id);
    fs::create_dir_all(&directory)?;
    let mut manifest = Manifest {
        format: FORMAT,
        scenario: scenario.id.clone(),
        provenance: provenance.clone(),
        rewrites: rewrites
            .iter()
            .map(|(from, to)| ((*from).to_owned(), (*to).to_owned()))
            .collect(),
        steps: Vec::with_capacity(responses.len()),
    };
    for (index, ((step, response), canonical)) in scenario
        .steps
        .iter()
        .zip(responses)
        .zip(canonicals)
        .enumerate()
    {
        if let Some(body) = &response.body {
            fs::write(directory.join(body_name(index, step)), body)?;
        }
        if let Some(canonical) = canonical {
            fs::write(directory.join(canonical_name(index, step)), canonical)?;
        }
        manifest.steps.push(RecordedStep {
            name: step.name.clone(),
            method: step.request.method.clone(),
            path: step.request.path.clone(),
            identity: step.identity.clone(),
            request_md5: request_digest(scenario, step)?,
            status: response.status,
            media_type: response.media_type.clone(),
            headers: response.headers.clone(),
            md5: response.md5.clone(),
            size: response.size,
            retained: response.body.is_some(),
        });
    }
    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    serde_json::to_writer_pretty(&mut file, &manifest)?;
    writeln!(file)?;
    file.persist(directory.join("manifest.json"))?;
    Ok(())
}

pub(crate) fn load(directory: &Path, scenario: &Scenario) -> Result<Recording> {
    let path = manifest_path(directory, scenario);
    let file = File::open(&path).with_context(|| format!("open {}", path.display()))?;
    let manifest: Manifest =
        serde_json::from_reader(file).with_context(|| format!("parse {}", path.display()))?;
    ensure!(
        manifest.format == FORMAT,
        "unrecognized recording format in {}",
        path.display()
    );
    ensure!(
        manifest.scenario == scenario.id && manifest.steps.len() == scenario.steps.len(),
        "recording does not match scenario {}",
        scenario.id
    );
    let mut steps = Vec::with_capacity(manifest.steps.len());
    for (index, (step, stored)) in scenario.steps.iter().zip(manifest.steps).enumerate() {
        ensure!(
            step.name == stored.name
                && step.request.method == stored.method
                && step.request.path == stored.path
                && step.identity == stored.identity
                && request_digest(scenario, step)? == stored.request_md5,
            "recorded request does not match {}/{}",
            scenario.id,
            step.name
        );
        ensure!(
            stored.headers.keys().all(|key| step
                .headers
                .iter()
                .any(|name| name.eq_ignore_ascii_case(key))
                && !matches!(
                    key.to_ascii_lowercase().as_str(),
                    "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
                )),
            "recording contains unapproved headers for {}/{}",
            scenario.id,
            step.name
        );
        ensure!(
            stored.md5.len() == 32
                && stored
                    .md5
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "invalid recording digest for {}/{}",
            scenario.id,
            step.name
        );
        let body = if stored.retained {
            let path = directory.join(&scenario.id).join(body_name(index, step));
            let body = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
            ensure!(
                body.len() as u64 == stored.size
                    && lowercase_hex(&Md5::digest(&body)) == stored.md5,
                "recording body size or digest does not match {}",
                path.display()
            );
            Some(body)
        } else {
            None
        };
        steps.push(Response {
            status: stored.status,
            media_type: stored.media_type,
            headers: stored.headers,
            md5: stored.md5,
            size: stored.size,
            body,
        });
    }
    Ok(Recording {
        provenance: manifest.provenance,
        rewrites: manifest.rewrites,
        steps,
    })
}

fn request_digest(scenario: &Scenario, step: &Step) -> Result<String> {
    let mut hash = Md5::new();
    // Fingerprint authored values, not rendered captures or resolved credentials.
    serde_json::to_writer(
        DigestWriter(&mut hash),
        &(
            &step.request.headers,
            &step.request.body,
            &step.request.body_file,
        ),
    )?;
    if let Some(file) = &step.request.body_file {
        let path = crate::scenario::resolve_body_file(&scenario.directory, file)?;
        std::io::copy(&mut File::open(path)?, &mut DigestWriter(&mut hash))?;
    }
    Ok(lowercase_hex(&hash.finalize()))
}

struct DigestWriter<'digest>(&'digest mut Md5);

impl std::io::Write for DigestWriter<'_> {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        self.0.update(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn canonical_path(
    directory: &Path,
    scenario: &Scenario,
    index: usize,
    step: &Step,
) -> std::path::PathBuf {
    directory
        .join(&scenario.id)
        .join(canonical_name(index, step))
}

fn body_name(index: usize, step: &Step) -> String {
    let ext = match step.body {
        Body::Xml(_) => "xml",
        Body::Text => "txt",
        Body::Bytes | Body::Ignore => "bin",
    };
    format!("{:03}-{}.body.{ext}", index + 1, step.name)
}

fn canonical_name(index: usize, step: &Step) -> String {
    format!("{:03}-{}.c14n.xml", index + 1, step.name)
}
