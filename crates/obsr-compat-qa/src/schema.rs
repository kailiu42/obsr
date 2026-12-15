//! Validate XML responses against pinned upstream XSD and Relax NG schemas.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use tempfile::NamedTempFile;

// xmllint(1), Diagnostics.
const UNCLASSIFIED: i32 = 1;
const DOCUMENT_INVALID: i32 = 3;
const DOCUMENT_UNREADABLE: i32 = 4;
const SCHEMA_COMPILATION_FAILED: i32 = 5;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Validation {
    NotConfigured,
    Valid,
    Invalid(String),
}

#[derive(Debug)]
pub(crate) struct Validator {
    api: PathBuf,
    by_root: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Catalog {
    schemas: BTreeMap<String, String>,
}

impl Validator {
    /// Load the root-element catalog and locate the pinned upstream schema directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the catalog cannot be read or the schema directory is missing.
    pub(crate) fn load(root: &Path) -> Result<Self> {
        let path = root.join("schema-catalog.toml");
        let contents = fs::read_to_string(&path)
            .with_context(|| format!("reading schema catalog {}", path.display()))?;
        let catalog: Catalog = toml::from_str(&contents)
            .with_context(|| format!("parsing schema catalog {}", path.display()))?;
        let api = root.join("upstream/api");
        let api = api
            .canonicalize()
            .with_context(|| format!("resolving schema directory {}", api.display()))?;

        let validator = Self {
            api,
            by_root: catalog.schemas,
        };
        for schema in validator.by_root.values() {
            validator.check_name(schema)?;
        }
        Ok(validator)
    }

    /// Validate an XML body, preferring an explicit schema filename over the root catalog.
    ///
    /// # Errors
    ///
    /// Returns an error if the selected schema or the validator cannot be used.
    pub(crate) fn validate(&self, expected: Option<&str>, input: &[u8]) -> Result<Validation> {
        let root = match root_name(input) {
            Ok(root) => root,
            Err(reason) => return Ok(Validation::Invalid(reason.to_owned())),
        };
        let Some(name) = expected.or_else(|| self.by_root.get(root).map(String::as_str)) else {
            return Ok(Validation::NotConfigured);
        };

        let (option, schema) = self.resolve(name)?;

        let mut document = NamedTempFile::new().context("creating temporary XML document")?;
        document
            .write_all(input)
            .context("writing temporary XML document")?;
        // xmllint diagnostics can quote arbitrary response content, including element values.
        let output = Command::new("xmllint")
            .args(["--nonet", "--noout", "--noenc", "--nocatalogs", option])
            .arg(schema)
            .arg(document.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .output()
            .with_context(|| format!("running xmllint for schema {name:?}"))?;
        let status = output.status;
        match status.code() {
            Some(0) => Ok(Validation::Valid),
            Some(DOCUMENT_INVALID) => Ok(Validation::Invalid(format!(
                "XML document does not match {name:?} (xmllint exit {DOCUMENT_INVALID})"
            ))),
            Some(SCHEMA_COMPILATION_FAILED) => {
                bail!(
                    "xmllint could not compile schema {name:?} (exit {SCHEMA_COMPILATION_FAILED})"
                )
            }
            Some(code)
                if code == DOCUMENT_UNREADABLE
                    || (code == UNCLASSIFIED
                        && reports_parse_error(&output.stderr, document.path())) =>
            {
                Ok(Validation::Invalid(format!(
                    "XML document could not be parsed (xmllint exit {code})"
                )))
            }
            _ => bail!("xmllint failed while validating against {name:?}: {status}"),
        }
    }

    /// Validate against a named schema in `upstream/api`, without root fallback.
    ///
    /// # Errors
    ///
    /// Returns an error if the schema or the validator cannot be used.
    pub(crate) fn validate_named(&self, schema: &str, input: &[u8]) -> Result<Validation> {
        self.validate(Some(schema), input)
    }

    /// Checks a secret-bearing token list without temp files or parser diagnostics.
    pub(crate) fn validate_token_list(&self, input: &[u8]) -> Result<()> {
        ensure!(
            root_name(input) == Ok("directory"),
            "invalid token list document"
        );
        let (option, schema) = self.resolve("tokenlist.rng")?;
        let mut child = Command::new("xmllint")
            .args(["--nonet", "--noout", "--noenc", "--nocatalogs", option])
            .arg(schema)
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("starting token list schema validator")?;
        let written = child
            .stdin
            .take()
            .context("opening token list validator input")
            .and_then(|mut stdin| {
                stdin
                    .write_all(input)
                    .context("sending token list to validator")
            });
        let status = child.wait().context("waiting for token list validator")?;
        ensure!(status.success(), "token list does not match tokenlist.rng");
        written
    }

    pub(crate) fn check_name(&self, name: &str) -> Result<()> {
        self.resolve(name).map(|_| ())
    }

    fn resolve(&self, name: &str) -> Result<(&'static str, PathBuf)> {
        let relative = Path::new(name);
        let option = match relative.extension().and_then(OsStr::to_str) {
            Some("xsd") => "--schema",
            Some("rng") => "--relaxng",
            _ => bail!("unsupported schema format for {name:?}; expected .xsd or .rng"),
        };
        ensure!(
            relative.is_relative(),
            "schema {name:?} must be relative to upstream/api"
        );
        let schema = self
            .api
            .join(relative)
            .canonicalize()
            .with_context(|| format!("locating schema {name:?} under upstream/api"))?;
        ensure!(
            schema.starts_with(&self.api) && schema.is_file(),
            "schema {name:?} must be a file under upstream/api"
        );
        Ok((option, schema))
    }
}

fn reports_parse_error(stderr: &[u8], document: &Path) -> bool {
    // Older libxml2 releases report malformed XML as exit 1 rather than exit 4.
    // Require a parser diagnostic for the input file, not an arbitrary xmllint failure.
    let path = document.as_os_str().as_encoded_bytes();
    let marker = b": parser error :";
    stderr.split(|byte| *byte == b'\n').any(|line| {
        line.strip_prefix(path).is_some_and(|rest| {
            rest.starts_with(b":") && rest.windows(marker.len()).any(|window| window == marker)
        })
    })
}

fn root_name(input: &[u8]) -> std::result::Result<&str, &'static str> {
    // Relax NG can enable DTD loading, and --nonet does not prevent local file reads.
    // Allow only comments/PIs ahead of the root; xmllint checks the rest without recovery.
    // --noenc makes it use the same UTF-8 input as this check; reject NULs to rule out
    // UTF-16/32 autodetection.
    const XML_SPACE: [char; 4] = [' ', '\t', '\r', '\n'];
    let text = str::from_utf8(input).map_err(|_| "XML document is not UTF-8")?;
    if input.contains(&0) {
        return Err("XML document contains a NUL byte");
    }
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    loop {
        rest = rest.trim_start_matches(XML_SPACE);
        let (body, end) = if let Some(comment) = rest.strip_prefix("<!--") {
            (comment, "-->")
        } else if let Some(pi) = rest.strip_prefix("<?") {
            (pi, "?>")
        } else {
            break;
        };
        rest = body
            .split_once(end)
            .ok_or("unterminated XML prolog markup")?
            .1;
    }
    if rest.starts_with("<!") {
        return Err("XML document type declarations are not allowed");
    }
    let start = rest
        .strip_prefix('<')
        .ok_or("XML document has no root element")?;
    let end = start
        .find(|ch: char| XML_SPACE.contains(&ch) || matches!(ch, '/' | '>'))
        .unwrap_or(start.len());
    let name = &start[..end];
    if name.is_empty() {
        return Err("XML document has no root element");
    }
    Ok(name.rsplit_once(':').map_or(name, |(_, local)| local))
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::io;

    use super::*;

    fn require_xmllint() -> Result<bool> {
        match Command::new("xmllint")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) => {
                ensure!(status.success(), "xmllint --version failed: {status}");
                Ok(true)
            }
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && env::var_os("OBSR_REQUIRE_XMLLINT").as_deref() != Some(OsStr::new("1")) =>
            {
                eprintln!("warning: skipping schema test; xmllint is not installed");
                Ok(false)
            }
            Err(error) => Err(error).context("schema tests require xmllint"),
        }
    }

    fn pinned_root() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR"))
    }

    fn assert_invalid(result: Validation, diagnostic: &str) {
        match result {
            Validation::Invalid(reason) => {
                assert!(
                    reason.contains(diagnostic),
                    "unexpected diagnostic: {reason}"
                );
                assert!(
                    !reason.contains("private-response-value"),
                    "the validator leaked response content"
                );
            }
            other => panic!("expected an invalid document, got {other:?}"),
        }
    }

    #[test]
    fn validates_xsd_and_relax_ng_and_prefers_the_explicit_schema() -> Result<()> {
        if !require_xmllint()? {
            return Ok(());
        }
        let root = pinned_root();
        let validator = Validator::load(root)?;
        let about = fs::read(root.join("upstream/api/about.xml"))?;
        assert_eq!(validator.validate(None, &about)?, Validation::Valid);
        assert_eq!(
            validator.validate_named("about.xsd", &about)?,
            Validation::Valid
        );
        assert_eq!(
            validator.validate_named(
                "status.rng",
                br#"<!-- <!DOCTYPE is just text here> --><status code="ok"/>"#,
            )?,
            Validation::Valid
        );
        assert_invalid(validator.validate(Some("status.rng"), &about)?, "exit 3");
        assert_invalid(
            validator.validate_named("about.xsd", b"<private-response-value/>")?,
            "exit 3",
        );
        assert_invalid(
            validator.validate_named("about.xsd", b"<about><private-response-value></about>")?,
            "could not be parsed",
        );
        Ok(())
    }

    #[test]
    fn reports_schema_compilation_failures_as_harness_errors() -> Result<()> {
        if !require_xmllint()? {
            return Ok(());
        }
        let root = tempfile::tempdir()?;
        let api = root.path().join("upstream/api");
        fs::create_dir_all(&api)?;
        fs::write(root.path().join("schema-catalog.toml"), "[schemas]\n")?;
        let validator = Validator::load(root.path())?;
        for name in ["broken.xsd", "broken.rng"] {
            fs::write(api.join(name), "<invalid-schema/>")?;
            let error = validator
                .validate_named(name, b"<about/>")
                .expect_err("schema compilation must fail as a harness error");
            let message = error.to_string();
            assert!(message.contains("compile schema"), "{message}");
            assert!(message.contains(name), "{message}");
            assert!(message.contains("exit 5"), "{message}");
        }
        Ok(())
    }

    #[test]
    fn rejects_document_types_before_selecting_or_running_a_schema() -> Result<()> {
        let validator = Validator::load(pinned_root())?;
        let input = br#"<?xml version="1.0"?>
            <!-- prolog comment -->
            <!DOCTYPE private-response-value>
            <status code="ok"/>"#;
        for schema in [None, Some("status.rng"), Some("about.xsd")] {
            assert_invalid(validator.validate(schema, input)?, "type declarations");
        }
        assert_eq!(
            validator.validate(None, b"<not-an-obs-api-root/>")?,
            Validation::NotConfigured
        );
        Ok(())
    }
}
