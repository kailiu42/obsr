use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

pub fn validate(doc: &[u8], schema: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../obsr-model/tests/data/upstream/schema")
        .join(schema);
    let mode = if schema.ends_with(".rng") {
        "--relaxng"
    } else {
        "--schema"
    };
    check(doc, Command::new("xmllint").arg(mode).arg(path), schema);
}

pub fn well_formed(doc: &[u8]) {
    check(doc, &mut Command::new("xmllint"), "XML");
}

fn check(doc: &[u8], command: &mut Command, contract: &str) {
    let mut child = command
        .args(["--nonet", "--noout", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("xmllint is required for XML contract tests");
    child
        .stdin
        .take()
        .expect("piped input")
        .write_all(doc)
        .expect("write XML");
    let output = child.wait_with_output().expect("wait for xmllint");
    assert!(
        output.status.success(),
        "{contract}: {}\n{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(doc),
    );
}
