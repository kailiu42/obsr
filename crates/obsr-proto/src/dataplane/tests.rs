use super::{InvalidResultName, validate_result_name};

#[test]
fn accepts_legacy_result_files_and_nested_artifact_names() {
    for name in [
        "logfile",
        "meta",
        "rpmlint.log",
        "_statistics",
        "_buildenv",
        "_ccache.tar",
        "_generated_buildreqs",
        "_slsa_provenance.json",
        ".kiwitree",
        "RPMS/x86_64/example-1.2~rc1+git20261211-1.x86_64.rpm",
        "container:example@2.tar.recompressed",
        "artifacts/parts..json",
    ] {
        assert_eq!(validate_result_name(name), Ok(()), "{name:?}");
    }
}

#[test]
fn rejects_empty_and_dot_segments() {
    for name in ["", "/result.rpm", "logs/", "logs//logfile"] {
        assert_eq!(
            validate_result_name(name),
            Err(InvalidResultName::EmptySegment),
            "{name:?}"
        );
    }
    for name in [".", "..", "./logfile", "logs/../logfile", "logs/."] {
        assert_eq!(
            validate_result_name(name),
            Err(InvalidResultName::DotSegment),
            "{name:?}"
        );
    }
}

#[test]
fn rejects_bytes_not_in_the_path_alphabet() {
    for name in [
        "result file",
        "logs\\logfile",
        "logs%2flogfile",
        "logs/%2e%2e/logfile",
        "foo?bar",
        "foo#bar",
        "résultat",
        "foo\nbar",
        "foo\0bar",
        "foo\u{7f}bar",
    ] {
        assert_eq!(
            validate_result_name(name),
            Err(InvalidResultName::InvalidCharacter),
            "{name:?}"
        );
    }
}

#[test]
fn enforces_inclusive_segment_and_path_byte_limits() {
    let full = "a".repeat(255);
    let short = "b".repeat(254);

    assert_eq!(validate_result_name(&full), Ok(()));
    assert_eq!(
        validate_result_name(&format!("dir/{full}a/file")),
        Err(InvalidResultName::SegmentTooLong)
    );

    assert_eq!(
        validate_result_name(&format!("{full}/{full}/{full}/{short}/x")),
        Ok(())
    );
    assert_eq!(
        validate_result_name(&format!("{full}/{full}/{full}/{short}/xy")),
        Err(InvalidResultName::NameTooLong)
    );
}
