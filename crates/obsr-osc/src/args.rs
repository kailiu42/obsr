use std::borrow::Cow;

use anyhow::Result;

pub(crate) fn slash_split(args: &[String]) -> Vec<&str> {
    args.iter()
        .flat_map(|arg| {
            let trimmed = arg.trim_matches('/');
            trimmed
                .split('/')
                .filter(move |part| !part.is_empty() || trimmed.is_empty())
        })
        .collect()
}

pub(crate) fn project<'a>(input: &'a str, directory_separator: &str) -> Cow<'a, str> {
    if !matches!(directory_separator, "" | ":") && input.contains(directory_separator) {
        Cow::Owned(input.replace(directory_separator, ":"))
    } else {
        Cow::Borrowed(input)
    }
}

pub(crate) fn revision(value: &str) -> Result<(Option<&str>, Option<&str>)> {
    fn parse(part: &str) -> Option<Option<&str>> {
        match part {
            "" | "latest" => Some(None),
            part if part.bytes().all(|byte| byte.is_ascii_digit())
                || (part.chars().count() == 32 && part.chars().all(char::is_alphanumeric)) =>
            {
                Some(Some(part))
            }
            _ => None,
        }
    }
    let (start, end) = value.split_once(':').unwrap_or((value, ""));
    parse(start)
        .zip(parse(end))
        .ok_or_else(|| anyhow::anyhow!("Invalid revision value: {value}"))
}

#[cfg(test)]
mod tests {
    use super::{revision, slash_split};

    // Cases from osc/tests/test_core.py (osc@5471c710).
    #[test]
    fn pasted_project_and_package_arguments() {
        for arg in ["text", "/text", "text/"] {
            assert_eq!(slash_split(&[arg.into()]), ["text"]);
        }
        for arg in [
            "project/package",
            "project//package",
            "project/////////package",
        ] {
            assert_eq!(slash_split(&[arg.into()]), ["project", "package"]);
        }
    }

    #[test]
    fn parses_optional_revision_endpoints() {
        let hash = "c4ca4238a0b923820dcc509a6f75849b";
        let other_hash = "d41d8cd98f00b204e9800998ecf8427e";
        for (value, expected) in [
            ("", (None, None)),
            (":", (None, None)),
            ("1", (Some("1"), None)),
            ("1:2", (Some("1"), Some("2"))),
            ("latest:5", (None, Some("5"))),
            (hash, (Some(hash), None)),
        ] {
            assert_eq!(
                revision(value).expect("valid revision"),
                expected,
                "{value}"
            );
        }
        assert_eq!(
            revision(&format!("{other_hash}:{hash}")).expect("two hashes"),
            (Some(other_hash), Some(hash))
        );
        for value in [":::::", "1:2:3:4:5", "bad:latest", "a:b:c"] {
            assert_eq!(
                revision(value).expect_err("invalid revision").to_string(),
                format!("Invalid revision value: {value}")
            );
        }
    }
}
