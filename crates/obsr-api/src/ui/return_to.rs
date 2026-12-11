const MAX_LEN: usize = 2048;

pub(super) fn validate(value: Option<&str>) -> &str {
    value
        .filter(|path| {
            path.len() <= MAX_LEN
                && path.starts_with('/')
                && !path.starts_with("//")
                && !path.starts_with("/\\")
                && !path.chars().any(char::is_control)
        })
        .unwrap_or("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_root_relative_paths_without_control_characters() {
        for value in [
            None,
            Some(""),
            Some("project"),
            Some("https://build.example.test/project"),
            Some("//build.example.test/project"),
            Some("/\\build.example.test/project"),
            Some("/a\nb"),
            Some("/\u{0085}b"),
        ] {
            assert_eq!(validate(value), "/", "{value:?}");
        }
        for path in ["/", "/a/b", "/project?tab=builds#latest", "/项目"] {
            assert_eq!(validate(Some(path)), path);
        }
    }

    #[test]
    fn caps_the_input_at_2048_bytes() {
        let mut path = format!("/{}", "x".repeat(MAX_LEN - 1));
        assert_eq!(validate(Some(&path)), path);
        path.push('x');
        assert_eq!(validate(Some(&path)), "/");
    }
}
