use obsr_osc_core::diff::{is_binary, source_file_diff, unified_diff};

#[test]
fn text() {
    assert!(!is_binary(&[b'a'; 1000]));
}

#[test]
fn text_with_binary_chars() {
    let mut content = vec![b'a'; 1000];
    content.push(1);
    assert!(!is_binary(&content));
    content.resize(4096, b'a');
    content.push(1);
    assert!(!is_binary(&content));
}

#[test]
fn binary() {
    let mut ratio = vec![b'a'; 1000];
    ratio.extend([1; 26]);
    assert!(is_binary(&ratio));
    assert!(!is_binary(&ratio[..1025]));

    let mut boundary = vec![b'a'; 3993];
    boundary.extend([1; 103]);
    assert!(is_binary(&boundary));

    let mut nul = vec![b'a'; 3993];
    nul.push(0);
    nul.extend([1; 999]);
    assert!(is_binary(&nul));

    let mut beyond_sample = vec![b'a'; 4096];
    beyond_sample.extend([0; 1000]);
    assert!(!is_binary(&beyond_sample));
}

// Expected bytes generated with CPython difflib.diff_bytes(difflib.unified_diff, ...)
// and the no-newline marker convention of get_source_file_diff.
#[test]
fn repeated_lines_use_autojunk_at_200_lines() {
    for (total, expected) in [
        (
            199,
            b"--- a\n+++ b\n@@ -193,7 +193,7 @@\n same\n same\n same\n-old\n+new\n same\n same\n same\n"
                .as_slice(),
        ),
        (
            200,
            b"--- a\n+++ b\n@@ -194,7 +194,7 @@\n same\n same\n same\n-old\n-same\n-same\n-same\n+new\n+same\n+same\n+same\n"
                .as_slice(),
        ),
    ] {
        let prefix = b"same\n".repeat(total - 4);
        let mut old = prefix.clone();
        let mut new = prefix;
        old.extend_from_slice(b"old\nsame\nsame\nsame\n");
        new.extend_from_slice(b"new\nsame\nsame\nsame\n");
        assert_eq!(unified_diff(&old, &new, b"a", b"b"), expected, "{total} lines");
    }
}

#[test]
fn equally_long_matches_prefer_the_earliest_old_line() {
    assert_eq!(
        unified_diff(b"A\nB\nX\nC\nD\n", b"C\nD\nY\nA\nB\n", b"a", b"b"),
        b"--- a\n+++ b\n@@ -1,5 +1,5 @@\n+C\n+D\n+Y\n A\n B\n-X\n-C\n-D\n"
    );
}

#[test]
fn matches_at_the_same_old_line_prefer_the_earliest_new_line() {
    assert_eq!(
        unified_diff(b"A\nB\nZ\n", b"A\nB\nX\nA\nB\n", b"a", b"b"),
        b"--- a\n+++ b\n@@ -1,3 +1,5 @@\n A\n B\n-Z\n+X\n+A\n+B\n"
    );
}

#[test]
fn grouped_opcodes_trim_long_equal_runs_to_three_context_lines() {
    assert_eq!(
        unified_diff(
            b"start\n1\n2\n3\n4\n5\n6\n7\nend\n",
            b"START\n1\n2\n3\n4\n5\n6\n7\nEND\n",
            b"a",
            b"b"
        ),
        b"--- a\n+++ b\n@@ -1,4 +1,4 @@\n-start\n+START\n 1\n 2\n 3\n@@ -6,4 +6,4 @@\n 5\n 6\n 7\n-end\n+END\n"
    );
}

#[test]
fn unified_diff_preserves_crlf_and_non_utf8_with_unterminated_markers() {
    assert_eq!(
        unified_diff(b"a\r\nb\xff\nend", b"a\r\nb\xfe\nlast", b"a", b"b"),
        b"--- a\n+++ b\n@@ -1,3 +1,3 @@\n a\r\n-b\xff\n-end\n\\ No newline at end of file\n+b\xfe\n+last\n\\ No newline at end of file"
    );
}

#[test]
fn missing_ranges_use_zero_and_singleton_ranges_omit_the_count() {
    assert_eq!(
        unified_diff(b"", b"hello\n", b"a", b"b"),
        b"--- a\n+++ b\n@@ -0,0 +1 @@\n+hello\n"
    );
    assert_eq!(
        unified_diff(b"hello\n", b"", b"a", b"b"),
        b"--- a\n+++ b\n@@ -1 +0,0 @@\n-hello\n"
    );
}

#[test]
fn source_diff_uses_mixed_revision_labels() {
    assert_eq!(
        source_file_diff("no-lf", "42", b"old", b"new"),
        b"--- no-lf\t(revision 42)\n+++ no-lf\t(working copy)\n@@ -1 +1 @@\n-old\n\\ No newline at end of file\n+new\n\\ No newline at end of file"
    );
}
