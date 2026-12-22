use obsr_solv_sys::{Error, Pool};

#[test]
#[cfg_attr(miri, ignore = "calls native libsolv")]
fn malformed_repository_does_not_leave_a_live_slot() -> Result<(), Error> {
    let mut pool = Pool::new();
    let before = pool.add_repo("before")?;
    assert!(pool.load_repo("bad", b"SOLV").is_err());
    let after = pool.add_repo("after")?;
    assert_eq!(pool.repos().collect::<Vec<_>>(), [before, after]);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore = "calls native libsolv")]
fn testcase_escaped_non_utf8_is_not_a_dependency() -> Result<(), Error> {
    let mut pool = Pool::new();
    assert!(matches!(
        pool.parse_dependency(r"a = \ff"),
        Err(Error::NonUtf8Dependency(_))
    ));
    assert!(matches!(
        pool.parse_dependency(r"b = \ff"),
        Err(Error::NonUtf8Dependency(_))
    ));
    let good = pool.parse_dependency("a = 1")?;
    assert_eq!(pool.dependency_string(good)?, "a = 1");
    Ok(())
}

fn solv_header(counts: [u32; 6]) -> Vec<u8> {
    let mut header = Vec::from(*b"SOLV");
    header.extend_from_slice(&8u32.to_be_bytes());
    for count in counts {
        header.extend_from_slice(&count.to_be_bytes());
    }
    // Flags, string space size, and padding.
    header.extend_from_slice(&[0; 72]);
    header
}

#[test]
#[cfg_attr(miri, ignore = "calls native libsolv")]
fn solv_header_without_reserved_key_or_schema_is_rejected() {
    // Fuzzer reproducers, still open in libsolv 0.7.42: zero ids or schemata made repo_add_solv read
    // past 1-byte allocations; zero keys made repowriter_write overrun its keymap.
    let mut pool = Pool::new();
    for (counts, expected) in [
        ([0, 0, 0, 0, 8, 3], "ids"),
        ([2, 0, 0, 0, 1, 0], "schematas"),
        ([2, 0, 0, 0, 0, 44], "keys"),
    ] {
        let Err(error) = pool.load_repo("reserved", &solv_header(counts)) else {
            panic!("accepted header without {expected}");
        };
        assert!(
            matches!(&error, Error::Native { message, .. } if message.contains(expected)),
            "{error:?}"
        );
    }
    assert_eq!(pool.repos().count(), 0);
}

#[test]
#[cfg_attr(miri, ignore = "calls native libsolv")]
fn solv_header_counts_are_bounded_by_the_input() {
    // Fuzzer reproducer: an 18-byte header claiming ~251M strings made libsolv allocate
    // 2 GiB before reading the stream.
    let oom = b"SOLV\0\0\0\x08\x0f\0\x03\0\x03\0OL\xffV";
    let header = solv_header([0x0f00_0300, 0, 0, 0, 1, 1]);
    let mut pool = Pool::new();
    for input in [&oom[..], &header] {
        assert!(pool.load_repo("oversized", input).is_err());
    }
    assert_eq!(pool.repos().count(), 0);
}

/// A complete `.solv` file whose only content is one relation `<name> = ""`,
/// with `name` in libsolv's variable-length id encoding.
fn solv_with_relation(name: &[u8]) -> Vec<u8> {
    let mut data = Vec::from(*b"SOLV");
    // Version; ids, rels, dirs, solvables, keys and schemata; flags; string space size.
    for word in [8u32, 2, 1, 0, 0, 1, 1, 0, 1] {
        data.extend_from_slice(&word.to_be_bytes());
    }
    data.push(0); // String 1: "".
    data.extend_from_slice(name);
    data.extend_from_slice(&[1, 2]); // Version id 1 and the REL_EQ flag.
    // Schema data size, maximum entry size, data size, and main schema 0.
    data.extend_from_slice(&[0, 1, 1, 0]);
    data
}

#[test]
#[cfg_attr(miri, ignore = "calls native libsolv")]
fn negative_relation_id_is_rejected() -> Result<(), Error> {
    // libsolv 0.7.41 compared ids as signed integers, so this one passed the bounds
    // check and read idmap[-1].
    let mut pool = Pool::new();
    let result = pool.load_repo("negative", &solv_with_relation(&[0xff; 5]));
    assert!(
        matches!(&result, Err(Error::Native { message, .. }) if message.contains("read_rel_id")),
        "{result:?}"
    );
    assert_eq!(pool.repos().count(), 0);

    let valid = pool.load_repo("valid", &solv_with_relation(&[1]))?;
    assert_eq!(pool.repos().collect::<Vec<_>>(), [valid]);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore = "calls native libsolv")]
fn string_prefix_is_bounded_by_the_previous_string() -> Result<(), Error> {
    // Fuzzer reproducer, still open in libsolv 0.7.42: expanding a prefix longer than
    // the previous string made memcpy's source and destination overlap.
    let solv = |prefix: u8| {
        // Strings "", "ab", and `prefix` bytes of "ab" followed by "c".
        let strings = [0, 0, 0, b'a', b'b', 0, prefix, b'c', 0];
        let mut data = Vec::from(*b"SOLV");
        // Version; ids, rels, dirs, solvables, keys and schemata; prefix-pool flag;
        // expanded string space size; prefix-compressed size.
        let expanded = 1 + 3 + u32::from(prefix) + 2;
        for word in [8u32, 4, 0, 0, 0, 1, 1, 4, expanded, strings.len() as u32] {
            data.extend_from_slice(&word.to_be_bytes());
        }
        data.extend_from_slice(&strings);
        // Schema data size, maximum entry size, data size, and main schema 0.
        data.extend_from_slice(&[0, 1, 1, 0]);
        data
    };
    let mut pool = Pool::new();
    for prefix in [3, 0xff] {
        let result = pool.load_repo("overlap", &solv(prefix));
        assert!(
            matches!(&result, Err(Error::Native { message, .. }) if message.contains("prefix")),
            "{result:?}"
        );
    }
    let mut truncated = solv(2);
    truncated.truncate(50);
    assert!(pool.load_repo("truncated", &truncated).is_err());
    assert_eq!(pool.repos().count(), 0);

    pool.load_repo("whole-string", &solv(2))?;
    Ok(())
}
