//! PostgreSQL persistence for users, groups, BFF sessions and operation tokens.

pub mod groups;
pub mod sessions;
pub mod trigger_tokens;
pub mod users;

fn valid_candidate_search(prefix: &str, limit: u8) -> bool {
    (1..=20).contains(&limit) && !prefix.trim().is_empty() && !prefix.contains('\0')
}

#[cfg(test)]
mod tests {
    use super::valid_candidate_search;

    #[test]
    fn candidate_search_accepts_only_queryable_inputs() {
        for (prefix, limit, valid) in [
            ("Foo", 0, false),
            ("Foo", 1, true),
            (" Foo ", 20, true),
            ("Foo", 21, false),
            ("", 1, false),
            ("\u{2003}", 1, false),
            ("Foo\0bar", 1, false),
            ("%_\\", 1, true),
        ] {
            assert_eq!(valid_candidate_search(prefix, limit), valid, "{prefix:?}");
        }
    }
}
