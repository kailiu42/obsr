use std::collections::BTreeMap;

/// Expands an OBS repository search path without fetching repository metadata.
///
/// Every direct path entry is added in order, but only the last entry's own
/// path is followed. A repository appears once in the result and is expanded
/// at most once. An earlier sibling can still be expanded if it later becomes
/// the tail.
///
/// Call [`Self::next_tail`] to get the repository whose paths are needed, then
/// pass those entries to [`Self::expand`]. Repeat until there is no tail.
#[derive(Debug, Clone)]
pub struct SearchPath<K> {
    path: Vec<K>,
    visits: BTreeMap<K, Visit>,
    tail: Option<usize>,
}

#[derive(Debug, Clone)]
struct Visit {
    index: usize,
    expanded: bool,
}

impl<K: Ord + Clone> SearchPath<K> {
    /// Starts a search with the destination repository as its first entry.
    #[must_use]
    pub fn new(root: K) -> Self {
        let mut search = Self {
            path: Vec::new(),
            visits: BTreeMap::new(),
            tail: None,
        };
        search.expand([root]);
        search
    }

    /// Returns the next repository to look up, or `None` when expansion ends.
    pub fn next_tail(&mut self) -> Option<K> {
        let key = &self.path[self.tail.take()?];
        let visit = self
            .visits
            .get_mut(key)
            .expect("the tail is always recorded in visits");
        if visit.expanded {
            return None;
        }
        visit.expanded = true;
        Some(key.clone())
    }

    /// Adds the last returned repository's direct path entries in declared order.
    ///
    /// Use an empty iterator if that repository has no path entries.
    pub fn expand(&mut self, paths: impl IntoIterator<Item = K>) {
        for key in paths {
            let visit = self.visits.entry(key).or_insert_with_key(|key| {
                let index = self.path.len();
                self.path.push(key.clone());
                Visit {
                    index,
                    expanded: false,
                }
            });
            self.tail = Some(visit.index);
        }
    }

    /// Returns the repositories in nearest-first search order.
    #[must_use]
    pub fn into_path(self) -> Vec<K> {
        self.path
    }
}

#[cfg(test)]
mod tests {
    use super::SearchPath;

    #[test]
    fn follows_a_single_path_chain() {
        assert_search_path(&[&[1], &[2], &[]], &[0, 1, 2], &[0, 1, 2]);
    }

    #[test]
    fn follows_only_the_last_of_multiple_path_entries() {
        assert_search_path(&[&[1, 2], &[3], &[4], &[], &[]], &[0, 2, 4], &[0, 1, 2, 4]);
    }

    #[test]
    fn stops_when_a_cycle_returns_to_an_expanded_tail() {
        assert_search_path(&[&[1], &[2], &[1]], &[0, 1, 2], &[0, 1, 2]);
    }

    #[test]
    fn expands_a_sibling_that_later_becomes_tail_without_adding_it_again() {
        assert_search_path(&[&[1, 2], &[3], &[1], &[]], &[0, 2, 1, 3], &[0, 1, 2, 3]);
    }

    fn assert_search_path(graph: &[&[usize]], tails: &[usize], expected: &[usize]) {
        let mut search = SearchPath::new(0);
        for &tail in tails {
            assert_eq!(search.next_tail(), Some(tail), "graph: {graph:?}");
            search.expand(graph[tail].iter().copied());
        }
        assert_eq!(search.next_tail(), None, "graph: {graph:?}");
        assert_eq!(search.into_path(), expected, "graph: {graph:?}");
    }
}
