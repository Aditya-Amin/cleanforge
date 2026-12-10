//! Bounded top-N directory ranking.
//!
//! Every scanned directory is offered exactly once. A fixed-size min-heap keeps
//! the N largest entries, so memory is `O(N)` regardless of how many
//! directories exist. The final ordering is deterministic: apparent size
//! allocated (primary) descending, then apparent descending, then path ascending.

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;

use crate::core::scan::DirectorySummary;

/// Worst-first ranking wrapper. The heap keeps the smallest entry on top so a
/// new entry either replaces it or is discarded immediately.
#[derive(Debug, PartialEq, Eq)]
struct Ranked(DirectorySummary);

impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .primary_bytes()
            .cmp(&other.0.primary_bytes())
            .then_with(|| self.0.apparent_bytes.cmp(&other.0.apparent_bytes))
            // On a size tie the larger path is the one to evict, leaving the
            // lexicographically smaller path in the result.
            .then_with(|| other.0.path.cmp(&self.0.path))
    }
}

impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Bounded collection of the largest directories seen so far.
#[derive(Debug)]
pub struct TopDirectories {
    limit: usize,
    heap: BinaryHeap<Reverse<Ranked>>,
}

impl TopDirectories {
    /// Create a ranking that keeps at most `limit` entries.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            heap: BinaryHeap::with_capacity(limit.min(1024)),
        }
    }

    /// Offer one directory; it is retained only if it ranks among the largest.
    pub fn offer(&mut self, summary: DirectorySummary) {
        if self.limit == 0 {
            return;
        }

        let ranked = Ranked(summary);

        if self.heap.len() < self.limit {
            self.heap.push(Reverse(ranked));
            return;
        }

        let Some(Reverse(worst)) = self.heap.peek() else {
            return;
        };
        if ranked <= *worst {
            return;
        }
        let _dropped = self.heap.pop();
        self.heap.push(Reverse(ranked));
    }

    /// Finish ranking, returning entries sorted largest first.
    #[must_use]
    pub fn finish(self) -> Vec<DirectorySummary> {
        let mut summaries: Vec<DirectorySummary> = self
            .heap
            .into_iter()
            .map(|Reverse(ranked)| ranked.0)
            .collect();
        summaries.sort_by(|left, right| {
            right
                .primary_bytes()
                .cmp(&left.primary_bytes())
                .then_with(|| right.apparent_bytes.cmp(&left.apparent_bytes))
                .then_with(|| left.path.cmp(&right.path))
        });
        summaries
    }

    /// Number of retained entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.heap.len()
    }

    /// Whether no entries are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::TopDirectories;
    use crate::core::scan::DirectorySummary;
    use std::path::PathBuf;

    fn summary(path: &str, bytes: u64) -> DirectorySummary {
        DirectorySummary {
            path: PathBuf::from(path),
            depth: 1,
            apparent_bytes: bytes,
            allocated_bytes: Some(bytes),
            files: 1,
            directories: 0,
        }
    }

    #[test]
    fn keeps_the_largest_entries() {
        let mut top = TopDirectories::new(3);
        for (index, size) in [10_u64, 50, 20, 90, 5, 70].iter().enumerate() {
            top.offer(summary(&format!("/d{index}"), *size));
        }
        let result = top.finish();
        assert_eq!(result.len(), 3);
        assert_eq!(
            result
                .iter()
                .map(|entry| entry.apparent_bytes)
                .collect::<Vec<_>>(),
            vec![90, 70, 50]
        );
    }

    #[test]
    fn entries_are_sorted_descending_by_size() {
        let mut top = TopDirectories::new(10);
        for (index, size) in [3_u64, 1, 2].iter().enumerate() {
            top.offer(summary(&format!("/d{index}"), *size));
        }
        let result = top.finish();
        assert_eq!(
            result
                .iter()
                .map(|entry| entry.apparent_bytes)
                .collect::<Vec<_>>(),
            vec![3, 2, 1]
        );
    }

    #[test]
    fn ties_are_broken_by_path_for_determinism() {
        let mut top = TopDirectories::new(2);
        top.offer(summary("/b", 100));
        top.offer(summary("/a", 100));
        top.offer(summary("/c", 100));

        let result = top.finish();
        assert_eq!(
            result
                .iter()
                .map(|entry| entry.path.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec!["/a".to_owned(), "/b".to_owned()]
        );
    }

    #[test]
    fn zero_limit_retains_nothing() {
        let mut top = TopDirectories::new(0);
        for index in 0..100 {
            top.offer(summary(&format!("/d{index}"), index));
        }
        assert_eq!(top.finish().len(), 0);
    }

    #[test]
    fn never_exceeds_the_limit() {
        let mut top = TopDirectories::new(5);
        for index in 0..10_000_u64 {
            top.offer(summary(&format!("/d{index}"), index));
        }
        assert_eq!(top.len(), 5);
        assert_eq!(top.finish().len(), 5);
    }
}
