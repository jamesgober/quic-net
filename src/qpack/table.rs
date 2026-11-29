//! The dynamic table (RFC 9204 section 3.2), by absolute index.

use std::collections::VecDeque;

/// An entry's size: name, value, and 32 (RFC 9204 section 3.2.1).
pub(crate) fn entry_size(name: &[u8], value: &[u8]) -> usize {
    name.len() + value.len() + 32
}

/// One entry: its name and value in one allocation.
#[derive(Clone, Debug)]
struct Entry {
    bytes: Box<[u8]>,
    name_len: usize,
}

impl Entry {
    fn new(name: &[u8], value: &[u8]) -> Entry {
        let mut bytes = Vec::with_capacity(name.len() + value.len());
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(value);
        Entry {
            bytes: bytes.into_boxed_slice(),
            name_len: name.len(),
        }
    }

    fn parts(&self) -> (&[u8], &[u8]) {
        self.bytes.split_at(self.name_len)
    }

    /// Its size as the table counts it: name, value, and 32.
    fn size(&self) -> usize {
        self.bytes.len() + 32
    }
}

/// Entries oldest first; the oldest has absolute index `inserted - len`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Table {
    entries: VecDeque<Entry>,
    size: usize,
    capacity: usize,
    inserted: u64,
}

impl Table {
    /// How many entries were ever inserted: the Insert Count.
    pub(crate) fn inserted(&self) -> u64 {
        self.inserted
    }

    pub(crate) fn size(&self) -> usize {
        self.size
    }

    /// The entry with absolute index `abs`, if it is still in the table.
    pub(crate) fn get(&self, abs: u64) -> Option<(&[u8], &[u8])> {
        let dropped = self.inserted - self.entries.len() as u64;
        let i = usize::try_from(abs.checked_sub(dropped)?).ok()?;
        self.entries.get(i).map(Entry::parts)
    }

    /// Sets the capacity, evicting entries that no longer fit.
    pub(crate) fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        self.evict_to(capacity);
    }

    fn evict_to(&mut self, room: usize) {
        while self.size > room {
            match self.entries.pop_front() {
                Some(e) => self.size -= e.size(),
                None => break,
            }
        }
    }

    /// Inserts an entry, evicting the oldest until it fits. `false`, with
    /// nothing changed, when it is larger than the capacity.
    pub(crate) fn insert(&mut self, name: &[u8], value: &[u8]) -> bool {
        let size = entry_size(name, value);
        if size > self.capacity {
            return false;
        }
        self.evict_to(self.capacity - size);
        self.entries.push_back(Entry::new(name, value));
        self.size += size;
        self.inserted += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_eviction_and_absolute_indexes() {
        let mut t = Table::default();
        assert!(!t.insert(b"a", b"b"));
        t.set_capacity(100);
        assert!(t.insert(b"aa", b"bb")); // 36
        assert!(t.insert(b"cc", b"dd")); // 72
        assert!(t.insert(b"ee", b"ff")); // evicts the first
        assert_eq!(t.inserted(), 3);
        assert_eq!(t.get(0), None);
        assert_eq!(t.get(1), Some((&b"cc"[..], &b"dd"[..])));
        assert_eq!(t.get(2), Some((&b"ee"[..], &b"ff"[..])));
        assert_eq!(t.get(3), None);
        assert_eq!(t.size(), 72);
        t.set_capacity(40);
        assert_eq!(t.get(1), None);
        assert_eq!(t.size(), 36);
        assert!(!t.insert(&[0; 20], &[0; 20]));
    }
}
