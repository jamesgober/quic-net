//! A decoded field section, within a size budget.

/// One field line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field<'a> {
    /// The name.
    pub name: &'a [u8],
    /// The value.
    pub value: &'a [u8],
    /// Never to be put in a dynamic table (the N bit, RFC 9204 section
    /// 4.5.4): credentials and the like.
    pub sensitive: bool,
}

impl<'a> Field<'a> {
    /// A field that may be indexed.
    #[must_use]
    pub const fn new(name: &'a [u8], value: &'a [u8]) -> Field<'a> {
        Field {
            name,
            value,
            sensitive: false,
        }
    }

    /// A field never to be indexed.
    #[must_use]
    pub const fn sensitive(name: &'a [u8], value: &'a [u8]) -> Field<'a> {
        Field {
            name,
            value,
            sensitive: true,
        }
    }

    /// Its size as HTTP/3 counts it: name, value, and 32 (RFC 9114 section
    /// 4.2.2).
    #[must_use]
    pub fn size(&self) -> usize {
        self.name.len() + self.value.len() + 32
    }
}

/// The fields of a decoded section, in order, stored in one buffer. Fields
/// past the budget (`SETTINGS_MAX_FIELD_SECTION_SIZE`) are refused before
/// they are copied.
///
/// ```
/// use quic_net::qpack::{Field, FieldList};
/// let mut list = FieldList::new(100);
/// assert!(list.push(Field::new(b":path", b"/")));
/// assert_eq!(list.get(b":path"), Some(&b"/"[..]));
/// assert!(!list.push(Field::new(b"x", &[0; 64]))); // 38 + 97 > 100
/// ```
#[derive(Clone, Debug, Default)]
pub struct FieldList {
    bytes: Vec<u8>,
    fields: Vec<(usize, usize, usize, bool)>,
    budget: usize,
    size: usize,
}

impl FieldList {
    /// An empty list holding at most `budget` bytes of fields.
    #[must_use]
    pub fn new(budget: usize) -> FieldList {
        FieldList {
            budget,
            ..FieldList::default()
        }
    }

    /// Empties it, keeping its allocations.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.fields.clear();
        self.size = 0;
    }

    /// Adds `field`; `false`, adding nothing, when it would pass the budget.
    pub fn push(&mut self, field: Field<'_>) -> bool {
        let size = field.size();
        if self.size.saturating_add(size) > self.budget {
            return false;
        }
        let start = self.bytes.len();
        self.bytes.extend_from_slice(field.name);
        self.bytes.extend_from_slice(field.value);
        self.fields
            .push((start, field.name.len(), field.value.len(), field.sensitive));
        self.size += size;
        true
    }

    /// The fields, in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Field<'_>> + '_ {
        self.fields.iter().map(|&(start, n, v, sensitive)| Field {
            name: &self.bytes[start..start + n],
            value: &self.bytes[start + n..start + n + v],
            sensitive,
        })
    }

    /// The value of the first field named `name`.
    #[must_use]
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.iter().find(|f| f.name == name).map(|f| f.value)
    }

    /// How many fields.
    #[must_use]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// The fields' size as HTTP/3 counts it.
    #[must_use]
    pub fn size(&self) -> usize {
        self.size
    }

    /// The budget.
    #[must_use]
    pub fn budget(&self) -> usize {
        self.budget
    }
}
