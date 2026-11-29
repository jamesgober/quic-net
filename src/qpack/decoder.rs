//! The QPACK decoder (RFC 9204 sections 2.2, 4.3, 4.4, 4.5).

use std::collections::BTreeMap;

use super::QpackError;
use super::fields::{Field, FieldList};
use super::int::{self, Wire};
use super::static_table::STATIC;
use super::table::Table;

const DF: QpackError = QpackError::DecompressionFailed;
const ES: QpackError = QpackError::EncoderStream;

/// A field section's wire errors: a string past the budget refuses the
/// request; anything else is a decompression failure.
fn df(w: Wire) -> QpackError {
    match w {
        Wire::TooLarge => QpackError::TooLarge,
        Wire::Short | Wire::Bad => DF,
    }
}

/// An encoder-stream instruction cut short waits for more bytes; anything
/// else malformed is an encoder-stream error.
enum Step {
    Done,
    Short,
}

fn es(w: Wire) -> Result<Step, QpackError> {
    match w {
        Wire::Short => Ok(Step::Short),
        Wire::Bad | Wire::TooLarge => Err(ES),
    }
}

/// `?` for encoder-stream reads: return `Step::Short` when cut short.
macro_rules! read {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(w) => return es(w),
        }
    };
}

/// What [`Decoder::decode`] did with a field section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// The fields are in the list.
    Done,
    /// The section references entries the encoder stream has not delivered
    /// yet. Keep the section and decode it again once
    /// [`Decoder::unblocked`] names the stream.
    Blocked,
}

/// Decodes field sections, with the dynamic table the peer's encoder fills
/// over the encoder stream.
///
/// ```
/// use quic_net::qpack::{Decoded, Decoder, FieldList};
/// let mut d = Decoder::new(4096, 16);
/// let mut fields = FieldList::new(16 * 1024);
/// // RFC 9204 appendix B.1: `:path: /index.html` with a static name.
/// let block = b"\x00\x00\x51\x0b/index.html";
/// assert_eq!(d.decode(0, block, &mut fields)?, Decoded::Done);
/// assert_eq!(fields.get(b":path"), Some(&b"/index.html"[..]));
/// # Ok::<(), quic_net::qpack::QpackError>(())
/// ```
#[derive(Debug)]
pub struct Decoder {
    table: Table,
    max_capacity: usize,
    max_blocked: usize,
    /// Blocked streams and the Required Insert Count each waits for.
    blocked: BTreeMap<u64, u64>,
    /// An encoder instruction not yet complete.
    pending: Vec<u8>,
    /// Inserts the encoder knows we received (section 2.2.2).
    known_received: u64,
    /// Decoder stream bytes to send.
    out: Vec<u8>,
    scratch_name: Vec<u8>,
    scratch_value: Vec<u8>,
}

impl Decoder {
    /// A decoder that advertised `max_capacity` as
    /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY` and `max_blocked` as
    /// `SETTINGS_QPACK_BLOCKED_STREAMS`.
    #[must_use]
    pub fn new(max_capacity: usize, max_blocked: usize) -> Decoder {
        Decoder {
            table: Table::default(),
            max_capacity,
            max_blocked,
            blocked: BTreeMap::new(),
            pending: Vec::new(),
            known_received: 0,
            out: Vec::new(),
            scratch_name: Vec::new(),
            scratch_value: Vec::new(),
        }
    }

    /// How many entries the encoder has inserted.
    #[must_use]
    pub fn insert_count(&self) -> u64 {
        self.table.inserted()
    }

    /// The dynamic table's size in bytes.
    #[must_use]
    pub fn table_size(&self) -> usize {
        self.table.size()
    }

    /// Bytes from the peer's encoder stream. An instruction split across
    /// calls is kept until it is whole, at most the table capacity plus 64
    /// bytes.
    ///
    /// # Errors
    ///
    /// [`QpackError::EncoderStream`] for a malformed instruction, a capacity
    /// above ours, an entry larger than the table, a reference to an entry
    /// that is gone, or a partial instruction past its bound.
    pub fn on_encoder_stream(&mut self, bytes: &[u8]) -> Result<(), QpackError> {
        let mut buf = core::mem::take(&mut self.pending);
        buf.extend_from_slice(bytes);
        let mut pos = 0;
        while pos < buf.len() {
            let start = pos;
            if let Step::Short = self.instruction(&buf, &mut pos)? {
                pos = start;
                break;
            }
        }
        // Keep only the partial instruction, in place: a peer that sends
        // one byte at a time costs a byte of copying per byte, not the
        // whole partial instruction again.
        buf.drain(..pos);
        if buf.len() > self.max_capacity + 64 {
            return Err(ES);
        }
        self.pending = buf;
        Ok(())
    }

    /// One encoder instruction at `pos`; `Step::Short` when it is cut short.
    fn instruction(&mut self, buf: &[u8], pos: &mut usize) -> Result<Step, QpackError> {
        let first = buf[*pos];
        let limit = self.max_capacity;
        if first & 0x80 != 0 {
            // Insert with Name Reference: 1 T index(6), value.
            let static_ref = first & 0x40 != 0;
            let index = read!(int::decode(buf, pos, 6));
            let mut value = core::mem::take(&mut self.scratch_value);
            let r = int::decode_string(buf, pos, 7, limit, &mut value);
            self.scratch_value = value;
            read!(r);
            let name: Vec<u8> = if static_ref {
                let i = usize::try_from(index).map_err(|_| ES)?;
                STATIC.get(i).ok_or(ES)?.0.to_vec()
            } else {
                let abs = self.table.inserted().checked_sub(index + 1).ok_or(ES)?;
                self.table.get(abs).ok_or(ES)?.0.to_vec()
            };
            let value = core::mem::take(&mut self.scratch_value);
            let ok = self.table.insert(&name, &value);
            self.scratch_value = value;
            if !ok {
                return Err(ES);
            }
        } else if first & 0x40 != 0 {
            // Insert with Literal Name: 01 H len(5) name, value.
            let mut name = core::mem::take(&mut self.scratch_name);
            let mut value = core::mem::take(&mut self.scratch_value);
            let r = int::decode_string(buf, pos, 5, limit, &mut name)
                .and_then(|()| int::decode_string(buf, pos, 7, limit, &mut value));
            let ok = r.is_ok() && self.table.insert(&name, &value);
            self.scratch_name = name;
            self.scratch_value = value;
            read!(r);
            if !ok {
                return Err(ES);
            }
        } else if first & 0x20 != 0 {
            // Set Dynamic Table Capacity: 001 capacity(5).
            let capacity = read!(int::decode(buf, pos, 5));
            let capacity = usize::try_from(capacity).map_err(|_| ES)?;
            if capacity > self.max_capacity {
                return Err(ES);
            }
            self.table.set_capacity(capacity);
        } else {
            // Duplicate: 000 index(5).
            let index = read!(int::decode(buf, pos, 5));
            let abs = self.table.inserted().checked_sub(index + 1).ok_or(ES)?;
            let (n, v) = self.table.get(abs).ok_or(ES)?;
            let (n, v) = (n.to_vec(), v.to_vec());
            if !self.table.insert(&n, &v) {
                return Err(ES);
            }
        }
        Ok(Step::Done)
    }

    /// The Required Insert Count from its encoding (section 4.5.1.1).
    fn required_insert_count(&self, encoded: u64) -> Result<u64, QpackError> {
        if encoded == 0 {
            return Ok(0);
        }
        let max_entries = (self.max_capacity / 32) as u64;
        let full_range = 2 * max_entries;
        if encoded > full_range {
            return Err(DF);
        }
        let max_value = self.table.inserted() + max_entries;
        let max_wrapped = (max_value / full_range) * full_range;
        let mut ric = max_wrapped + encoded - 1;
        if ric > max_value {
            if ric <= full_range {
                return Err(DF);
            }
            ric -= full_range;
        }
        if ric == 0 {
            return Err(DF);
        }
        Ok(ric)
    }

    /// Decodes the field section `block` of `stream` into `fields`
    /// (cleared first).
    ///
    /// # Errors
    ///
    /// - [`QpackError::DecompressionFailed`] for a malformed section, a
    ///   reference past the Required Insert Count or to an evicted entry,
    ///   or one blocked stream more than allowed.
    /// - [`QpackError::TooLarge`] when the fields pass the list's budget
    ///   (the request is refused; the connection can go on).
    pub fn decode(
        &mut self,
        stream: u64,
        block: &[u8],
        fields: &mut FieldList,
    ) -> Result<Decoded, QpackError> {
        fields.clear();
        let mut pos = 0;
        let ric = self.required_insert_count(int::decode(block, &mut pos, 8).map_err(df)?)?;
        let sign = *block.get(pos).ok_or(DF)? & 0x80 != 0;
        let delta = int::decode(block, &mut pos, 7).map_err(df)?;
        let base = if sign {
            ric.checked_sub(delta + 1).ok_or(DF)?
        } else {
            ric.checked_add(delta).ok_or(DF)?
        };
        if ric > self.table.inserted() {
            if !self.blocked.contains_key(&stream) && self.blocked.len() >= self.max_blocked {
                return Err(DF);
            }
            self.blocked.insert(stream, ric);
            return Ok(Decoded::Blocked);
        }
        self.blocked.remove(&stream);
        let limit = fields.budget();
        while pos < block.len() {
            let b = block[pos];
            let (name_from, value_literal, sensitive): (Name, bool, bool);
            if b & 0x80 != 0 {
                // Indexed Field Line: 1 T index(6).
                let static_ref = b & 0x40 != 0;
                let index = int::decode(block, &mut pos, 6).map_err(df)?;
                name_from = if static_ref {
                    Name::Static(index)
                } else {
                    Name::Dynamic(base.checked_sub(index + 1).ok_or(DF)?)
                };
                value_literal = false;
                sensitive = false;
            } else if b & 0x40 != 0 {
                // Literal Field Line with Name Reference: 01 N T index(4).
                sensitive = b & 0x20 != 0;
                let static_ref = b & 0x10 != 0;
                let index = int::decode(block, &mut pos, 4).map_err(df)?;
                name_from = if static_ref {
                    Name::Static(index)
                } else {
                    Name::Dynamic(base.checked_sub(index + 1).ok_or(DF)?)
                };
                value_literal = true;
            } else if b & 0x20 != 0 {
                // Literal Field Line with Literal Name: 001 N H len(3).
                sensitive = b & 0x10 != 0;
                int::decode_string(block, &mut pos, 3, limit, &mut self.scratch_name)
                    .map_err(df)?;
                name_from = Name::Literal;
                value_literal = true;
            } else if b & 0x10 != 0 {
                // Indexed Field Line with Post-Base Index: 0001 index(4).
                let index = int::decode(block, &mut pos, 4).map_err(df)?;
                name_from = Name::Dynamic(base.checked_add(index).ok_or(DF)?);
                value_literal = false;
                sensitive = false;
            } else {
                // Literal Field Line with Post-Base Name Reference:
                // 0000 N index(3).
                sensitive = b & 0x08 != 0;
                let index = int::decode(block, &mut pos, 3).map_err(df)?;
                name_from = Name::Dynamic(base.checked_add(index).ok_or(DF)?);
                value_literal = true;
            }
            if value_literal {
                int::decode_string(block, &mut pos, 7, limit, &mut self.scratch_value)
                    .map_err(df)?;
            }
            let (name, value): (&[u8], &[u8]) = match name_from {
                Name::Static(i) => {
                    let (n, v) = *STATIC.get(usize::try_from(i).map_err(|_| DF)?).ok_or(DF)?;
                    (
                        n,
                        if value_literal {
                            &self.scratch_value
                        } else {
                            v
                        },
                    )
                }
                Name::Dynamic(abs) => {
                    if abs >= ric {
                        return Err(DF);
                    }
                    let (n, v) = self.table.get(abs).ok_or(DF)?;
                    (
                        n,
                        if value_literal {
                            &self.scratch_value
                        } else {
                            v
                        },
                    )
                }
                Name::Literal => (&self.scratch_name, &self.scratch_value),
            };
            let field = Field {
                name,
                value,
                sensitive,
            };
            if !fields.push(field) {
                return Err(QpackError::TooLarge);
            }
        }
        if ric > 0 {
            // Section Acknowledgement: 1 stream(7).
            int::encode(stream, 7, 0x80, &mut self.out);
            self.known_received = self.known_received.max(ric);
        }
        Ok(Decoded::Done)
    }

    /// The blocked streams the table can now serve; decode their sections
    /// again. Each is named once.
    pub fn unblocked(&mut self) -> Vec<u64> {
        let have = self.table.inserted();
        let ready: Vec<u64> = self
            .blocked
            .iter()
            .filter(|(_, ric)| **ric <= have)
            .map(|(s, _)| *s)
            .collect();
        for s in &ready {
            self.blocked.remove(s);
        }
        ready
    }

    /// `stream` was reset or abandoned: its blocked section is dropped, and
    /// the encoder is told (Stream Cancellation, section 4.4.2).
    pub fn cancel(&mut self, stream: u64) {
        self.blocked.remove(&stream);
        if self.max_capacity > 0 {
            int::encode(stream, 6, 0x40, &mut self.out);
        }
    }

    /// Appends the decoder stream's pending instructions to `out`: Section
    /// Acknowledgements and Stream Cancellations, then an Insert Count
    /// Increment for inserts not yet acknowledged.
    pub fn instructions(&mut self, out: &mut Vec<u8>) {
        out.append(&mut self.out);
        let inserted = self.table.inserted();
        if inserted > self.known_received {
            int::encode(inserted - self.known_received, 6, 0x00, out);
            self.known_received = inserted;
        }
    }
}

enum Name {
    Static(u64),
    Dynamic(u64),
    Literal,
}
