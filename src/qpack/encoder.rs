//! A QPACK encoder that uses the static table only: no dynamic table, so nothing for a peer to block on and no encoder-stream
//! state to attack. Fields are Huffman-coded when that is shorter.

use super::QpackError;
use super::fields::Field;
use super::int;
use super::static_table;

const DS: QpackError = QpackError::DecoderStream;

/// Encodes field sections with the static table and literals.
///
/// ```
/// use quic_net::qpack::{Decoder, Encoder, Field, FieldList};
/// let mut e = Encoder::new();
/// let mut block = Vec::new();
/// e.encode(&[Field::new(b":method", b"GET"), Field::new(b":path", b"/x")], &mut block);
/// let mut fields = FieldList::new(1024);
/// Decoder::new(0, 0).decode(0, &block, &mut fields)?;
/// assert_eq!(fields.get(b":path"), Some(&b"/x"[..]));
/// # Ok::<(), quic_net::qpack::QpackError>(())
/// ```
#[derive(Debug)]
pub struct Encoder {
    huffman: bool,
    pending: Vec<u8>,
}

impl Default for Encoder {
    fn default() -> Encoder {
        Encoder::new()
    }
}

impl Encoder {
    /// An encoder that Huffman-codes strings when that is shorter.
    #[must_use]
    pub fn new() -> Encoder {
        Encoder {
            huffman: true,
            pending: Vec::new(),
        }
    }

    /// Whether to Huffman-code strings (when shorter); on by default.
    #[must_use]
    pub fn huffman(mut self, on: bool) -> Encoder {
        self.huffman = on;
        self
    }

    /// Appends the encoded field section for `fields` to `block`. The
    /// Required Insert Count and Base are 0: no dynamic table is used.
    pub fn encode(&mut self, fields: &[Field<'_>], block: &mut Vec<u8>) {
        block.extend_from_slice(&[0, 0]);
        for f in fields {
            let exact = if f.sensitive {
                None
            } else {
                static_table::find(f.name, f.value)
            };
            if let Some(i) = exact {
                // Indexed Field Line, static: 11 index(6).
                int::encode(i as u64, 6, 0xc0, block);
            } else if let Some(i) = static_table::find_name(f.name) {
                // Literal with Name Reference, static: 01 N 1 index(4).
                let n = if f.sensitive { 0x20 } else { 0 };
                int::encode(i as u64, 4, 0x40 | n | 0x10, block);
                int::encode_string(f.value, 7, 0, self.huffman, block);
            } else {
                // Literal with Literal Name: 001 N H len(3).
                let n = if f.sensitive { 0x10 } else { 0 };
                int::encode_string(f.name, 3, 0x20 | n, self.huffman, block);
                int::encode_string(f.value, 7, 0, self.huffman, block);
            }
        }
    }

    /// Bytes from the peer's decoder stream. With no dynamic table, a
    /// Section Acknowledgement or an Insert Count Increment cannot be
    /// right; Stream Cancellations are accepted.
    ///
    /// # Errors
    ///
    /// [`QpackError::DecoderStream`] for either of those, or a malformed
    /// instruction.
    pub fn on_decoder_stream(&mut self, bytes: &[u8]) -> Result<(), QpackError> {
        let mut buf = core::mem::take(&mut self.pending);
        buf.extend_from_slice(bytes);
        let mut pos = 0;
        while pos < buf.len() {
            let start = pos;
            let b = buf[pos];
            let (n, kind) = if b & 0x80 != 0 {
                (7, 0)
            } else if b & 0x40 != 0 {
                (6, 1)
            } else {
                (6, 2)
            };
            match int::decode(&buf, &mut pos, n) {
                Ok(_) if kind == 1 => {}
                Ok(_) => return Err(DS),
                Err(int::Wire::Short) => {
                    pos = start;
                    break;
                }
                Err(_) => return Err(DS),
            }
        }
        // Keep only the partial instruction, in place: a peer that sends
        // one byte at a time costs a byte of copying per byte, not the
        // whole partial instruction again.
        buf.drain(..pos);
        if buf.len() > 16 {
            return Err(DS);
        }
        self.pending = buf;
        Ok(())
    }
}
