//! QPACK (RFC 9204): field compression for HTTP/3, sans-IO.
//!
//! The module sees bytes and stream numbers, never streams, so the HTTP/3
//! engine feeds it what arrives on the encoder and decoder streams and
//! sends what it writes.
//!
//! - [`Decoder`] takes the peer's encoder stream into a dynamic table of at
//!   most the capacity we advertised, decodes field sections into a
//!   [`FieldList`] within its size budget, reports sections that must wait
//!   for inserts ([`Decoded::Blocked`]), and writes the decoder stream's
//!   acknowledgements.
//! - [`Encoder`] uses the static table and literals only: no dynamic table,
//!   so nothing for a peer to block on and no encoder-stream state to
//!   attack.
//!
//! A decoded field keeps the never-indexed bit as [`Field::sensitive`].
//!
//! ```
//! use quic_net::qpack::{Decoded, Decoder, Encoder, Field, FieldList};
//!
//! let mut block = Vec::new();
//! Encoder::new().encode(
//!     &[
//!         Field::new(b":method", b"GET"),
//!         Field::new(b":path", b"/index.html"),
//!         Field::sensitive(b"authorization", b"secret"),
//!     ],
//!     &mut block,
//! );
//! let mut fields = FieldList::new(16 * 1024);
//! assert_eq!(Decoder::new(4096, 16).decode(0, &block, &mut fields)?, Decoded::Done);
//! assert_eq!(fields.get(b":path"), Some(&b"/index.html"[..]));
//! assert!(fields.iter().nth(2).is_some_and(|f| f.sensitive));
//! # Ok::<(), quic_net::qpack::QpackError>(())
//! ```

mod decoder;
mod encoder;
mod fields;
mod int;
mod static_table;
mod table;

pub use decoder::{Decoded, Decoder};
pub use encoder::Encoder;
pub use fields::{Field, FieldList};

/// Why QPACK refused its input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QpackError {
    /// A field section cannot be decoded (`QPACK_DECOMPRESSION_FAILED`).
    DecompressionFailed,
    /// The peer's encoder stream is malformed or breaks a limit
    /// (`QPACK_ENCODER_STREAM_ERROR`).
    EncoderStream,
    /// The peer's decoder stream is malformed or acknowledges what was
    /// never sent (`QPACK_DECODER_STREAM_ERROR`).
    DecoderStream,
    /// A field section passes the field list's budget. The request is
    /// refused (HTTP 431, or a stream error); the connection can go on.
    TooLarge,
}

impl QpackError {
    /// The HTTP/3 connection error code to close with (RFC 9204 section
    /// 6), or `None` for [`QpackError::TooLarge`], which is not one.
    #[must_use]
    pub const fn code(self) -> Option<u64> {
        match self {
            QpackError::DecompressionFailed => Some(0x200),
            QpackError::EncoderStream => Some(0x201),
            QpackError::DecoderStream => Some(0x202),
            QpackError::TooLarge => None,
        }
    }
}

impl core::fmt::Display for QpackError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            QpackError::DecompressionFailed => "QPACK field section cannot be decoded",
            QpackError::EncoderStream => "QPACK encoder stream error",
            QpackError::DecoderStream => "QPACK decoder stream error",
            QpackError::TooLarge => "QPACK field section is larger than allowed",
        })
    }
}

impl std::error::Error for QpackError {}
