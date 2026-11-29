//! Prefixed integers (RFC 7541 section 5.1, which RFC 9204 section 4.1.1
//! uses) and string literals (RFC 9204 section 4.1.2).

/// The largest integer QPACK carries: QUIC's largest (2^62 - 1).
const MAX: u64 = (1 << 62) - 1;

/// Why a wire value could not be read. Each caller maps it to its own
/// error: on a stream, `Short` means "wait for more bytes".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wire {
    /// The input ends inside it.
    Short,
    /// Malformed: an integer past 2^62 - 1, or bad Huffman.
    Bad,
    /// A string longer than the limit.
    TooLarge,
}

/// Reads an integer with an `n`-bit prefix (1 to 8) from `input` at `pos`;
/// the bits above the prefix in the first byte are the caller's.
pub(crate) fn decode(input: &[u8], pos: &mut usize, n: u8) -> Result<u64, Wire> {
    let first = *input.get(*pos).ok_or(Wire::Short)?;
    *pos += 1;
    let mask = ((1u16 << n) - 1) as u8;
    let mut value = u64::from(first & mask);
    if value < u64::from(mask) {
        return Ok(value);
    }
    let mut shift = 0u32;
    loop {
        let b = *input.get(*pos).ok_or(Wire::Short)?;
        *pos += 1;
        // Nine continuation bytes carry 63 bits; a tenth is refused.
        if shift > 56 {
            return Err(Wire::Bad);
        }
        value = value
            .checked_add(u64::from(b & 0x7f) << shift)
            .ok_or(Wire::Bad)?;
        shift += 7;
        if b & 0x80 == 0 {
            break;
        }
    }
    if value > MAX {
        return Err(Wire::Bad);
    }
    Ok(value)
}

/// Writes `value` with an `n`-bit prefix, `flags` filling the bits above it.
pub(crate) fn encode(value: u64, n: u8, flags: u8, out: &mut Vec<u8>) {
    let mask = ((1u16 << n) - 1) as u64;
    if value < mask {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | mask as u8);
    let mut v = value - mask;
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Reads a string literal whose length has an `n`-bit prefix and whose
/// Huffman flag is the bit just above it, into `out`. A string longer than
/// `limit` bytes, encoded or decoded, is refused before it is copied.
pub(crate) fn decode_string(
    input: &[u8],
    pos: &mut usize,
    n: u8,
    limit: usize,
    out: &mut Vec<u8>,
) -> Result<(), Wire> {
    let first = *input.get(*pos).ok_or(Wire::Short)?;
    let huffman = first & (1 << n) != 0;
    let len = decode(input, pos, n)?;
    let len = usize::try_from(len).map_err(|_| Wire::Bad)?;
    if len > limit {
        return Err(Wire::TooLarge);
    }
    let end = pos.checked_add(len).ok_or(Wire::Bad)?;
    let bytes = input.get(*pos..end).ok_or(Wire::Short)?;
    *pos = end;
    out.clear();
    if huffman {
        h2_net::hpack::huffman::decode(bytes, out).map_err(|_| Wire::Bad)?;
        if out.len() > limit {
            return Err(Wire::TooLarge);
        }
    } else {
        out.extend_from_slice(bytes);
    }
    Ok(())
}

/// Writes a string literal with an `n`-bit length prefix and `flags` above
/// the Huffman bit, Huffman-coded when that is shorter and `huffman` allows.
pub(crate) fn encode_string(value: &[u8], n: u8, flags: u8, huffman: bool, out: &mut Vec<u8>) {
    let coded = h2_net::hpack::huffman::encoded_len(value);
    if huffman && coded < value.len() {
        encode(coded as u64, n, flags | (1 << n), out);
        h2_net::hpack::huffman::encode(value, out);
    } else {
        encode(value.len() as u64, n, flags, out);
        out.extend_from_slice(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc_7541_examples() {
        // C.1.1: 10 with a 5-bit prefix; C.1.2: 1337; C.1.3: 42 with 8 bits.
        for (v, n, wire) in [
            (10, 5, &[0x0a][..]),
            (1337, 5, &[0x1f, 0x9a, 0x0a]),
            (42, 8, &[0x2a]),
        ] {
            let mut out = Vec::new();
            encode(v, n, 0, &mut out);
            assert_eq!(out, wire);
            let mut pos = 0;
            assert_eq!(decode(wire, &mut pos, n), Ok(v));
            assert_eq!(pos, wire.len());
        }
    }

    #[test]
    fn test_bounds() {
        for n in 1..=8u8 {
            for v in [0, 1, 126, 127, 128, 255, 16_383, 1 << 40, MAX] {
                let mut out = Vec::new();
                encode(v, n, 0, &mut out);
                let mut pos = 0;
                assert_eq!(decode(&out, &mut pos, n), Ok(v), "{v} {n}");
            }
        }
        let mut out = Vec::new();
        encode(MAX + 1, 8, 0, &mut out);
        assert_eq!(decode(&out, &mut 0, 8), Err(Wire::Bad));
        assert_eq!(decode(&[0xff; 12], &mut 0, 8), Err(Wire::Bad));
        assert_eq!(decode(&[0xff, 0x80], &mut 0, 8), Err(Wire::Short));
        assert_eq!(decode(&[], &mut 0, 8), Err(Wire::Short));
    }

    #[test]
    fn test_strings() {
        for (s, huffman) in [
            (&b"www.example.com"[..], true),
            (b"x", true),
            (b"/index.html", false),
        ] {
            let mut out = Vec::new();
            encode_string(s, 7, 0, huffman, &mut out);
            let mut pos = 0;
            let mut back = Vec::new();
            decode_string(&out, &mut pos, 7, 100, &mut back).unwrap();
            assert_eq!(back, s);
            assert_eq!(pos, out.len());
        }
        let mut out = Vec::new();
        encode_string(&[b'a'; 50], 7, 0, false, &mut out);
        assert_eq!(
            decode_string(&out, &mut 0, 7, 49, &mut Vec::new()),
            Err(Wire::TooLarge)
        );
        assert_eq!(
            decode_string(&out[..20], &mut 0, 7, 100, &mut Vec::new()),
            Err(Wire::Short)
        );
    }
}
