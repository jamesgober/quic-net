//! QPACK against RFC 9204 appendix B, byte for byte, and its limits.

#![cfg(feature = "qpack")]

use quic_net::qpack::{Decoded, Decoder, Encoder, Field, FieldList, QpackError};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn pairs(list: &FieldList) -> Vec<(Vec<u8>, Vec<u8>)> {
    list.iter()
        .map(|f| (f.name.to_vec(), f.value.to_vec()))
        .collect()
}

fn instructions(d: &mut Decoder) -> Vec<u8> {
    let mut out = Vec::new();
    d.instructions(&mut out);
    out
}

#[test]
fn test_rfc_9204_appendix_b() {
    let mut d = Decoder::new(220, 16);
    let mut fields = FieldList::new(16 * 1024);

    // B.1: a literal with a static name reference.
    let block = hex("0000 510b 2f69 6e64 6578 2e68 746d 6c");
    assert_eq!(d.decode(0, &block, &mut fields), Ok(Decoded::Done));
    assert_eq!(
        pairs(&fields),
        [(b":path".to_vec(), b"/index.html".to_vec())]
    );
    assert!(instructions(&mut d).is_empty());

    // B.2: capacity, two inserts, a section that references both.
    d.on_encoder_stream(&hex(
        "3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d c10c 2f73 616d 706c 652f 7061 7468",
    ))
    .unwrap();
    assert_eq!(d.insert_count(), 2);
    assert_eq!(d.table_size(), 106);
    assert_eq!(
        d.decode(4, &hex("0381 10 11"), &mut fields),
        Ok(Decoded::Done)
    );
    assert_eq!(
        pairs(&fields),
        [
            (b":authority".to_vec(), b"www.example.com".to_vec()),
            (b":path".to_vec(), b"/sample/path".to_vec()),
        ]
    );
    assert_eq!(instructions(&mut d), hex("84"));

    // B.3: a speculative insert with a literal name.
    d.on_encoder_stream(&hex(
        "4a63 7573 746f 6d2d 6b65 790c 6375 7374 6f6d 2d76 616c 7565",
    ))
    .unwrap();
    assert_eq!(d.table_size(), 160);
    assert_eq!(instructions(&mut d), hex("01"));

    // B.4: the section arrives before the Duplicate it needs, so it blocks,
    // and the stream is cancelled.
    let block8 = hex("0500 80 c1 81");
    assert_eq!(d.decode(8, &block8, &mut fields), Ok(Decoded::Blocked));
    d.cancel(8);
    assert_eq!(instructions(&mut d), hex("48"));
    d.on_encoder_stream(&hex("02")).unwrap();
    assert_eq!(d.table_size(), 217);
    assert!(
        d.unblocked().is_empty(),
        "a cancelled stream stays cancelled"
    );
    // Decoded now, it reads as the RFC lays it out.
    assert_eq!(d.decode(8, &block8, &mut fields), Ok(Decoded::Done));
    assert_eq!(
        pairs(&fields),
        [
            (b":authority".to_vec(), b"www.example.com".to_vec()),
            (b":path".to_vec(), b"/".to_vec()),
            (b"custom-key".to_vec(), b"custom-value".to_vec()),
        ]
    );
    // Its acknowledgement covers insert 4, so no Increment follows.
    assert_eq!(instructions(&mut d), hex("88"));

    // B.5: an insert with a dynamic name reference evicts the oldest entry.
    d.on_encoder_stream(&hex("810d 6375 7374 6f6d 2d76 616c 7565 32"))
        .unwrap();
    assert_eq!(d.insert_count(), 5);
    assert_eq!(d.table_size(), 215);
    // Absolute index 0 is gone: Required Insert Count 1, Base 1, index 0.
    assert_eq!(
        d.decode(12, &hex("0200 80"), &mut fields),
        Err(QpackError::DecompressionFailed)
    );
    // Absolute index 4 is the new entry: RIC 5, Base 5, relative 0.
    assert_eq!(
        d.decode(12, &hex("0600 80"), &mut fields),
        Ok(Decoded::Done)
    );
    assert_eq!(
        pairs(&fields),
        [(b"custom-key".to_vec(), b"custom-value2".to_vec())]
    );
}

#[test]
fn test_blocked_streams_resume_and_are_limited() {
    let mut d = Decoder::new(220, 2);
    let mut fields = FieldList::new(1024);
    // Two sections wait for the first insert.
    let block = hex("0200 80"); // RIC 1, Base 1, dynamic relative 0
    assert_eq!(d.decode(0, &block, &mut fields), Ok(Decoded::Blocked));
    assert_eq!(d.decode(4, &block, &mut fields), Ok(Decoded::Blocked));
    // Asking again for a blocked stream does not count it twice.
    assert_eq!(d.decode(4, &block, &mut fields), Ok(Decoded::Blocked));
    // A third is one more than we allowed.
    assert_eq!(
        d.decode(8, &block, &mut fields),
        Err(QpackError::DecompressionFailed)
    );
    d.on_encoder_stream(&hex("3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d"))
        .unwrap();
    assert_eq!(d.unblocked(), [0, 4]);
    assert!(d.unblocked().is_empty());
    for s in [0, 4] {
        assert_eq!(d.decode(s, &block, &mut fields), Ok(Decoded::Done));
        assert_eq!(fields.get(b":authority"), Some(&b"www.example.com"[..]));
    }
    assert_eq!(instructions(&mut d), hex("80 84"));
}

#[test]
fn test_encoder_stream_split_anywhere() {
    let stream = hex(
        "3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d c10c 2f73 616d 706c 652f 7061 7468 \
         4a63 7573 746f 6d2d 6b65 790c 6375 7374 6f6d 2d76 616c 7565 02",
    );
    for split in 0..=stream.len() {
        let mut d = Decoder::new(220, 0);
        d.on_encoder_stream(&stream[..split]).unwrap();
        d.on_encoder_stream(&stream[split..]).unwrap();
        assert_eq!(d.insert_count(), 4, "split at {split}");
        assert_eq!(d.table_size(), 217);
    }
    // Byte by byte, too.
    let mut d = Decoder::new(220, 0);
    for b in &stream {
        d.on_encoder_stream(&[*b]).unwrap();
    }
    assert_eq!(d.insert_count(), 4);
}

#[test]
fn test_encoder_stream_errors() {
    let es = Err(QpackError::EncoderStream);
    // A capacity above the one we advertised.
    assert_eq!(Decoder::new(100, 0).on_encoder_stream(&hex("3fbd01")), es);
    // An insert into a table of capacity 0.
    assert_eq!(Decoder::new(100, 0).on_encoder_stream(&hex("c0 01 61")), es);
    // An entry larger than the table.
    let mut d = Decoder::new(40, 0);
    d.on_encoder_stream(&hex("3f09")).unwrap(); // capacity 40
    assert_eq!(d.on_encoder_stream(&hex("c0 0a 61616161616161616161")), es);
    // Static index 99 does not exist.
    let mut d = Decoder::new(220, 0);
    d.on_encoder_stream(&hex("3fbd01")).unwrap();
    assert_eq!(d.on_encoder_stream(&hex("ff24 00")), es);
    // A dynamic reference and a Duplicate of entries that are not there.
    assert_eq!(d.on_encoder_stream(&hex("80 00")), es);
    let mut d = Decoder::new(220, 0);
    d.on_encoder_stream(&hex("3fbd01")).unwrap();
    assert_eq!(d.on_encoder_stream(&hex("00")), es);
    // An integer past 2^62 - 1.
    let mut d = Decoder::new(220, 0);
    assert_eq!(d.on_encoder_stream(&hex("3f ffffffffffffffffff 01")), es);
    // A partial instruction longer than any insertion could be.
    let mut d = Decoder::new(100, 0);
    d.on_encoder_stream(&hex("3f45")).unwrap(); // capacity 100
    let mut long = hex("c07f ff00"); // value length 255 + 127, cut short
    long.extend_from_slice(&[b'a'; 200]);
    assert_eq!(d.on_encoder_stream(&long), es);
    // Bad Huffman in a value.
    let mut d = Decoder::new(220, 0);
    d.on_encoder_stream(&hex("3fbd01")).unwrap();
    assert_eq!(d.on_encoder_stream(&hex("c0 81 00")), es);
}

#[test]
fn test_field_section_errors() {
    let df = Err(QpackError::DecompressionFailed);
    let mut fields = FieldList::new(1024);
    // With no dynamic table, any Required Insert Count but 0 is wrong.
    assert_eq!(Decoder::new(0, 16).decode(0, &hex("0100"), &mut fields), df);
    let mut d = Decoder::new(220, 16);
    // Encoded RIC past 2 * MaxEntries (MaxEntries is 6 here).
    assert_eq!(d.decode(0, &hex("0d00"), &mut fields), df);
    // A Base below zero: RIC 1, sign, delta 1.
    assert_eq!(d.decode(0, &hex("0281"), &mut fields), df);
    // Static index 99.
    assert_eq!(d.decode(0, &hex("0000 ff24"), &mut fields), df);
    // A dynamic reference in a section that declared no inserts.
    assert_eq!(d.decode(0, &hex("0000 80"), &mut fields), df);
    // Truncated prefix and truncated literal.
    assert_eq!(d.decode(0, &hex("00"), &mut fields), df);
    assert_eq!(d.decode(0, &hex("0000 510b 2f69"), &mut fields), df);
    // After two inserts: a post-base index at the Required Insert Count.
    d.on_encoder_stream(&hex(
        "3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d c10c 2f73 616d 706c 652f 7061 7468",
    ))
    .unwrap();
    assert_eq!(d.decode(0, &hex("0381 12"), &mut fields), df);
    // RIC 2 with Base 2: relative index 2 is below the table.
    assert_eq!(d.decode(0, &hex("0300 82"), &mut fields), df);
    // A RIC larger than any entry referenced is fine.
    assert_eq!(d.decode(0, &hex("0300 81"), &mut fields), Ok(Decoded::Done));
    assert_eq!(
        pairs(&fields),
        [(b":authority".to_vec(), b"www.example.com".to_vec())]
    );
}

#[test]
fn test_budget_is_checked_before_copying() {
    let mut d = Decoder::new(4096, 16);
    // An entry of about 2 KiB.
    let mut ins = hex("3f e11f c0 7f d10e"); // capacity 4096, insert a 2000-byte value
    ins.extend_from_slice(&[b'v'; 2000]);
    d.on_encoder_stream(&ins).unwrap();
    assert_eq!(d.insert_count(), 1);
    // A 12-byte section that references it ten times: 20,420 bytes decoded.
    let mut fields = FieldList::new(32 * 1024);
    let block = hex("0200 80808080808080808080");
    assert_eq!(d.decode(0, &block, &mut fields), Ok(Decoded::Done));
    assert_eq!(fields.len(), 10);
    let mut small = FieldList::new(5000);
    assert_eq!(d.decode(0, &block, &mut small), Err(QpackError::TooLarge));
    assert!(small.size() <= 5000);
    // A literal longer than the whole budget is refused before it is read.
    let mut block = hex("0000 51 7f ff0f"); // :path, a 2,174-byte value
    block.extend_from_slice(&[b'x'; 64]);
    assert_eq!(
        Decoder::new(0, 0).decode(0, &block, &mut FieldList::new(1024)),
        Err(QpackError::TooLarge)
    );
}

#[test]
fn test_round_trip_and_sensitive_fields() {
    let fields = [
        Field::new(b":method", b"GET"),
        Field::new(b":scheme", b"https"),
        Field::new(b":authority", b"example.com"),
        Field::new(b":path", b"/a/b?c=d"),
        Field::new(b"accept", b"*/*"),
        Field::new(b"user-agent", b"quic-net test"),
        Field::new(b"x-custom", b""),
        Field::new(b"x-binary", &[0, 1, 2, 0xff, 0x80]),
        Field::sensitive(b"authorization", b"Bearer abc"),
        Field::sensitive(b"x-secret", b"s"),
        Field::sensitive(b":path", b"/"),
    ];
    for huffman in [true, false] {
        let mut block = Vec::new();
        Encoder::new().huffman(huffman).encode(&fields, &mut block);
        let mut list = FieldList::new(16 * 1024);
        let mut d = Decoder::new(0, 0);
        assert_eq!(d.decode(0, &block, &mut list), Ok(Decoded::Done));
        assert_eq!(list.iter().collect::<Vec<_>>(), fields);
        assert!(instructions(&mut d).is_empty());
    }
    // An exact static match is one byte; a sensitive one never is.
    let mut block = Vec::new();
    Encoder::new().encode(&[Field::new(b":path", b"/")], &mut block);
    assert_eq!(block, hex("0000 c1"));
    block.clear();
    Encoder::new().encode(&[Field::sensitive(b":path", b"/")], &mut block);
    assert_eq!(block, hex("0000 71 01 2f"));
}

#[test]
fn test_encoder_takes_only_cancellations() {
    let mut e = Encoder::new();
    assert_eq!(e.on_decoder_stream(&hex("48 7f")), Ok(()));
    assert_eq!(
        e.on_decoder_stream(&hex("05")),
        Ok(()),
        "finishes 0x7f 0x05"
    );
    assert_eq!(
        e.on_decoder_stream(&hex("84")),
        Err(QpackError::DecoderStream)
    );
    let mut e = Encoder::new();
    assert_eq!(
        e.on_decoder_stream(&hex("01")),
        Err(QpackError::DecoderStream)
    );
    let mut e = Encoder::new();
    assert_eq!(
        e.on_decoder_stream(&hex("7f ffffffffffffffffff 01")),
        Err(QpackError::DecoderStream)
    );
}

#[test]
fn test_error_codes() {
    assert_eq!(QpackError::DecompressionFailed.code(), Some(0x200));
    assert_eq!(QpackError::EncoderStream.code(), Some(0x201));
    assert_eq!(QpackError::DecoderStream.code(), Some(0x202));
    assert_eq!(QpackError::TooLarge.code(), None);
}
