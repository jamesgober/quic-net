//! QPACK. Three oracles on one input:
//!
//! - The decoder takes arbitrary encoder-stream bytes and field sections,
//!   in any order and split anywhere: no panic, the table never passes the
//!   capacity we advertised, and a decoded section never passes its
//!   budget.
//! - Fields built from the input, encoded by the static encoder (with and
//!   without Huffman), decode to exactly what was encoded.
//! - The encoder takes arbitrary decoder-stream bytes without a panic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use quic_net::qpack::{Decoded, Decoder, Encoder, Field, FieldList};

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((b, rest)) => {
                self.0 = rest;
                *b
            }
            None => 0,
        }
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
}

fn decoder(input: &mut Input<'_>) {
    let capacity = usize::from(input.byte()) * 8;
    let max_blocked = usize::from(input.byte() % 8);
    let budget = usize::from(input.byte()) * 16;
    let mut d = Decoder::new(capacity, max_blocked);
    let mut fields = FieldList::new(budget);
    let mut out = Vec::new();
    for _ in 0..32 {
        if input.0.is_empty() {
            break;
        }
        let op = input.byte();
        let len = usize::from(input.byte());
        let bytes = input.take(len);
        match op % 4 {
            0 | 1 => {
                if d.on_encoder_stream(bytes).is_err() {
                    return;
                }
                assert!(d.table_size() <= capacity);
            }
            2 => {
                let stream = u64::from(op >> 2) * 4;
                let _ = d.decode(stream, bytes, &mut fields);
                assert!(fields.size() <= budget);
            }
            _ => {
                for stream in d.unblocked() {
                    assert_eq!(stream % 4, 0);
                }
                if op & 0x10 != 0 {
                    d.cancel(u64::from(op >> 5) * 4);
                }
                d.instructions(&mut out);
            }
        }
    }
    d.instructions(&mut out);
}

fn round_trip(input: &mut Input<'_>) {
    let mut storage: Vec<(&[u8], &[u8], bool)> = Vec::new();
    for _ in 0..16 {
        if input.0.is_empty() {
            break;
        }
        let flags = input.byte();
        let n = usize::from(input.byte() % 24);
        let name = input.take(n);
        let v = usize::from(input.byte() % 48);
        let value = input.take(v);
        storage.push((name, value, flags & 1 != 0));
    }
    let fields: Vec<Field<'_>> = storage
        .iter()
        .map(|&(n, v, s)| {
            if s {
                Field::sensitive(n, v)
            } else {
                Field::new(n, v)
            }
        })
        .collect();
    for huffman in [true, false] {
        let mut block = Vec::new();
        Encoder::new().huffman(huffman).encode(&fields, &mut block);
        let mut list = FieldList::new(usize::MAX);
        assert_eq!(
            Decoder::new(0, 0).decode(0, &block, &mut list),
            Ok(Decoded::Done)
        );
        assert!(list.iter().eq(fields.iter().copied()));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    let mut input = Input(rest);
    match which % 3 {
        0 => decoder(&mut input),
        1 => round_trip(&mut input),
        _ => {
            let mut e = Encoder::new();
            for chunk in rest.chunks(7) {
                if e.on_decoder_stream(chunk).is_err() {
                    break;
                }
            }
        }
    }
});
