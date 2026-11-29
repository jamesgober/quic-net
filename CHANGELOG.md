<h1 align="center">
    <img width="90px" height="auto" src="https://raw.githubusercontent.com/jamesgober/jamesgober/main/media/icons/hexagon-3.svg" alt="Triple Hexagon">
    <br><b>CHANGELOG</b>
</h1>
<p>
  All notable changes to <code>quic-net</code> will be documented in this file. The format is based on <a href="https://keepachangelog.com/en/1.1.0/">Keep a Changelog</a>,
  and this project adheres to <a href="https://semver.org/spec/v2.0.0.html/">Semantic Versioning</a>.
</p>

---

## [Unreleased]

---

## [0.9.0] - 2026-11-29

Key updates.

### Added

- Key updates started by this endpoint (RFC 9001 section 6): on its own
  at three quarters of the AEAD's confidentiality limit, after
  `Config::key_update_interval` packets when that is set, or on demand
  with `Connection::update_keys(now)`. An update starts only once the
  handshake is confirmed, the peer acknowledged a packet under the
  current keys, and the previous keys are gone; `update_keys` returns
  `false` otherwise.
- The previous phase's key is kept for three probe timeouts, so a packet
  reordered across an update still opens (section 6.5); the next phase's
  keys are derived ahead, so trying them takes the same time whether or
  not they were needed before (section 6.3).
- `Connection::key_updates()`.
- `Config::keep_alive`: a PING when nothing ack-eliciting was sent for
  that long, so the peer's idle timer and a NAT mapping stay alive.
- `write_stateless_reset(token, received, fill, out)` and
  `MAX_STATELESS_RESET`: a stateless reset for a datagram this endpoint
  has no connection for, always shorter than that datagram (so two
  endpoints cannot reset each other in a loop) and 21 to 64 bytes long.
- Tests: updates on demand from both sides and their refusals, 1.5 MB
  echoed through 15 to 43 updates with and without loss, a packet from
  the previous phase delivered after an update, stateless resets of 21
  and 64 bytes, and keep-alive across four idle timeouts.
- A simulated network (`tests/support/sim.rs`): many connections at once
  over paths with delay, jitter, loss, duplication, and a bottleneck
  queue, request and response streams with every byte checked, key
  updates, and NAT rebinding, on a virtual clock. Two short runs are
  tests (`tests/soak.rs`); `examples/soak.rs` runs it for as long as
  asked and reports resident memory on Linux.
- `benches/connection.rs`: a full handshake and a bulk transfer, both
  sides in one thread.

### Fixed

- The AEAD confidentiality limit was counted but not enforced, and this
  endpoint never updated its keys, so an AES-GCM connection would have
  gone on sealing past 2^23 packets (about 10 GB of full-size packets)
  under one key. It now updates before the limit, and stops sending if
  it reaches the limit with no update possible.
- A stateless reset too short for a header protection sample (21 bytes
  against an 8-byte connection ID) was not recognised; it is now checked
  when header protection cannot be removed.
- A STREAM, RESET_STREAM, or STOP_SENDING frame for a stream already
  finished and forgotten closed the connection with
  `STREAM_STATE_ERROR`. A late retransmission or a duplicate does exactly
  that, so any path that reorders or duplicates packets could end a
  connection. Such frames are now ignored, as RFC 9000 asks.
- After the client's address changed while the congestion window was
  full, the path challenge waited behind the window, and its resend
  timer stayed in the past, so a driver calling `poll_timeout` and
  `handle_timeout` would spin. A path challenge now goes regardless of
  the window, at most one per probe timeout, and its timer is reported
  only while it is not already waiting to go.
- On a path not yet validated, once the amplification limit left no room
  for a packet, an ACK or probe that came due could not be sent and its
  time stayed in the past, so a driver would spin until the client sent
  again. `poll_timeout` no longer reports timers that only lead to
  sending while the limit blocks every packet (RFC 9002 section
  6.2.2.1).

### Changed

- 0-RTT, the server's preferred address, the stream calls for the HTTP/3
  engine, and a QPACK encoder with the dynamic table move to 0.10.

---

## [0.8.0] - 2026-11-29

QPACK.

### Added

- `qpack` (feature `qpack`): QPACK (RFC 9204), HTTP/3's field
  compression, sans-IO. It sees bytes and stream numbers, never streams.
- `qpack::Decoder`: the peer's encoder stream into a dynamic table of at
  most the capacity we advertised (capacity, inserts with a static,
  dynamic, or literal name, duplicates), split anywhere; field sections
  decoded into a `FieldList` within its budget, every representation
  including post-base indexes; sections that wait for inserts reported as
  `Decoded::Blocked`, at most the number of blocked streams we allowed,
  with `unblocked()` naming the streams to retry; `cancel(stream)`; and
  the decoder stream's Section Acknowledgements, Stream Cancellations, and
  Insert Count Increments from `instructions(&mut out)`.
- `qpack::Encoder`: the static table and literals only, Huffman-coded
  when shorter; a sensitive field is always a never-indexed literal.
- `qpack::Field` (with the never-indexed bit as `sensitive`),
  `qpack::FieldList` (one buffer, a budget checked before each field is
  copied), and `qpack::QpackError` with `code()` for the HTTP/3 error to
  close with.
- Tests: RFC 9204 appendix B, byte for byte, including the decoder
  stream's output; encoder-stream input split at every byte; blocked
  streams and their limit; the error cases of each representation; the
  budget against a small section that references a large entry many
  times; round trips with and without Huffman. A `qpack` fuzz target.

### Changed

- Key updates started by this endpoint, 0-RTT, the server's preferred
  address, and the stream calls for the HTTP/3 engine move to 0.9.

---

## [0.7.0] - 2026-11-25

Migration.

### Added

- Paths (RFC 9000 sections 8 and 9): the connection knows the peer's
  address. A server follows a client whose non-probing packet with the
  largest packet number comes from a new address, sends there within
  three times what it receives until the address answers a
  `PATH_CHALLENGE`, and returns to the previous path if it never does. A
  new IP address resets the congestion state; a port change alone (NAT
  rebinding) keeps it. A `PATH_CHALLENGE` from another address is answered
  there, in a datagram of its own.
- Connection IDs issued to the peer, up to its limit (at most 4 active),
  and replaced when it retires one; `Event::LocalCidIssued` and
  `Event::LocalCidRetired` for routing.
- `Connection::migrate` and `MigrateError`: a client that changed its
  socket moves to a fresh connection ID of the server's and proves the new
  path.
- `Event::PathChanged`.
- Tests: NAT rebinding during a transfer, a client's migration to a new
  network, a packet replayed from another address moving nothing, a brief
  rebinding that returns, the server issuing IDs; the `connection` fuzz
  target delivers datagrams from another address too.

### Changed

- `handle_datagram` takes the sender's address; `poll_transmit` returns
  the address to send to (`Option<SocketAddr>`); `Connection::client` takes
  the server's address and `Connection::server` the client's.

### Fixed

- A path challenge's resend timer stayed set after the challenge was
  answered, so `poll_timeout` kept reporting a time already past.

## [0.6.0] - 2026-11-25

Congestion control.

### Added

- NewReno congestion control (RFC 9002 section 7): slow start, one halving
  per recovery period, congestion avoidance, the minimum window, and
  persistent congestion. Bytes in flight are counted across every packet
  number space; ACK-only packets are never held back, and probes and
  closes may pass the window.
- Pacing at 1.25 times the window per round trip, with bursts of up to ten
  datagrams (RFC 9002 section 7.7); `Config::pacing`, on by default.
- `Connection::congestion_window`, `bytes_in_flight`, `congestion_state`,
  and `CongestionState`.
- A test sending 400 KB through a bottleneck that drops what its queue
  cannot hold: the window bounds what is in flight, shrinks on loss, and
  every byte arrives.

### Changed

- The README no longer calls quic-net planned for later.

## [0.5.0] - 2026-11-25

A working connection: the handshake through tls-net, and streams over it.

### Added

- `Connection` (feature `tls`, on by default): a client or server QUIC
  connection, sans-IO. The handshake runs through tls-net 0.11's QUIC
  interface; Initial, Handshake, and 1-RTT packet number spaces; ACKs;
  loss detection by packet and time thresholds and the probe timeout
  (RFC 9002); Retry and version negotiation on the client; the
  amplification limit on the server; key discarding; the peer's key
  updates; streams with flow control; `CONNECTION_CLOSE` and the idle
  timeout. `Config`, `Event`, `Close`, `ConnectError`, `StreamError`.
- `TlsRetry`: the Retry integrity tag through tls-net.
- Tests: a handshake, a 100 KB stream echo, the echo over channels losing
  every third, fifth, or seventh datagram, a resumed TLS session, Retry
  with address validation tokens, closing, and the amplification limit;
  a `connection` fuzz target.

- `Tokens` and `TokenCheck`: Retry and `NEW_TOKEN` address validation
  tokens, sealed with XChaCha20-Poly1305 through crypt-io, bound to the
  client's address (and port, for Retry), with lifetimes and key rotation.
- `Amplification`: the anti-amplification limit of one path.
- A `tokens` fuzz target; token costs in `benches/codec.rs`.

### Changed

- crypt-io's `aead-chacha20` feature, for the tokens.
- `PacketKey::open` takes the payload and its tag as one slice and returns
  the plaintext's length, as TLS libraries open them.

---

## [0.4.0] - 2026-11-20

Streams and flow control: the parts of RFC 9000 sections 2 to 4 that need
no handshake.

### Added

- `StreamId`, `LocalStreams`, `RemoteStreams`: stream IDs and stream limits
  both ways, with the checks for frames on the wrong kind of stream.
- `RecvCredit` and `SendCredit`: flow control for streams and connections,
  both ways.
- `RecvStream`: reassembly at any order, the final size rules, reset, and
  stop. Data is stored at its offset, so inserting costs only the new bytes.
  At most 1,024 separate pieces of unread data (`MAX_FRAGMENTS`).
- `SendStream` and `Chunk`: buffering until acknowledged, credit for new
  data only, lost data sent again, acknowledgement in any order, reset.
- `CryptoRecv`: CRYPTO reassembly with a 64 KiB limit (`MAX_CRYPTO_BUFFER`).
- A test sending streams over a channel that loses, duplicates, and
  reorders packets and acknowledgements; a `streams` fuzz target; stream
  costs in `benches/codec.rs`.

## [0.3.0] - 2026-11-20

Packet protection: everything RFC 9001 section 5 asks of the transport,
over key traits a TLS session implements.

### Added

- `PacketKey` and `HeaderKey`: the AEAD and header protection keys of one
  direction and level, implemented by whatever provides the ciphers.
- `seal_packet`, `remove_header_protection`, `open_payload`: protecting and
  opening a packet in place around the wire layer's headers. Opening takes
  two steps so the key phase can pick the key; the reserved bits are
  checked only after the payload authenticates.
- `InitialSecrets`, `Secret`, `KeyMaterial`: the Initial key schedule, key
  material for 16- and 32-byte keys, and the next secret of a key update.
  Secrets and key material are zeroed on drop.
- `AeadLimits` and `AeadUsage`: the confidentiality and integrity limits of
  RFC 9001 section 6.6.
- `retry_tag`, `verify_retry`, `RetryIntegrity`: the Retry integrity tag,
  checked in constant time.
- The RFC 9001 appendix A vectors as tests, byte for byte; a `protection`
  fuzz target; protection costs in `benches/codec.rs`.

### Changed

- crypt-io's `mac-hmac` feature, for HKDF in the Initial key schedule.

## [0.2.0] - 2026-11-20

The wire layer: everything on the wire that needs no keys.

### Added

- `VarInt`: variable-length integers (RFC 9000 section 16).
- `parse_packet`, `coalesced`, `LongHeader`, `write_short`,
  `write_version_negotiation`, `write_retry`, `packet_number_len`,
  `decode_packet_number`: packet headers read before header protection,
  version negotiation, Retry, a datagram's coalesced packets, and packet
  number encoding (section 17, appendix A).
- `Frame` and `frames`: all 21 transport frame types of version 1, decoded
  without copying, checked against the packet type that carries them, and
  written back; `Ack::write` for ACK frames.
- `TransportParameters`: every version 1 parameter, with its range and the
  side that may send it (section 18).
- `ConnectionId`, `PeerCids`, `LocalCids`: connection IDs both ways
  (sections 5.1, 19.15, 19.16). `ResetKey`, `ResetToken`,
  `is_stateless_reset`: stateless reset tokens from keyed BLAKE3, compared in
  constant time (section 10.3).
- `DecodeError` and `TransportErrorCode`.
- Fuzz targets for every decoder, and benchmarks.

---

## [0.1.0] - 2026-10-13

The scaffold and the plan. No functional code yet.

### Added

- Crate manifest (edition 2024, MSRV 1.85, no dependencies), `Apache-2.0 OR MIT`
  license, README, REPS, CI (Linux, macOS, Windows on stable and 1.85; audit
  and deny), `deny.toml`, `clippy.toml`, `rustfmt.toml`, `.gitattributes`.
- `dev/PLAN.md` (purpose, scope, architecture, threats, ecosystem, open
  decisions, decision log), `dev/DIRECTIVES.md`, and `dev/ROADMAP.md`.

[Unreleased]: https://github.com/jamesgober/quic-net/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/jamesgober/quic-net/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jamesgober/quic-net/releases/tag/v0.1.0
