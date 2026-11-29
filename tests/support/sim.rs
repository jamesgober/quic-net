//! A simulated network for many client and server connections, on a
//! virtual clock: each direction of each pair has a delay with jitter,
//! random loss and duplication, and a bottleneck rate with a drop-tail
//! queue. Each pair runs request and response exchanges on bidirectional
//! streams, every byte checked against a pattern, and the client can move
//! to a new port (a NAT rebinding) at intervals.
//!
//! Used by `tests/soak.rs`, `examples/soak.rs`, and `benches/connection.rs`.
//! Everything is seeded, so a run is reproducible.

#![allow(dead_code)]

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use quic_net::{Config, Connection, ConnectionId, Event, Header, StreamId, parse_packet};
use tls_net::{Alpn, KeySource, TlsClient, TlsServer, TrustAnchors};

/// A small, fast, seeded random source (xorshift64).
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// `true` with probability `per_mille` / 1000.
    pub fn chance(&mut self, per_mille: u32) -> bool {
        self.next() % 1000 < u64::from(per_mille)
    }

    /// A value in `0..n` (`n` > 0).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// One direction of a path.
#[derive(Clone, Debug)]
pub struct Link {
    /// One-way delay.
    pub delay: Duration,
    /// Added to the delay, uniformly from zero to this; a packet that draws
    /// more than the one before it can arrive after the next one.
    pub jitter: Duration,
    /// Datagrams lost, per thousand.
    pub loss: u32,
    /// Datagrams delivered twice, per thousand.
    pub duplicate: u32,
    /// The bottleneck in bytes per second; `None` for no limit.
    pub rate: Option<u64>,
    /// The bottleneck's queue, in time to drain; a datagram that would wait
    /// longer is dropped.
    pub queue: Duration,
}

impl Default for Link {
    /// 20 ms, 2 ms of jitter, no loss, 20 Mbit/s, a 50 ms queue.
    fn default() -> Link {
        Link {
            delay: Duration::from_millis(20),
            jitter: Duration::from_millis(2),
            loss: 0,
            duplicate: 0,
            rate: Some(20_000_000 / 8),
            queue: Duration::from_millis(50),
        }
    }
}

/// What a run looks like.
#[derive(Clone, Debug)]
pub struct Scenario {
    pub pairs: usize,
    pub link: Link,
    /// Bidirectional streams each client keeps open at once.
    pub streams: usize,
    /// Largest request; requests are 1 byte up to this.
    pub max_request: usize,
    /// Largest response.
    pub max_response: usize,
    /// The client moves to a new port this often.
    pub rebind_every: Option<Duration>,
    /// Both sides' connection settings.
    pub config: Config,
    pub seed: u64,
}

impl Default for Scenario {
    fn default() -> Scenario {
        Scenario {
            pairs: 4,
            link: Link::default(),
            streams: 4,
            max_request: 16 * 1024,
            max_response: 64 * 1024,
            rebind_every: None,
            config: Config::default(),
            seed: 0x5eed,
        }
    }
}

/// Counts over a run.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub datagrams: u64,
    pub bytes: u64,
    pub lost: u64,
    pub duplicated: u64,
    pub queue_drops: u64,
    pub exchanges: u64,
    /// Request and response bytes checked.
    pub app_bytes: u64,
    pub key_updates: u64,
    pub rebinds: u64,
}

const SERVER_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

fn data(f: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{f}", env!("CARGO_MANIFEST_DIR"))).expect("test data")
}

/// The test PKI's client and server.
pub fn tls() -> (TlsClient, TlsServer) {
    let h3 = Alpn::new(b"h3").unwrap();
    let server = TlsServer::builder()
        .certificate(&data("site.pem"), KeySource::Pem(&data("site.key")))
        .unwrap()
        .alpn(std::slice::from_ref(&h3))
        .build()
        .unwrap();
    let client = TlsClient::builder()
        .trust(TrustAnchors::from_pem(&data("ca.pem")).unwrap())
        .alpn(&[h3])
        .build()
        .unwrap();
    (client, server)
}

/// The byte at `offset` of a request (`response` false) or response on
/// stream `id`.
fn pattern(id: u64, response: bool, offset: u64) -> u8 {
    let x = id
        .wrapping_mul(0x9e37_79b9)
        .wrapping_add(offset.wrapping_mul(7))
        .wrapping_add(u64::from(response) * 101);
    (x % 251) as u8
}

/// A response's length, from its request's.
fn response_len(id: u64, request: u64, max: usize) -> u64 {
    (request.wrapping_mul(2_654_435_761).wrapping_add(id) % max as u64) + 1
}

/// One side of one stream's exchange.
#[derive(Debug, Default)]
struct Half {
    /// Bytes to write in all, and written so far.
    total: u64,
    written: u64,
    /// Bytes read and checked so far.
    read: u64,
}

struct Pair {
    client: Connection,
    server: Connection,
    client_addr: SocketAddr,
    server_addr: SocketAddr,
    /// When each direction's bottleneck is next free.
    up_free: Instant,
    down_free: Instant,
    /// The client's streams: what it sends and what it has read.
    client_streams: BTreeMap<StreamId, Half>,
    /// The server's streams: the request read so far, and the response.
    server_streams: BTreeMap<StreamId, Half>,
    next_rebind: Option<Instant>,
}

/// A datagram on its way.
struct Flight {
    pair: usize,
    to_server: bool,
    from: SocketAddr,
    data: Vec<u8>,
}

pub struct Sim {
    pub now: Instant,
    pub start: Instant,
    scenario: Scenario,
    rng: Rng,
    pairs: Vec<Pair>,
    /// Deliveries by time, then by order sent.
    queue: BinaryHeap<Reverse<(Instant, u64)>>,
    flights: BTreeMap<u64, Flight>,
    seq: u64,
    pub stats: Stats,
    /// Rounds in a row in which time did not move.
    stalled: u32,
    buf: Vec<u8>,
    read_buf: Vec<u8>,
}

fn cid(pair: usize, side: u8) -> ConnectionId {
    let mut b = [side; 8];
    b[..4].copy_from_slice(&(pair as u32).to_be_bytes());
    ConnectionId::new(&b).unwrap()
}

impl Sim {
    pub fn new(client_tls: &TlsClient, server_tls: &TlsServer, scenario: Scenario) -> Sim {
        let now = Instant::now();
        let mut pairs = Vec::new();
        let mut first = Vec::new();
        for i in 0..scenario.pairs {
            let client_addr = SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(10, (i >> 8) as u8, i as u8, 2)),
                40_000,
            );
            let server_addr = SocketAddr::new(SERVER_IP, 443);
            let mut client = Connection::client(
                client_tls,
                "localhost",
                server_addr,
                scenario.config.clone(),
                cid(i, 0xc1),
                cid(i, 0xd1),
                now,
            )
            .unwrap();
            let mut d = Vec::new();
            client.poll_transmit(now, &mut d).unwrap();
            let p = parse_packet(&d, 8).unwrap();
            let Header::Long { dcid, scid, .. } = p.header else {
                panic!("{:?}", p.header);
            };
            let server = Connection::server(
                server_tls,
                client_addr,
                scenario.config.clone(),
                cid(i, 0x5e),
                dcid,
                scid,
                None,
                false,
                now,
            )
            .unwrap();
            first.push(d);
            pairs.push(Pair {
                client,
                server,
                client_addr,
                server_addr,
                up_free: now,
                down_free: now,
                client_streams: BTreeMap::new(),
                server_streams: BTreeMap::new(),
                next_rebind: scenario.rebind_every.map(|e| now + e),
            });
        }
        let mut sim = Sim {
            now,
            start: now,
            rng: Rng::new(scenario.seed),
            scenario,
            pairs,
            queue: BinaryHeap::new(),
            flights: BTreeMap::new(),
            seq: 0,
            stats: Stats::default(),
            stalled: 0,
            buf: Vec::with_capacity(1500),
            read_buf: vec![0; 64 * 1024],
        };
        for (i, d) in first.into_iter().enumerate() {
            sim.send(i, true, d);
        }
        sim
    }

    /// Virtual time since the start.
    pub fn elapsed(&self) -> Duration {
        self.now - self.start
    }

    /// Puts a datagram on a link: lost, queued behind the bottleneck (or
    /// dropped when the queue is full), delayed, maybe duplicated.
    fn send(&mut self, pair: usize, to_server: bool, data: Vec<u8>) {
        self.stats.datagrams += 1;
        self.stats.bytes += data.len() as u64;
        let link = self.scenario.link.clone();
        if self.rng.chance(link.loss) {
            self.stats.lost += 1;
            return;
        }
        let p = &mut self.pairs[pair];
        let from = if to_server {
            p.client_addr
        } else {
            p.server_addr
        };
        let mut depart = self.now;
        if let Some(rate) = link.rate {
            let free = if to_server {
                &mut p.up_free
            } else {
                &mut p.down_free
            };
            let start = (*free).max(self.now);
            if start - self.now > link.queue {
                self.stats.queue_drops += 1;
                return;
            }
            let serialise = Duration::from_nanos(data.len() as u64 * 1_000_000_000 / rate);
            *free = start + serialise;
            depart = *free;
        }
        let copies = if self.rng.chance(link.duplicate) {
            self.stats.duplicated += 1;
            2
        } else {
            1
        };
        for _ in 0..copies {
            let jitter = if link.jitter.is_zero() {
                Duration::ZERO
            } else {
                Duration::from_nanos(self.rng.below(link.jitter.as_nanos() as u64))
            };
            let at = depart + link.delay + jitter;
            self.seq += 1;
            self.queue.push(Reverse((at, self.seq)));
            self.flights.insert(
                self.seq,
                Flight {
                    pair,
                    to_server,
                    from,
                    data: data.clone(),
                },
            );
        }
    }

    /// The applications: clients keep their streams busy with requests,
    /// servers answer, and both check every byte they read.
    fn apps(&mut self, i: usize) {
        let sc = &self.scenario;
        let p = &mut self.pairs[i];
        if !p.client.is_established() || !p.server.is_established() {
            return;
        }
        // Client: open streams up to the target, write requests.
        while p.client_streams.len() < sc.streams {
            let Some(id) = p.client.open_stream(true) else {
                break;
            };
            let total = self.rng.below(sc.max_request as u64) + 1;
            p.client_streams.insert(
                id,
                Half {
                    total,
                    ..Half::default()
                },
            );
        }
        let mut done = Vec::new();
        for (&id, h) in &mut p.client_streams {
            write_pattern(&mut p.client, id, h, false, &mut self.buf);
            loop {
                let n = p.client.stream_read(id, &mut self.read_buf).unwrap();
                if n == 0 {
                    break;
                }
                for (k, b) in self.read_buf[..n].iter().enumerate() {
                    assert_eq!(
                        *b,
                        pattern(id.raw(), true, h.read + k as u64),
                        "pair {i} stream {} response byte {}",
                        id.raw(),
                        h.read + k as u64
                    );
                }
                h.read += n as u64;
                self.stats.app_bytes += n as u64;
            }
            if p.client.stream_is_finished(id) {
                let expected = response_len(id.raw(), h.total, sc.max_response);
                assert_eq!(h.read, expected, "pair {i} stream {} response", id.raw());
                done.push(id);
            }
        }
        for id in done {
            p.client_streams.remove(&id);
            self.stats.exchanges += 1;
        }
        // Server: read requests; once a request is whole, write the
        // response.
        while let Some(e) = p.server.poll_event() {
            match e {
                Event::StreamOpened(id) => {
                    p.server_streams.insert(id, Half::default());
                }
                Event::Closed(c) => panic!("pair {i}: the server closed: {c:?}"),
                _ => {}
            }
        }
        while let Some(e) = p.client.poll_event() {
            if let Event::Closed(c) = e {
                panic!("pair {i}: the client closed: {c:?}");
            }
        }
        let mut finished = Vec::new();
        for (&id, h) in &mut p.server_streams {
            loop {
                let n = p.server.stream_read(id, &mut self.read_buf).unwrap();
                if n == 0 {
                    break;
                }
                for (k, b) in self.read_buf[..n].iter().enumerate() {
                    assert_eq!(*b, pattern(id.raw(), false, h.read + k as u64));
                }
                h.read += n as u64;
                self.stats.app_bytes += n as u64;
            }
            if h.total == 0 && p.server.stream_is_finished(id) {
                h.total = response_len(id.raw(), h.read, sc.max_response);
            }
            if h.total > 0 {
                write_pattern(&mut p.server, id, h, true, &mut self.buf);
                if h.written == h.total {
                    finished.push(id);
                }
            }
        }
        for id in finished {
            p.server_streams.remove(&id);
        }
    }

    /// Runs until `until` of virtual time has passed since the start.
    pub fn run_for(&mut self, until: Duration) {
        let end = self.start + until;
        while self.now < end {
            self.step(end);
        }
        self.stats.key_updates = self.pairs.iter().map(|p| p.client.key_updates()).sum();
    }

    /// One round: the applications, then every datagram ready to go, then
    /// time moves to the next delivery or timer and they happen.
    fn step(&mut self, end: Instant) {
        for i in 0..self.pairs.len() {
            self.apps(i);
            if let Some(at) = self.pairs[i].next_rebind {
                if self.now >= at && self.pairs[i].client.is_established() {
                    let p = &mut self.pairs[i];
                    let port = p.client_addr.port().wrapping_add(1).max(1024);
                    p.client_addr.set_port(port);
                    p.next_rebind = self.scenario.rebind_every.map(|e| self.now + e);
                    self.stats.rebinds += 1;
                }
            }
            for n in 0.. {
                // A connection must run out of datagrams to send.
                assert!(
                    n < 10_000,
                    "pair {i}: the client sends without end
{}",
                    self.describe()
                );
                let mut out = std::mem::take(&mut self.buf);
                let sent = self.pairs[i]
                    .client
                    .poll_transmit(self.now, &mut out)
                    .is_some();
                let d = out.clone();
                self.buf = out;
                if !sent {
                    break;
                }
                self.send(i, true, d);
            }
            for n in 0.. {
                assert!(
                    n < 10_000,
                    "pair {i}: the server sends without end
{}",
                    self.describe()
                );
                let mut out = std::mem::take(&mut self.buf);
                let to = self.pairs[i].server.poll_transmit(self.now, &mut out);
                let d = out.clone();
                self.buf = out;
                let Some(to) = to else {
                    break;
                };
                // Sent to where the client was: lost once it moved.
                if to == self.pairs[i].client_addr {
                    self.send(i, false, d);
                }
            }
        }
        let next_flight = self.queue.peek().map(|r| r.0.0);
        let next_timer = self
            .pairs
            .iter()
            .flat_map(|p| [p.client.poll_timeout(), p.server.poll_timeout()])
            .flatten()
            .min();
        let next = [next_flight, next_timer, Some(end)]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(end);
        if next <= self.now {
            self.stalled += 1;
            // A timer at or before now must be cleared by handling it.
            assert!(
                self.stalled < 10_000,
                "time stopped at {:?}
{}",
                self.elapsed(),
                self.describe()
            );
        } else {
            self.stalled = 0;
        }
        self.now = self.now.max(next);
        while let Some(Reverse((at, seq))) = self.queue.peek().copied() {
            if at > self.now {
                break;
            }
            self.queue.pop();
            let Some(mut f) = self.flights.remove(&seq) else {
                continue;
            };
            let p = &mut self.pairs[f.pair];
            if f.to_server {
                p.server.handle_datagram(self.now, f.from, &mut f.data);
            } else {
                p.client.handle_datagram(self.now, f.from, &mut f.data);
            }
        }
        for p in &mut self.pairs {
            if p.client.poll_timeout().is_some_and(|t| t <= self.now) {
                p.client.handle_timeout(self.now);
            }
            if p.server.poll_timeout().is_some_and(|t| t <= self.now) {
                p.server.handle_timeout(self.now);
            }
        }
    }

    /// Each pair's state, for a failure message.
    pub fn describe(&self) -> String {
        let mut out = format!(
            "at {:?}: {:?}
",
            self.elapsed(),
            self.stats
        );
        for (i, p) in self.pairs.iter().enumerate() {
            out += &format!(
                "pair {i}: client {} {:?} timer {:?} inflight {} cwnd {}, server {} {:?} timer {:?} inflight {} cwnd {}
",
                p.client.is_established(),
                p.client.close_reason(),
                p.client.poll_timeout().map(|t| t.checked_duration_since(self.now).map_or(-(self.now.duration_since(t).as_secs_f64()), |d| d.as_secs_f64())),
                p.client.bytes_in_flight(),
                p.client.congestion_window(),
                p.server.is_established(),
                p.server.close_reason(),
                p.server.poll_timeout().map(|t| t.checked_duration_since(self.now).map_or(-(self.now.duration_since(t).as_secs_f64()), |d| d.as_secs_f64())),
                p.server.bytes_in_flight(),
                p.server.congestion_window(),
            );
        }
        out
    }

    /// Every connection still established.
    pub fn all_established(&self) -> bool {
        self.pairs
            .iter()
            .all(|p| p.client.is_established() && p.server.is_established())
    }
}

/// Writes the rest of a stream's pattern, as much as the stream takes, and
/// finishes it once all is written.
fn write_pattern(
    c: &mut Connection,
    id: StreamId,
    h: &mut Half,
    response: bool,
    buf: &mut Vec<u8>,
) {
    while h.written < h.total {
        let n = (h.total - h.written).min(16 * 1024) as usize;
        buf.clear();
        buf.extend((0..n as u64).map(|k| pattern(id.raw(), response, h.written + k)));
        let w = c.stream_write(id, buf).unwrap();
        h.written += w as u64;
        if w < n {
            break;
        }
    }
    if h.written == h.total && h.total > 0 {
        // Finishing twice is harmless.
        let _ = c.stream_finish(id);
    }
}
