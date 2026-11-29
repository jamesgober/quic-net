//! A client and a server connection handshaking through tls-net and
//! carrying streams, over an in-memory channel that can lose datagrams.
//! The certificates in `tests/data` are tls-net's test PKI (valid to 2099).

#![cfg(feature = "tls")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 5000);
const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);

use quic_net::{
    Close, Config, Connection, ConnectionId, Event, Header, ResetKey, Side, TlsRetry, TokenCheck,
    Tokens, parse_packet, retry_tag, write_retry, write_stateless_reset,
};
use tls_net::{Alpn, KeySource, TlsClient, TlsServer, TrustAnchors};

fn data(f: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{f}", env!("CARGO_MANIFEST_DIR"))).expect("test data")
}

fn tls() -> (TlsClient, TlsServer) {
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

fn cid(b: u8) -> ConnectionId {
    ConnectionId::new(&[b; 8]).unwrap()
}

/// A client, and a server made from the client's first Initial.
struct Pair {
    client: Connection,
    server: Connection,
    /// Where the client's datagrams come from (it may move).
    client_addr: SocketAddr,
    /// Every server event `echo` has seen.
    server_log: Vec<Event>,
    now: Instant,
    to_server: Vec<Vec<u8>>,
    to_client: Vec<Vec<u8>>,
    sent: usize,
    /// Time that passes each round, as a path's delay would.
    tick: Duration,
}

fn first_initial(client: &mut Connection, now: Instant) -> Vec<u8> {
    let mut d = Vec::new();
    assert!(client.poll_transmit(now, &mut d).is_some());
    assert!(d.len() >= 1200, "{}", d.len());
    d
}

fn server_for(server_tls: &TlsServer, d: &[u8], now: Instant) -> Connection {
    server_with(server_tls, d, Config::default(), now)
}

fn server_with(server_tls: &TlsServer, d: &[u8], config: Config, now: Instant) -> Connection {
    let p = parse_packet(d, 8).unwrap();
    let Header::Long { dcid, scid, .. } = p.header else {
        panic!("{:?}", p.header);
    };
    Connection::server(
        server_tls,
        CLIENT,
        config,
        cid(0x5e),
        dcid,
        scid,
        None,
        false,
        now,
    )
    .unwrap()
}

impl Pair {
    fn new() -> Pair {
        let (client_tls, server_tls) = tls();
        Pair::with(&client_tls, &server_tls)
    }

    fn with(client_tls: &TlsClient, server_tls: &TlsServer) -> Pair {
        Pair::configured(client_tls, server_tls, Config::default(), Config::default())
    }

    fn configured(
        client_tls: &TlsClient,
        server_tls: &TlsServer,
        client_config: Config,
        server_config: Config,
    ) -> Pair {
        let now = Instant::now();
        let mut client = Connection::client(
            client_tls,
            "localhost",
            SERVER,
            client_config,
            cid(0xc1),
            cid(0xd1),
            now,
        )
        .unwrap();
        let first = first_initial(&mut client, now);
        let server = server_with(server_tls, &first, server_config, now);
        Pair {
            client,
            server,
            client_addr: CLIENT,
            server_log: Vec::new(),
            now,
            to_server: vec![first],
            to_client: Vec::new(),
            sent: 0,
            tick: Duration::ZERO,
        }
    }

    /// Moves datagrams both ways until neither side has anything to send,
    /// then runs timers; `keep` decides each datagram's fate.
    fn run(&mut self, rounds: usize, keep: &mut dyn FnMut(usize) -> bool) {
        for _ in 0..rounds {
            self.now += self.tick;
            let mut moved = false;
            for d in core::mem::take(&mut self.to_server) {
                let mut d = d;
                self.server
                    .handle_datagram(self.now, self.client_addr, &mut d);
                moved = true;
            }
            for d in core::mem::take(&mut self.to_client) {
                let mut d = d;
                self.client.handle_datagram(self.now, SERVER, &mut d);
                moved = true;
            }
            let mut buf = Vec::new();
            while self.client.poll_transmit(self.now, &mut buf).is_some() {
                self.sent += 1;
                if keep(self.sent) {
                    self.to_server.push(buf.clone());
                }
                moved = true;
            }
            while let Some(to) = self.server.poll_transmit(self.now, &mut buf) {
                self.sent += 1;
                // Datagrams to an address the client left are lost.
                if to == self.client_addr && keep(self.sent) {
                    self.to_client.push(buf.clone());
                }
                moved = true;
            }
            if !moved {
                // Quiet: jump to the next timer.
                let next = [self.client.poll_timeout(), self.server.poll_timeout()]
                    .into_iter()
                    .flatten()
                    .min();
                match next {
                    // Only the idle timer is left: the exchange is over.
                    Some(t) if t > self.now + Duration::from_secs(20) => return,
                    Some(t) => {
                        self.now = self.now.max(t);
                        self.client.handle_timeout(self.now);
                        self.server.handle_timeout(self.now);
                    }
                    None => return,
                }
            }
            if self.client.is_closed() && self.server.is_closed() {
                return;
            }
        }
    }

    fn events(c: &mut Connection) -> Vec<Event> {
        core::iter::from_fn(|| c.poll_event()).collect()
    }
}

#[test]
fn test_handshake() {
    let mut p = Pair::new();
    p.run(50, &mut |_| true);
    assert!(p.client.is_established(), "client {:?}", p.client);
    assert!(p.server.is_established(), "server {:?}", p.server);
    assert_eq!(p.client.alpn(), Some(&b"h3"[..]));
    assert!(Pair::events(&mut p.client).contains(&Event::Connected));
    assert!(Pair::events(&mut p.server).contains(&Event::Connected));
    let params = p.client.peer_params().unwrap();
    assert_eq!(params.original_destination_connection_id, Some(cid(0xd1)));
    assert_eq!(params.initial_source_connection_id, Some(cid(0x5e)));
    assert_eq!(p.client.side(), Side::Client);
}

#[test]
fn test_a_resumed_session() {
    // The second connection on the same client resumes the first's TLS
    // session. rustls then offers the previous session's transport
    // parameters before the handshake; the connection must wait for the
    // new ones.
    let (client_tls, server_tls) = tls();
    for _ in 0..3 {
        let mut p = Pair::with(&client_tls, &server_tls);
        p.run(50, &mut |_| true);
        assert!(p.client.is_established(), "{:?}", p.client.close_reason());
        assert!(p.server.is_established(), "{:?}", p.server.close_reason());
    }
}

fn echo(p: &mut Pair, len: usize, keep: &mut dyn FnMut(usize) -> bool) {
    let payload: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
    p.run(200, keep);
    assert!(
        p.client.is_established() && p.server.is_established(),
        "client {:?} server {:?}",
        p.client.close_reason(),
        p.server.close_reason()
    );
    let id = p.client.open_stream(true).unwrap();
    let mut written = 0;
    let mut got_server = Vec::new();
    let mut got_client = Vec::new();
    let mut server_id = None;
    let mut buf = vec![0u8; 4096];
    for _ in 0..20_000 {
        if written < payload.len() {
            written += p
                .client
                .stream_write(id, &payload[written..])
                .unwrap_or_else(|e| {
                    panic!(
                        "{e:?}: client {:?} server {:?}",
                        p.client.close_reason(),
                        p.server.close_reason()
                    )
                });
            if written == payload.len() {
                p.client.stream_finish(id).unwrap();
            }
        }
        p.run(1, keep);
        for e in Pair::events(&mut p.server) {
            if let Event::StreamOpened(sid) = e {
                server_id = Some(sid);
            }
            p.server_log.push(e);
        }
        if let Some(sid) = server_id {
            loop {
                let n = p.server.stream_read(sid, &mut buf).unwrap_or_else(|e| {
                    panic!(
                        "{e:?}: client {:?} server {:?}",
                        p.client.close_reason(),
                        p.server.close_reason()
                    )
                });
                if n == 0 {
                    break;
                }
                got_server.extend_from_slice(&buf[..n]);
                // Echo it back on the same stream.
                let mut at = 0;
                while at < n {
                    let w = p.server.stream_write(sid, &buf[at..n]).unwrap();
                    assert!(w > 0, "the server's buffer is full");
                    at += w;
                }
            }
            if p.server.stream_is_finished(sid) && got_server.len() == payload.len() {
                p.server.stream_finish(sid).unwrap();
            }
        }
        loop {
            let n = p.client.stream_read(id, &mut buf).unwrap();
            if n == 0 {
                break;
            }
            got_client.extend_from_slice(&buf[..n]);
        }
        if p.client.stream_is_finished(id) {
            break;
        }
    }
    assert_eq!(got_server.len(), payload.len());
    assert!(got_server == payload, "the server read different bytes");
    assert!(
        got_client == payload,
        "the echo differs ({} bytes)",
        got_client.len()
    );
}

#[test]
fn test_stream_echo() {
    let mut p = Pair::new();
    echo(&mut p, 100_000, &mut |_| true);
}

#[test]
fn test_a_lossy_channel() {
    for every in [3, 5, 7] {
        let mut p = Pair::new();
        echo(&mut p, 30_000, &mut |n| n % every != 0);
    }
}

#[test]
fn test_close() {
    let mut p = Pair::new();
    p.run(50, &mut |_| true);
    let _ = Pair::events(&mut p.server);
    p.client.close(p.now, 42, b"done");
    p.run(50, &mut |_| true);
    let closed = Pair::events(&mut p.server)
        .into_iter()
        .find_map(|e| match e {
            Event::Closed(c) => Some(c),
            _ => None,
        });
    assert_eq!(
        closed,
        Some(Close {
            code: 42,
            application: true,
            reason: b"done".to_vec(),
            remote: true
        })
    );
    p.run(50, &mut |_| true);
    assert!(p.client.is_closed() && p.server.is_closed());
}

#[test]
fn test_retry() {
    let (client_tls, server_tls) = tls();
    let tokens = Tokens::new([3; 32]).unwrap();
    let addr = "192.0.2.1:4433".parse().unwrap();
    let unix = Duration::from_secs(1_800_000_000);
    let now = Instant::now();
    let mut client = Connection::client(
        &client_tls,
        "localhost",
        SERVER,
        Config::default(),
        cid(0xc1),
        cid(0xd1),
        now,
    )
    .unwrap();
    let first = first_initial(&mut client, now);
    // The server answers the first Initial with a Retry.
    let p = parse_packet(&first, 8).unwrap();
    let Header::Long {
        dcid, scid, token, ..
    } = p.header
    else {
        panic!();
    };
    assert!(token.is_empty());
    let retry_scid = cid(0x77);
    let token = tokens.retry_token(addr, &dcid, &retry_scid, unix).unwrap();
    let mut retry = Vec::new();
    write_retry(&mut retry, &scid, &retry_scid, &token, &[0; 16], 0);
    retry.truncate(retry.len() - 16);
    let tag = retry_tag(&dcid, &retry, &TlsRetry).unwrap();
    retry.extend_from_slice(&tag);
    client.handle_datagram(now, SERVER, &mut retry);
    // The client comes back with the token, to the new ID.
    let second = first_initial(&mut client, now);
    let p = parse_packet(&second, 8).unwrap();
    let Header::Long {
        dcid, scid, token, ..
    } = p.header
    else {
        panic!();
    };
    assert_eq!(dcid, retry_scid);
    let TokenCheck::Retry {
        original_dcid,
        retry_scid,
    } = tokens.check(token, addr, unix)
    else {
        panic!("the token does not check out");
    };
    let server = Connection::server(
        &server_tls,
        CLIENT,
        Config::default(),
        cid(0x5e),
        dcid,
        scid,
        Some((original_dcid, retry_scid)),
        true,
        now,
    )
    .unwrap();
    let mut p = Pair {
        client,
        server,
        client_addr: CLIENT,
        server_log: Vec::new(),
        now,
        to_server: vec![second],
        to_client: Vec::new(),
        sent: 0,
        tick: Duration::ZERO,
    };
    p.run(50, &mut |_| true);
    assert!(p.client.is_established() && p.server.is_established());
    let params = p.client.peer_params().unwrap();
    assert_eq!(params.retry_source_connection_id, Some(cid(0x77)));
    assert_eq!(params.original_destination_connection_id, Some(cid(0xd1)));
}

#[test]
fn test_the_server_keeps_to_the_amplification_limit() {
    let (client_tls, server_tls) = tls();
    let now = Instant::now();
    let mut client = Connection::client(
        &client_tls,
        "localhost",
        SERVER,
        Config::default(),
        cid(0xc1),
        cid(0xd1),
        now,
    )
    .unwrap();
    let mut first = first_initial(&mut client, now);
    let received = first.len();
    let mut server = server_for(&server_tls, &first, now);
    server.handle_datagram(now, CLIENT, &mut first);
    let mut sent = 0;
    let mut buf = Vec::new();
    while server.poll_transmit(now, &mut buf).is_some() {
        sent += buf.len();
    }
    assert!(sent > 0);
    assert!(sent <= 3 * received, "{sent} sent for {received} received");
}

#[test]
fn test_the_window_bounds_what_is_in_flight() {
    // A bottleneck: each round the link carries at most 8 datagrams toward
    // the server and holds 16 more; the rest are dropped, as a full router
    // queue drops them.
    let mut p = Pair::new();
    p.run(50, &mut |_| true);
    let id = p.client.open_stream(true).unwrap();
    let payload: Vec<u8> = (0..400_000).map(|i| (i % 253) as u8).collect();
    let mut written = 0;
    let mut got = Vec::new();
    let mut server_id = None;
    let mut queue: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let mut buf = Vec::new();
    let mut read = vec![0u8; 65536];
    let mut windows = Vec::new();
    let mut dropped = 0;
    for _ in 0..20_000 {
        if written < payload.len() {
            written += p.client.stream_write(id, &payload[written..]).unwrap();
            if written == payload.len() {
                p.client.stream_finish(id).unwrap();
            }
        }
        while p.client.poll_transmit(p.now, &mut buf).is_some() {
            assert!(
                p.client.bytes_in_flight() <= p.client.congestion_window() + 1500,
                "{} in flight for a window of {}",
                p.client.bytes_in_flight(),
                p.client.congestion_window()
            );
            if queue.len() < 16 {
                queue.push_back(buf.clone());
            } else {
                dropped += 1;
            }
        }
        windows.push(p.client.congestion_window());
        for _ in 0..8 {
            let Some(mut d) = queue.pop_front() else {
                break;
            };
            p.server.handle_datagram(p.now, CLIENT, &mut d);
        }
        while p.server.poll_transmit(p.now, &mut buf).is_some() {
            let mut d = buf.clone();
            p.client.handle_datagram(p.now, SERVER, &mut d);
        }
        for e in Pair::events(&mut p.server) {
            if let Event::StreamOpened(s) = e {
                server_id = Some(s);
            }
        }
        if let Some(s) = server_id {
            loop {
                let n = p.server.stream_read(s, &mut read).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&read[..n]);
            }
            if p.server.stream_is_finished(s) {
                break;
            }
        }
        // Time moves 1 ms per round, and timers run.
        p.now += Duration::from_millis(1);
        p.client.handle_timeout(p.now);
        p.server.handle_timeout(p.now);
    }
    assert!(
        got == payload,
        "received {} of {} bytes",
        got.len(),
        payload.len()
    );
    assert!(dropped > 0, "the bottleneck never dropped anything");
    let peak = windows.iter().copied().max().unwrap();
    let after_peak = windows
        .iter()
        .skip_while(|w| **w < peak)
        .copied()
        .min()
        .unwrap();
    assert!(after_peak < peak, "the window never shrank after a loss");
}

fn path_changes(events: &[Event]) -> Vec<SocketAddr> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::PathChanged(a) => Some(*a),
            _ => None,
        })
        .collect()
}

#[test]
fn test_the_server_issues_connection_ids() {
    let mut p = Pair::new();
    p.run(50, &mut |_| true);
    let issued = Pair::events(&mut p.server)
        .iter()
        .filter(|e| matches!(e, Event::LocalCidIssued(_)))
        .count();
    // The client's limit is 2: one more besides the handshake's.
    assert_eq!(issued, 1);
}

#[test]
fn test_nat_rebinding() {
    // The client's NAT gives it a new port; the client does not know. The
    // server follows once the new address answers its challenge.
    let mut p = Pair::new();
    p.run(50, &mut |_| true);
    let _ = Pair::events(&mut p.server);
    let rebound = SocketAddr::new(CLIENT.ip(), 5001);
    p.client_addr = rebound;
    echo(&mut p, 50_000, &mut |_| true);
    let mut events = core::mem::take(&mut p.server_log);
    events.extend(Pair::events(&mut p.server));
    assert_eq!(path_changes(&events), vec![rebound]);
    let mut buf = Vec::new();
    let id = p.client.open_stream(true).unwrap();
    p.client.stream_write(id, b"more").unwrap();
    p.run(1, &mut |_| true);
    while let Some(to) = p.server.poll_transmit(p.now, &mut buf) {
        assert_eq!(to, rebound);
    }
}

#[test]
fn test_a_replayed_packet_from_elsewhere_moves_nothing() {
    let mut p = Pair::new();
    p.run(50, &mut |_| true);
    let _ = Pair::events(&mut p.server);
    let id = p.client.open_stream(true).unwrap();
    p.client.stream_write(id, b"hello").unwrap();
    let mut buf = Vec::new();
    assert!(p.client.poll_transmit(p.now, &mut buf).is_some());
    let mut original = buf.clone();
    let mut replay = buf.clone();
    p.server.handle_datagram(p.now, CLIENT, &mut original);
    // An attacker replays it from its own address: a duplicate packet
    // number, so nothing moves.
    let attacker = "203.0.113.66:4444".parse().unwrap();
    p.server.handle_datagram(p.now, attacker, &mut replay);
    assert!(path_changes(&Pair::events(&mut p.server)).is_empty());
    while let Some(to) = p.server.poll_transmit(p.now, &mut buf) {
        assert_eq!(to, CLIENT);
    }
}

#[test]
fn test_client_migration() {
    let mut p = Pair::new();
    p.run(50, &mut |_| true);
    let server_events = Pair::events(&mut p.server);
    let issued: Vec<ConnectionId> = server_events
        .iter()
        .filter_map(|e| match e {
            Event::LocalCidIssued(c) => Some(*c),
            _ => None,
        })
        .collect();
    assert_eq!(issued.len(), 1);
    // The client moves to a new network, and to the server's new ID.
    p.client.migrate(p.now).unwrap();
    let moved = "198.51.100.7:6000".parse().unwrap();
    p.client_addr = moved;
    echo(&mut p, 30_000, &mut |_| true);
    let mut events = core::mem::take(&mut p.server_log);
    events.extend(Pair::events(&mut p.server));
    assert_eq!(path_changes(&events), vec![moved]);
    // The handshake's ID was retired.
    assert!(
        events.contains(&Event::LocalCidRetired(cid(0x5e))),
        "{events:?}"
    );
    // The server replaced the retired ID with a new one.
    let issued_after = events
        .iter()
        .skip_while(|e| !matches!(e, Event::LocalCidRetired(_)))
        .any(|e| matches!(e, Event::LocalCidIssued(_)));
    assert!(issued_after, "{events:?}");
}

#[test]
fn test_a_brief_rebinding_returns() {
    // One datagram comes from a new port, then the client is back on its
    // old one and never answers at the new: the server ends on the old.
    let mut p = Pair::new();
    p.run(50, &mut |_| true);
    let _ = Pair::events(&mut p.server);
    p.client_addr = SocketAddr::new(CLIENT.ip(), 5002);
    let id = p.client.open_stream(true).unwrap();
    p.client.stream_write(id, b"one").unwrap();
    p.run(1, &mut |_| true);
    p.client_addr = CLIENT;
    p.run(20, &mut |_| true);
    // The three bytes are read off their own stream before the echo.
    let opened = Pair::events(&mut p.server)
        .into_iter()
        .find_map(|e| match e {
            Event::StreamOpened(s) => Some(s),
            _ => None,
        });
    let mut three = [0u8; 8];
    assert_eq!(
        p.server.stream_read(opened.unwrap(), &mut three).unwrap(),
        3
    );
    echo(&mut p, 20_000, &mut |_| true);
    p.run(200, &mut |_| true);
    let mut buf = Vec::new();
    p.client.stream_write(id, b"two").unwrap();
    p.run(1, &mut |_| true);
    let mut sent = 0;
    while let Some(to) = p.server.poll_transmit(p.now, &mut buf) {
        assert_eq!(to, CLIENT);
        sent += 1;
    }
    let _ = sent;
    assert!(!p.server.is_closed());
}

/// Lets time pass, in half-second steps, until `side` may update its keys
/// again (the previous key is kept for three probe timeouts), and updates.
fn wait_to_update(p: &mut Pair, side: Side) -> bool {
    for _ in 0..20 {
        let c = match side {
            Side::Client => &mut p.client,
            Side::Server => &mut p.server,
        };
        if c.update_keys(p.now) {
            return true;
        }
        p.now += Duration::from_millis(500);
    }
    false
}

#[test]
fn test_key_update_on_demand() {
    let mut p = Pair::new();
    assert!(!p.client.update_keys(p.now), "not before the handshake");
    echo(&mut p, 5_000, &mut |_| true);
    assert!(p.client.update_keys(p.now));
    assert!(
        !p.client.update_keys(p.now),
        "not before the peer acknowledges"
    );
    assert_eq!(p.client.key_updates(), 1);
    echo(&mut p, 5_000, &mut |_| true);
    p.run(50, &mut |_| true);
    assert_eq!(p.server.key_updates(), 1, "the server followed");
    assert!(
        !p.client.update_keys(p.now),
        "not while the previous key is kept"
    );
    assert!(wait_to_update(&mut p, Side::Client));
    echo(&mut p, 5_000, &mut |_| true);
    p.run(50, &mut |_| true);
    assert_eq!(p.server.key_updates(), 2);
    // The server may start one as well.
    assert!(wait_to_update(&mut p, Side::Server));
    echo(&mut p, 5_000, &mut |_| true);
    assert_eq!(p.client.key_updates(), 3);
    assert!(p.client.is_established() && p.server.is_established());
}

#[test]
fn test_key_updates_under_load() {
    let (client_tls, server_tls) = tls();
    let config = Config {
        key_update_interval: Some(64),
        ..Config::default()
    };
    // No loss, then one datagram in five lost at random (seeded). Losing
    // every fifth datagram exactly can fall into step with the exchange
    // and lose every ACK, which no network does.
    for lossy in [false, true] {
        let mut p = Pair::configured(&client_tls, &server_tls, config.clone(), config.clone());
        p.tick = Duration::from_millis(2);
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        echo(&mut p, 1_500_000, &mut |_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            !lossy || x % 5 != 0
        });
        assert!(p.client.key_updates() >= 10, "{}", p.client.key_updates());
        assert!(p.server.key_updates() >= 10, "{}", p.server.key_updates());
        assert!(p.client.is_established() && p.server.is_established());
    }
}

#[test]
fn test_a_packet_from_the_previous_phase_still_opens() {
    let mut p = Pair::new();
    echo(&mut p, 1_000, &mut |_| true);
    // The server sends stream data; the datagram is held back.
    let sid = p.server.open_stream(false).unwrap();
    assert_eq!(p.server.stream_write(sid, &[7; 500]).unwrap(), 500);
    let mut held = Vec::new();
    let mut buf = Vec::new();
    while p.server.poll_transmit(p.now, &mut buf).is_some() {
        held.push(buf.clone());
    }
    assert!(!held.is_empty());
    // The client updates its keys and the server follows.
    assert!(p.client.update_keys(p.now));
    let id = p.client.open_stream(true).unwrap();
    p.client.stream_write(id, b"ping").unwrap();
    while p.client.poll_transmit(p.now, &mut buf).is_some() {
        p.server.handle_datagram(p.now, CLIENT, &mut buf.clone());
    }
    assert_eq!(p.server.key_updates(), 1);
    while p.server.poll_transmit(p.now, &mut buf).is_some() {
        p.client.handle_datagram(p.now, SERVER, &mut buf.clone());
    }
    // The held datagram arrives late, sealed under the old keys.
    for mut d in held {
        p.client.handle_datagram(p.now, SERVER, &mut d);
    }
    let mut got = vec![0u8; 1000];
    assert_eq!(p.client.stream_read(sid, &mut got).unwrap(), 500);
    assert_eq!(&got[..500], &[7; 500]);
}

#[test]
fn test_stateless_resets_close_the_connection() {
    let (client_tls, server_tls) = tls();
    let key = std::sync::Arc::new(ResetKey::new([7; 32]));
    let server_config = Config {
        reset_key: Some(key.clone()),
        ..Config::default()
    };
    // The shortest reset, too short to remove header protection from, and
    // a long one.
    for received in [22, 1200] {
        let mut p = Pair::configured(
            &client_tls,
            &server_tls,
            Config::default(),
            server_config.clone(),
        );
        echo(&mut p, 1_000, &mut |_| true);
        let mut reset = Vec::new();
        assert!(write_stateless_reset(
            &key.token(&cid(0x5e)),
            received,
            |b| b.fill(0x33),
            &mut reset
        ));
        assert!(reset.len() < received);
        // Random bytes with another token change nothing.
        let mut other = Vec::new();
        write_stateless_reset(
            &ResetKey::new([8; 32]).token(&cid(0x5e)),
            received,
            |b| b.fill(0x33),
            &mut other,
        );
        p.client.handle_datagram(p.now, SERVER, &mut other);
        assert!(!p.client.is_closed());
        p.client.handle_datagram(p.now, SERVER, &mut reset);
        assert!(p.client.is_closed(), "{received}");
        let close = p.client.close_reason().unwrap();
        assert!(close.remote);
        assert_eq!(close.reason, b"stateless reset");
    }
}

#[test]
fn test_keep_alive_outlasts_the_idle_timeout() {
    let (client_tls, server_tls) = tls();
    // The client keeps alive; the server does not.
    let client = Config {
        keep_alive: Some(Duration::from_secs(10)),
        ..Config::default()
    };
    let mut p = Pair::configured(&client_tls, &server_tls, client, Config::default());
    echo(&mut p, 1_000, &mut |_| true);
    let start = p.now;
    // Two minutes of quiet, four times the 30-second idle timeout.
    while p.now < start + Duration::from_secs(120) {
        let before = p.now;
        p.run(20, &mut |_| true);
        if p.now == before {
            p.now += Duration::from_secs(1);
            p.client.handle_timeout(p.now);
            p.server.handle_timeout(p.now);
        }
        assert!(
            p.client.is_established() && p.server.is_established(),
            "{:?} {:?}",
            p.client.close_reason(),
            p.server.close_reason()
        );
    }
    // Without it, the same quiet ends the connection.
    let mut p = Pair::new();
    echo(&mut p, 1_000, &mut |_| true);
    let start = p.now;
    while p.now < start + Duration::from_secs(120) && !p.client.is_closed() {
        p.now += Duration::from_secs(1);
        p.client.handle_timeout(p.now);
    }
    assert_eq!(p.client.close_reason().unwrap().reason, b"idle timeout");
}
