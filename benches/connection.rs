//! Costs of a whole connection, both endpoints in one thread over an
//! in-memory link with no delay or loss: a full handshake (TLS 1.3 through
//! tls-net with the ring provider and an ECDSA P-256 certificate), and a
//! bulk transfer on one stream, reported per datagram and as throughput.
//! Each figure covers both sides' work: sealing, opening, framing,
//! acknowledgements, and congestion control.
//!
//! `cargo bench --bench connection`

#[path = "../tests/support/sim.rs"]
mod sim;

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use quic_net::{Config, Connection, ConnectionId, Header, parse_packet};
use tls_net::{TlsClient, TlsServer};

const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 5000);
const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);

fn cid(b: u8) -> ConnectionId {
    ConnectionId::new(&[b; 8]).unwrap()
}

/// A connected pair, and the number of datagrams the handshake took.
fn connect(
    client_tls: &TlsClient,
    server_tls: &TlsServer,
    config: &Config,
) -> (Connection, Connection, u64) {
    let now = Instant::now();
    let mut client = Connection::client(
        client_tls,
        "localhost",
        SERVER,
        config.clone(),
        cid(1),
        cid(2),
        now,
    )
    .unwrap();
    let mut d = Vec::new();
    client.poll_transmit(now, &mut d).unwrap();
    let Header::Long { dcid, scid, .. } = parse_packet(&d, 8).unwrap().header else {
        unreachable!();
    };
    let mut server = Connection::server(
        server_tls,
        CLIENT,
        config.clone(),
        cid(3),
        dcid,
        scid,
        None,
        false,
        now,
    )
    .unwrap();
    server.handle_datagram(now, CLIENT, &mut d);
    let mut datagrams = 1;
    let mut buf = Vec::new();
    for _ in 0..50 {
        let mut moved = false;
        while server.poll_transmit(now, &mut buf).is_some() {
            client.handle_datagram(now, SERVER, &mut buf);
            datagrams += 1;
            moved = true;
        }
        while client.poll_transmit(now, &mut buf).is_some() {
            server.handle_datagram(now, CLIENT, &mut buf);
            datagrams += 1;
            moved = true;
        }
        if client.is_established() && server.is_established() && !moved {
            break;
        }
    }
    assert!(client.is_established() && server.is_established());
    (client, server, datagrams)
}

fn main() {
    let (client_tls, server_tls) = sim::tls();
    let config = Config {
        pacing: false,
        ..Config::default()
    };

    // Handshakes.
    for _ in 0..20 {
        black_box(connect(&client_tls, &server_tls, &config));
    }
    let n = 300u32;
    let t = Instant::now();
    let mut datagrams = 0;
    for _ in 0..n {
        let (c, s, d) = connect(&client_tls, &server_tls, &config);
        datagrams = d;
        black_box((c, s));
    }
    let per = t.elapsed() / n;
    println!(
        "{:<48} {:>8.1} us ({datagrams} datagrams)",
        "a full handshake, both sides",
        per.as_secs_f64() * 1e6
    );

    // Bulk: 64 MiB on one stream, client to server, delivered at once.
    let total: u64 = 64 << 20;
    let mut best = Duration::MAX;
    let mut sent = 0u64;
    for _ in 0..3 {
        let (mut client, mut server, _) = connect(&client_tls, &server_tls, &config);
        let id = client.open_stream(true).unwrap();
        let chunk = vec![0x5a_u8; 64 * 1024];
        let mut read = vec![0u8; 64 * 1024];
        let mut written = 0u64;
        let mut got = 0u64;
        let mut count = 0u64;
        let mut buf = Vec::with_capacity(1500);
        let mut now = Instant::now();
        let t = Instant::now();
        while got < total {
            while written < total {
                let w = client.stream_write(id, &chunk).unwrap() as u64;
                if w == 0 {
                    break;
                }
                written += w;
            }
            while client.poll_transmit(now, &mut buf).is_some() {
                server.handle_datagram(now, CLIENT, &mut buf);
                count += 1;
            }
            loop {
                let n = server.stream_read(id, &mut read).unwrap();
                if n == 0 {
                    break;
                }
                got += n as u64;
            }
            while server.poll_transmit(now, &mut buf).is_some() {
                client.handle_datagram(now, SERVER, &mut buf);
                count += 1;
            }
            // Let ACK delays and timers run.
            if let Some(next) = [client.poll_timeout(), server.poll_timeout()]
                .into_iter()
                .flatten()
                .min()
            {
                if next <= now + Duration::from_millis(25) {
                    now = now.max(next);
                    client.handle_timeout(now);
                    server.handle_timeout(now);
                }
            }
            now += Duration::from_micros(10);
        }
        let e = t.elapsed();
        if e < best {
            best = e;
            sent = count;
        }
    }
    println!(
        "{:<48} {:>8.1} ns ({sent} datagrams)",
        "bulk: per datagram, both sides",
        best.as_nanos() as f64 / sent as f64
    );
    println!(
        "{:<48} {:>8.0} MB/s",
        "bulk: stream throughput, one core",
        total as f64 / best.as_secs_f64() / 1e6
    );
}
