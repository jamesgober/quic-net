//! A soak run over the simulated network of `tests/support/sim.rs`: many
//! connections, request and response streams with every byte checked,
//! delay, jitter, loss, duplication, a bottleneck, key updates, and NAT
//! rebinding, for as long as asked. It prints progress every interval,
//! with resident memory where the system reports it (Linux), so growth over
//! hours shows.
//!
//! ```text
//! cargo run --release --example soak -- [minutes] [pairs] [loss-per-mille]
//! ```
//!
//! `minutes` is wall-clock time (default 1); the virtual clock runs as fast
//! as the machine allows.

#[path = "../tests/support/sim.rs"]
mod sim;

use std::time::{Duration, Instant};

use quic_net::Config;
use sim::{Link, Scenario, Sim, tls};

/// Resident memory in KiB, where the system reports it (Linux).
fn resident_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn arg(i: usize, default: u64) -> u64 {
    std::env::args()
        .nth(i)
        .and_then(|a| a.parse().ok())
        .unwrap_or(default)
}

fn main() {
    let minutes = arg(1, 1);
    let pairs = arg(2, 16) as usize;
    let loss = arg(3, 10) as u32;
    let (client_tls, server_tls) = tls();
    let mut sim = Sim::new(
        &client_tls,
        &server_tls,
        Scenario {
            pairs,
            link: Link {
                delay: Duration::from_millis(30),
                jitter: Duration::from_millis(5),
                loss,
                duplicate: 5,
                rate: Some(10_000_000 / 8),
                queue: Duration::from_millis(60),
            },
            rebind_every: Some(Duration::from_secs(20)),
            // The clients keep alive under the NAT's timeout, as a client
            // behind one must: a quiet client is otherwise lost when its
            // mapping changes.
            config: Config {
                key_update_interval: Some(2_000),
                keep_alive: Some(Duration::from_secs(10)),
                ..Config::default()
            },
            ..Scenario::default()
        },
    );
    let wall = Instant::now();
    let deadline = wall + Duration::from_secs(minutes * 60);
    let step = Duration::from_secs(10);
    let mut virtual_end = Duration::ZERO;
    println!("{pairs} pairs, {loss} per mille lost, for {minutes} min of wall time");
    while Instant::now() < deadline {
        virtual_end += step;
        sim.run_for(virtual_end);
        assert!(sim.all_established(), "{}", sim.describe());
        let st = &sim.stats;
        let secs = wall.elapsed().as_secs_f64();
        println!(
            "virtual {:>6}s wall {:>7.1}s  exchanges {:>9}  app {:>8} MB  datagrams {:>10} ({:.0} ns each)  lost {}  dup {}  queue drops {}  key updates {}  rebinds {}  resident {}",
            virtual_end.as_secs(),
            secs,
            st.exchanges,
            st.app_bytes >> 20,
            st.datagrams,
            secs * 1e9 / st.datagrams.max(1) as f64,
            st.lost,
            st.duplicated,
            st.queue_drops,
            st.key_updates,
            st.rebinds,
            resident_kib().map_or_else(|| "n/a".to_string(), |k| format!("{k} KiB")),
        );
    }
}
