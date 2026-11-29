//! Short soak runs over the simulated network (`tests/support/sim.rs`):
//! several connections at once, request and response streams with every
//! byte checked, delay, jitter, loss, duplication, a bottleneck, frequent
//! key updates, and NAT rebinding. `examples/soak.rs` runs the same model
//! for as long as asked.

#![cfg(feature = "tls")]

#[path = "support/sim.rs"]
mod sim;

use std::time::Duration;

use quic_net::Config;
use sim::{Link, Scenario, Sim, tls};

fn config() -> Config {
    Config {
        key_update_interval: Some(500),
        keep_alive: Some(Duration::from_secs(10)),
        ..Config::default()
    }
}

#[test]
fn test_soak_a_clean_path() {
    let (c, s) = tls();
    let mut sim = Sim::new(
        &c,
        &s,
        Scenario {
            pairs: 4,
            config: config(),
            ..Scenario::default()
        },
    );
    sim.run_for(Duration::from_secs(10));
    assert!(sim.all_established(), "{}", sim.describe());
    let st = &sim.stats;
    assert!(st.exchanges > 100, "{st:?}");
    assert!(st.key_updates >= 4, "{st:?}");
}

#[test]
fn test_soak_a_bad_path() {
    let (c, s) = tls();
    let mut sim = Sim::new(
        &c,
        &s,
        Scenario {
            pairs: 4,
            link: Link {
                delay: Duration::from_millis(40),
                jitter: Duration::from_millis(15),
                loss: 30,
                duplicate: 10,
                rate: Some(4_000_000 / 8),
                queue: Duration::from_millis(80),
            },
            rebind_every: Some(Duration::from_secs(3)),
            config: config(),
            seed: 0xbad,
            ..Scenario::default()
        },
    );
    sim.run_for(Duration::from_secs(15));
    assert!(sim.all_established(), "{}", sim.describe());
    let st = &sim.stats;
    assert!(st.exchanges > 20, "{st:?}");
    assert!(st.lost > 0 && st.duplicated > 0 && st.rebinds > 0, "{st:?}");
}
