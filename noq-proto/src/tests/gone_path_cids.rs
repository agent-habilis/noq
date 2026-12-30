//! The endpoint entry of a path that is gone.

use core::{net::SocketAddr, time::Duration};

use testresult::TestResult;

use crate::{FourTuple, PathId, PathStatus, Side::*, TransportConfig};

use super::util::{ConnPair, ManyToManyRouting, Pair};

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The second server address receives, and its replies are lost.
fn connect() -> ConnPair {
    let mut cfg = TransportConfig {
        initial_rtt: Duration::from_millis(10),
        mtu_discovery_config: None,
        ..Default::default()
    };
    cfg.max_concurrent_multipath_paths(8);
    cfg.default_path_max_idle_timeout(Some(Duration::from_secs(8)));
    cfg.default_path_keep_alive_interval(Some(Duration::from_secs(2)));
    ConnPair::builder()
        .with_transport_cfg(cfg)
        .with_routes(ManyToManyRouting::from_routes(
            [(Pair::CLIENT_ADDR, 0), (addr("[::1:2]:1"), 0)],
            [(Pair::SERVER_ADDR, 0), (addr("[::2:2]:1"), 1)],
        ))
        .connect()
}

fn run(pair: &mut ConnPair, duration: Duration) {
    let end = pair.time + duration;
    pair.drive_client();
    pair.drive_server();
    while pair.time < end && pair.advance_time() {
        pair.drive_client();
        pair.drive_server();
    }
}

fn entries(pair: &ConnPair) -> (usize, usize) {
    let client = *pair.client.connections.keys().next().unwrap();
    let server = *pair.server.connections.keys().next().unwrap();
    (
        pair.client.local_cid_paths(client),
        pair.server.local_cid_paths(server),
    )
}

fn events(pair: &mut ConnPair) {
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}
}

/// Opens `rounds` paths to `remote`, ends each one, and compares the endpoint entries.
fn leaves_no_entry(remote: FourTuple, rounds: u32) -> TestResult {
    let mut pair = connect();
    run(&mut pair, Duration::from_secs(1));
    let before = entries(&pair);
    for _ in 0..rounds {
        let id = pair.open_path(Client, remote, PathStatus::Available)?;
        run(&mut pair, Duration::from_secs(1));
        // A path that failed is closed by its idle timeout already.
        let _ = pair.close_path(Client, id, 0u8.into());
        run(&mut pair, Duration::from_secs(20));
        events(&mut pair);
    }
    assert_eq!(pair.paths(Client), [PathId::ZERO]);
    assert_eq!(entries(&pair), before);
    Ok(())
}

#[test]
fn endpoint_keeps_no_entry_for_a_closed_path() -> TestResult {
    leaves_no_entry(FourTuple::from_remote(Pair::SERVER_ADDR), 1000)
}

/// The peer saw the path, but the path never became usable.
#[test]
fn endpoint_keeps_no_entry_for_a_failed_path() -> TestResult {
    leaves_no_entry(FourTuple::from_remote(addr("[::2:2]:1")), 100)
}
