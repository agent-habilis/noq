//! PATH_ABANDON for a path of which no packet arrived.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{net::SocketAddr, time::Duration};

use testresult::TestResult;

use crate::connection::timer::{PathTimer, Timer};
use crate::{
    EndpointConfig, Event, FourTuple, PathEvent, PathId, PathStatus, RandomConnectionIdGenerator,
    Side, Side::*, TransportConfig,
};

use super::util::{ConnPair, ManyToManyRouting, Pair};

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// No route leads here: every packet to it is dropped.
fn dead() -> FourTuple {
    FourTuple::from_remote(addr("[::9:9]:9"))
}

fn good() -> FourTuple {
    FourTuple {
        remote: addr("[::2:2]:1"),
        local_ip: Some(addr("[::1:2]:1").ip()),
    }
}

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
        .with_routes(ManyToManyRouting::simple_symmetric(
            [Pair::CLIENT_ADDR, addr("[::1:2]:1")],
            [Pair::SERVER_ADDR, addr("[::2:2]:1")],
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

fn events(pair: &mut ConnPair, side: Side) -> Vec<PathEvent> {
    let mut found = Vec::new();
    while let Some(event) = pair.poll(side) {
        if let Event::Path(path) = event {
            found.push(path);
        }
    }
    found
}

/// Free path ids of the client. Uses them up.
fn free_ids(pair: &mut ConnPair) -> u32 {
    let mut free = 0;
    while pair
        .open_path(Client, dead(), PathStatus::Available)
        .is_ok()
    {
        free += 1;
    }
    free
}

fn alive(pair: &mut ConnPair) -> bool {
    !pair.is_closed(Client) && !pair.is_closed(Server)
}

/// The paths that the server still allows: its MAX_PATH_ID plus 1, less the gone ids.
fn open_ids(pair: &ConnPair) -> u32 {
    let (max, abandoned, _) = pair.conn(Server).test_path_ids();
    max + 1 - abandoned
}

/// Delivers until the server handled `count` abandons, with the drain timer pending.
fn until_abandoned(pair: &mut ConnPair, count: u32) {
    let max = pair.conn(Server).test_path_ids().0;
    pair.drive_client();
    let deadline = pair.time + Duration::from_secs(5);
    loop {
        pair.drive_server();
        if pair.conn(Server).test_path_ids().1 >= count {
            break;
        }
        assert!(
            pair.advance_time() && pair.time < deadline,
            "the PATH_ABANDON never arrived"
        );
        pair.drive_client();
    }
    assert_eq!(
        pair.conn(Server).test_path_ids().0,
        max + 1,
        "the id is replaced at once"
    );
}

/// The first packet of the path arrives after the PATH_ABANDON for it.
fn late_first_packet(delay: Duration) -> TestResult {
    let mut pair = connect();
    let id = pair.open_path(Client, good(), PathStatus::Available)?;
    pair.drive_client();
    let mut held = Vec::new();
    while let Some((_, packet)) = pair.server.inbound.pop_first() {
        held.push(packet);
    }
    assert!(!held.is_empty());
    pair.close_path(Client, id, 0u8.into())?;
    run(&mut pair, delay);
    let ids = pair.conn(Server).test_path_ids();
    assert_eq!((ids.1, ids.2), (1, 1), "the server handled the unseen path");
    let now = pair.time;
    for packet in held {
        pair.server.inbound.push(now, packet);
    }
    run(&mut pair, Duration::from_secs(20));
    assert!(alive(&mut pair));
    assert_eq!(pair.paths(Server), [PathId::ZERO]);
    assert!(events(&mut pair, Server).is_empty());
    assert_eq!(pair.conn(Server).test_path_ids(), (8, 1, 1));
    assert_eq!(free_ids(&mut pair), 7);
    Ok(())
}

/// Drops all packets to one side for `steps` steps after the client gave the path up.
fn lost_frames(server_blackhole: bool, client_blackhole: bool, steps: u32) -> TestResult {
    let mut pair = connect();
    let id = pair.open_path(Client, dead(), PathStatus::Available)?;
    run(&mut pair, Duration::from_secs(5));
    pair.drive_until_timer(Client, Timer::PerPath(id, PathTimer::PathIdle));
    if client_blackhole {
        // Let the server see the PATH_ABANDON, so that its reply and grant are lost.
        pair.drive_server();
        pair.client.inbound.clear();
    } else {
        pair.server.inbound.clear();
    }
    for _ in 0..steps {
        pair.blackhole_step(server_blackhole, client_blackhole);
    }
    run(&mut pair, Duration::from_secs(20));
    let client = pair.stats(Client);
    let server = pair.stats(Server);
    assert!(if server_blackhole {
        client.frame_tx.path_abandon >= 2
    } else {
        server.frame_tx.path_abandon >= 2
    });
    assert!(alive(&mut pair));
    assert_eq!(pair.paths(Client), [PathId::ZERO]);
    assert_eq!(free_ids(&mut pair), 7);
    Ok(())
}

/// draft-ietf-quic-multipath-21 section 3.4: "When an endpoint receives a PATH_ABANDON
/// frame, it MUST send a corresponding PATH_ABANDON frame, if it has not already done so".
#[test]
fn peer_answers_abandon_of_unseen_path() -> TestResult {
    let mut pair = connect();
    pair.open_path(Client, dead(), PathStatus::Available)?;
    run(&mut pair, Duration::from_secs(20));
    assert_eq!(pair.stats(Server).frame_rx.path_abandon, 1);
    assert_eq!(pair.stats(Server).frame_tx.path_abandon, 1);
    Ok(())
}

/// Each failed open gives its path id back, and paths still open.
#[test]
fn thousand_failed_opens_keep_all_path_ids() -> TestResult {
    let mut pair = connect();
    for open in 1..=1000 {
        pair.open_path(Client, dead(), PathStatus::Available)?;
        run(&mut pair, Duration::from_secs(20));
        assert!(
            events(&mut pair, Server).is_empty(),
            "no event for an unseen path"
        );
        events(&mut pair, Client);
        if open % 50 == 0 {
            let id = pair.open_path(Client, good(), PathStatus::Available)?;
            run(&mut pair, Duration::from_secs(1));
            assert!(events(&mut pair, Client).contains(&PathEvent::Established { id }));
            pair.close_path(Client, id, 0u8.into())?;
            run(&mut pair, Duration::from_secs(5));
            events(&mut pair, Client);
            events(&mut pair, Server);
        }
    }
    assert!(alive(&mut pair));
    assert_eq!(pair.paths(Client), [PathId::ZERO]);
    assert_eq!(pair.paths(Server), [PathId::ZERO]);
    let (max, abandoned, ranges) = pair.conn(Server).test_path_ids();
    assert_eq!((max - abandoned, ranges), (7, 1));
    assert_eq!(free_ids(&mut pair), 7);
    Ok(())
}

/// An id above the maximum closes the connection (draft-ietf-quic-multipath-21 section 4), and 1
/// id grants 1 new id only.
#[test]
fn abandon_above_the_maximum_or_repeated() -> TestResult {
    for above in [8, 1000, u32::MAX] {
        let mut pair = connect();
        pair.conn_mut(Client).test_send_path_abandon([above]);
        run(&mut pair, Duration::from_secs(5));
        let mut code = None;
        while let Some(event) = pair.poll(Server) {
            if let Event::ConnectionLost {
                reason: crate::ConnectionError::TransportError(error),
            } = event
            {
                code = Some(error.code);
            }
        }
        assert_eq!(
            code,
            Some(crate::TransportErrorCode::PROTOCOL_VIOLATION),
            "id {above}"
        );
    }

    let mut pair = connect();
    for _ in 0..100 {
        pair.conn_mut(Client).test_send_path_abandon([3]);
        run(&mut pair, Duration::from_millis(500));
    }
    assert_eq!(
        pair.conn(Server).test_path_ids(),
        (8, 1, 1),
        "1 grant for 1 id"
    );
    pair.conn_mut(Client).test_send_path_abandon([7, 5, 1, 6]);
    run(&mut pair, Duration::from_secs(5));
    assert_eq!(
        pair.conn(Server).test_path_ids(),
        (12, 5, 3),
        "out of order"
    );
    assert!(alive(&mut pair));
    Ok(())
}

/// A repeat for a path that was seen and discarded gets no answer and grants nothing.
#[test]
fn repeated_abandon_of_a_discarded_path_gets_no_answer() -> TestResult {
    let mut pair = connect();
    let id = pair.open_path(Client, good(), PathStatus::Available)?;
    run(&mut pair, Duration::from_secs(1));
    pair.close_path(Client, id, 0u8.into())?;
    run(&mut pair, Duration::from_secs(5));
    let before = pair.conn(Server).test_path_ids();
    let answers = pair.stats(Server).frame_tx.path_abandon;
    let received = pair.stats(Server).frame_rx.path_abandon;
    for _ in 0..50 {
        pair.conn_mut(Client).test_send_path_abandon([id.as_u32()]);
        run(&mut pair, Duration::from_millis(500));
    }
    assert_eq!(pair.conn(Server).test_path_ids(), before);
    assert_eq!(pair.stats(Server).frame_rx.path_abandon, received + 50);
    assert_eq!(pair.stats(Server).frame_tx.path_abandon, answers);
    assert!(alive(&mut pair));
    Ok(())
}

#[test]
fn first_packet_arrives_before_the_grant() -> TestResult {
    late_first_packet(Duration::from_millis(20))
}

#[test]
fn first_packet_arrives_after_the_grant() -> TestResult {
    late_first_packet(Duration::from_secs(30))
}

/// The MAX_PATH_ID that goes out with the reply is lost.
#[test]
fn lost_grant_is_sent_again() -> TestResult {
    let mut pair = connect();
    let id = pair.open_path(Client, dead(), PathStatus::Available)?;
    run(&mut pair, Duration::from_secs(5));
    pair.drive_until_timer(Client, Timer::PerPath(id, PathTimer::PathIdle));
    run(&mut pair, Duration::ZERO);
    let deadline = pair.time + Duration::from_secs(5);
    while pair.conn(Server).test_path_ids().1 == 0 {
        assert!(
            pair.blackhole_step(false, false) && pair.time < deadline,
            "the PATH_ABANDON never arrived"
        );
    }
    pair.drive_server();
    assert_eq!(pair.stats(Server).frame_tx.max_path_id, 1);
    pair.client.inbound.clear();
    run(&mut pair, Duration::from_secs(20));
    let sent = pair.stats(Server).frame_tx.max_path_id;
    assert!(sent >= 2);
    assert!(alive(&mut pair));
    assert_eq!(free_ids(&mut pair), 7);
    Ok(())
}

/// The PATH_ABANDON of the client is lost.
#[test]
fn lost_abandon_is_sent_again() -> TestResult {
    lost_frames(true, false, 4)
}

/// The PATH_ABANDON of the server is lost.
#[test]
fn lost_abandon_reply_is_sent_again() -> TestResult {
    lost_frames(false, true, 4)
}

/// The application sets the same limit while the grant is pending.
#[test]
fn setting_the_limit_before_the_grant_grants_once() -> TestResult {
    let mut pair = connect();
    for round in 1..=3 {
        let from = pair.conn(Server).test_path_ids().1 + 1;
        pair.conn_mut(Client).test_send_path_abandon([from]);
        until_abandoned(&mut pair, round);
        pair.set_max_concurrent_paths(Server, 8)?;
        run(&mut pair, Duration::from_secs(5));
        assert_eq!(open_ids(&pair), 8, "round {round}");
    }
    Ok(())
}

/// A limit that the application lowered stops the grant for an unseen path.
#[test]
fn no_grant_above_a_lowered_limit() -> TestResult {
    let mut pair = connect();
    pair.set_max_concurrent_paths(Server, 4)?;
    pair.conn_mut(Client).test_send_path_abandon([1]);
    run(&mut pair, Duration::from_secs(5));
    assert_eq!(pair.conn(Server).test_path_ids(), (7, 1, 1));
    Ok(())
}

/// The packet with the connection ids of the path is lost.
#[test]
fn lost_connection_ids_of_an_unseen_path_are_not_sent_again() -> TestResult {
    let mut pair = connect();
    pair.set_max_concurrent_paths(Client, 9)?;
    run(&mut pair, Duration::from_secs(1));
    let sent = |pair: &mut ConnPair| pair.stats(Server).frame_tx.path_new_connection_id;
    let before = sent(&mut pair);
    pair.set_max_concurrent_paths(Server, 9)?;
    let deadline = pair.time + Duration::from_secs(5);
    while sent(&mut pair) == before {
        assert!(
            pair.blackhole_step(false, true) && pair.time < deadline,
            "no connection ids for the new path id"
        );
    }
    pair.conn_mut(Client).test_send_path_abandon([8]);
    pair.drive_client();
    let deadline = pair.time + Duration::from_secs(5);
    while pair.conn(Server).test_path_ids().1 == 0 {
        assert!(
            pair.blackhole_step(false, true) && pair.time < deadline,
            "the PATH_ABANDON never arrived"
        );
    }
    let at_abandon = sent(&mut pair);
    run(&mut pair, Duration::from_secs(5));
    let after = sent(&mut pair);
    // Both sides replace id 8 with id 9, so 5 ids go out for path 9 and none for path 8.
    assert_eq!(after, at_abandon + 5);
    assert!(alive(&mut pair));
    Ok(())
}

/// The client gets the PATH_ABANDON of a path that it never saw.
#[test]
fn client_answers_abandon_of_unseen_path() -> TestResult {
    let mut pair = connect();
    pair.conn_mut(Server).test_send_path_abandon([3]);
    run(&mut pair, Duration::from_secs(5));
    assert_eq!(pair.conn(Client).test_path_ids(), (8, 1, 1));
    assert!(pair.stats(Client).frame_tx.path_abandon >= 1);
    assert!(events(&mut pair, Client).is_empty());
    assert!(alive(&mut pair));
    Ok(())
}

/// The connection closes while the 3 PTO timer runs.
#[test]
fn close_while_the_grant_is_pending() -> TestResult {
    for side in [Client, Server] {
        let mut pair = connect();
        pair.conn_mut(Client).test_send_path_abandon([1]);
        until_abandoned(&mut pair, 1);
        let now = pair.time;
        pair.conn_mut(side)
            .close(now, 0u8.into(), bytes::Bytes::new());
        run(&mut pair, Duration::from_secs(60));
        let server = pair.conn(Server);
        assert!(
            server.is_drained(),
            "closer {side:?}, closed {}",
            server.is_closed()
        );
    }
    Ok(())
}

/// Paths that fail with no packet at the peer leave no entry in either endpoint.
#[test]
fn endpoint_keeps_no_entry_for_an_unseen_path() -> TestResult {
    let mut pair = connect();
    let entries = |pair: &ConnPair| {
        let client = *pair.client.connections.keys().next().unwrap();
        let server = *pair.server.connections.keys().next().unwrap();
        (
            pair.client.local_cid_paths(client),
            pair.server.local_cid_paths(server),
        )
    };
    run(&mut pair, Duration::from_secs(1));
    let before = entries(&pair);
    for _ in 0..1000 {
        pair.open_path(Client, dead(), PathStatus::Available)?;
        run(&mut pair, Duration::from_secs(20));
        events(&mut pair, Client);
    }
    assert_eq!(entries(&pair), before);
    Ok(())
}

/// The peer raises its limit after an unseen path above it is gone. The endpoint then makes
/// connection ids for that path again, with sequence numbers from 0. None goes on the wire.
#[test]
fn no_connection_ids_for_a_gone_path_above_the_remote_maximum() -> TestResult {
    let config = |paths| {
        let mut config = TransportConfig {
            initial_rtt: Duration::from_millis(10),
            mtu_discovery_config: None,
            ..Default::default()
        };
        config.max_concurrent_multipath_paths(paths);
        // With no timer in between, a run jumps to the idle timeout of the connection.
        config.keep_alive_interval(Some(Duration::from_secs(2)));
        config
    };
    let mut builder = ConnPair::builder().with_routes(ManyToManyRouting::simple_symmetric(
        [Pair::CLIENT_ADDR],
        [Pair::SERVER_ADDR],
    ));
    builder.server_transport_cfg = config(8);
    builder.client_transport_cfg = config(2);
    let mut pair = builder.connect();
    let server = *pair.server.connections.keys().next().unwrap();

    pair.conn_mut(Client).test_send_path_abandon([5]);
    run(&mut pair, Duration::from_secs(5));
    assert!(alive(&mut pair));
    assert_eq!(pair.conn(Server).test_path_ids().1, 1);
    assert_eq!(pair.server.local_cid_paths(server), 2);

    pair.set_max_concurrent_paths(Client, 8)?;
    run(&mut pair, Duration::from_secs(5));
    assert!(alive(&mut pair));
    assert!(pair.conn(Client).test_has_remote_cids(PathId::from(4u8)));
    assert!(!pair.conn(Client).test_has_remote_cids(PathId::from(5u8)));
    // 8 entries are paths 0 to 8 less path 5: the peer got the answer, and replaced the id.
    assert!(pair.conn(Client).test_has_remote_cids(PathId::from(8u8)));
    assert!(!pair.conn(Client).test_has_remote_cids(PathId::from(9u8)));
    assert_eq!(pair.server.local_cid_paths(server), 8);
    assert!(alive(&mut pair));
    Ok(())
}

/// The peer rotated the connection ids of the path, so this side holds a reset token for it.
#[test]
fn abandon_of_an_unseen_path_removes_its_reset_token() -> TestResult {
    let mut config = TransportConfig {
        initial_rtt: Duration::from_millis(10),
        mtu_discovery_config: None,
        ..Default::default()
    };
    config.max_concurrent_multipath_paths(8);
    config.keep_alive_interval(Some(Duration::from_secs(2)));
    let mut endpoint = EndpointConfig::default();
    endpoint.cid_generator(Arc::new(|| {
        let mut generator = RandomConnectionIdGenerator::default();
        generator.set_lifetime(Duration::from_secs(2));
        Box::new(generator)
    }));
    let mut builder = ConnPair::builder().with_transport_cfg(config).with_routes(
        ManyToManyRouting::simple_symmetric([Pair::CLIENT_ADDR], [Pair::SERVER_ADDR]),
    );
    builder.client_endpoint_cfg = endpoint;
    let mut pair = builder.connect();
    let server = *pair.server.connections.keys().next().unwrap();
    let path = PathId::from(3u8);

    run(&mut pair, Duration::from_secs(5));
    assert!(pair.server.has_reset_token(server, path));
    pair.conn_mut(Client).test_send_path_abandon([3]);
    run(&mut pair, Duration::from_secs(5));
    assert!(!pair.server.has_reset_token(server, path));
    assert!(alive(&mut pair));
    Ok(())
}

/// The answer for an id above the maximum that the peer announced waits for that maximum.
#[test]
fn the_abandon_answer_waits_for_the_maximum_of_the_peer() -> TestResult {
    let config = |paths| {
        let mut config = TransportConfig {
            initial_rtt: Duration::from_millis(10),
            mtu_discovery_config: None,
            ..Default::default()
        };
        config.max_concurrent_multipath_paths(paths);
        config.keep_alive_interval(Some(Duration::from_secs(2)));
        config
    };
    let mut builder = ConnPair::builder().with_routes(ManyToManyRouting::simple_symmetric(
        [Pair::CLIENT_ADDR],
        [Pair::SERVER_ADDR],
    ));
    builder.server_transport_cfg = config(8);
    builder.client_transport_cfg = config(2);
    let mut pair = builder.connect();

    pair.conn_mut(Client).test_send_path_abandon([5]);
    run(&mut pair, Duration::from_secs(5));
    assert!(alive(&mut pair));
    assert_eq!(pair.stats(Client).frame_rx.path_abandon, 0);

    pair.set_max_concurrent_paths(Client, 8)?;
    run(&mut pair, Duration::from_secs(5));
    assert!(alive(&mut pair));
    assert_eq!(pair.stats(Client).frame_rx.path_abandon, 1);
    Ok(())
}

/// A peer that never raises its maximum abandons one new id after the other. The answers held for
/// it stay few, and they keep neither a timer nor the connection.
#[test]
fn held_abandon_answers_are_bounded() -> TestResult {
    let config = |paths| {
        let mut config = TransportConfig {
            initial_rtt: Duration::from_millis(10),
            mtu_discovery_config: None,
            ..Default::default()
        };
        config.max_concurrent_multipath_paths(paths);
        config.keep_alive_interval(Some(Duration::from_secs(2)));
        config
    };
    let mut builder = ConnPair::builder().with_routes(ManyToManyRouting::simple_symmetric(
        [Pair::CLIENT_ADDR],
        [Pair::SERVER_ADDR],
    ));
    builder.server_transport_cfg = config(4);
    builder.client_transport_cfg = config(2);
    let mut pair = builder.connect();

    for _ in 0..20 {
        let (max, _, _) = pair.conn(Server).test_path_ids();
        pair.conn_mut(Client).test_send_path_abandon(2..=max);
        run(&mut pair, Duration::from_secs(2));
    }
    assert!(alive(&mut pair));
    let (max, _, _) = pair.conn(Server).test_path_ids();
    assert!(max > 10, "the ids went on: {max}");
    assert_eq!(pair.conn(Server).test_held_path_abandons(), 4);

    pair.close(Server, 0, b"done");
    pair.drive();
    assert!(pair.is_drained(Server));
    assert!(pair.is_drained(Client));
    Ok(())
}

const SLOW: Duration = Duration::from_millis(500);

fn slow_pair(paths: u32, latency: Duration) -> ConnPair {
    let mut config = TransportConfig {
        initial_rtt: latency * 2,
        mtu_discovery_config: None,
        ..Default::default()
    };
    config.max_concurrent_multipath_paths(paths);
    config.keep_alive_interval(Some(Duration::from_secs(2)));
    // `with_latency` has no effect on routes that are set after it.
    let mut routes = ManyToManyRouting::simple_symmetric(
        [Pair::CLIENT_ADDR, addr("[::1:2]:1")],
        [Pair::SERVER_ADDR, addr("[::2:2]:1")],
    );
    routes.set_latency(latency);
    ConnPair::builder()
        .with_transport_cfg(config)
        .with_routes(routes)
        .connect()
}

/// Runs for `duration` of simulated time, with no step past its end.
fn run_for(pair: &mut ConnPair, duration: Duration) {
    let end = pair.time + duration;
    while pair.time < end {
        pair.drive_client();
        pair.drive_server();
        pair.time += Duration::from_millis(1);
    }
}

/// Every free id is taken by a path that the peer never sees. The open that waits for an id runs
/// 2 round trips after those paths are given up, and not 3 PTO later.
#[test]
fn ids_of_unseen_paths_are_replaced_at_once() -> TestResult {
    let mut pair = slow_pair(7, SLOW);
    run_for(&mut pair, Duration::from_secs(5));
    let mut unseen = Vec::new();
    for _ in 0..6 {
        unseen.push(pair.open_path(Client, dead(), PathStatus::Available)?);
    }
    assert!(
        pair.open_path(Client, good(), PathStatus::Available)
            .is_err()
    );

    for id in unseen {
        pair.close_path(Client, id, 0u8.into())?;
    }
    // 2 round trips, first for the new path id and then for its connection ids, and a margin that
    // is far below a drain of 3 PTO.
    run_for(&mut pair, SLOW * 5);
    pair.open_path(Client, good(), PathStatus::Available)?;
    assert!(alive(&mut pair));
    Ok(())
}

/// A peer that abandons each new id at once makes this side keep state for at most twice the
/// path limit.
#[test]
fn draining_unseen_paths_are_bounded() -> TestResult {
    let limit = 4;
    let mut pair = slow_pair(limit, Duration::from_millis(10));
    let server = *pair.server.connections.keys().next().unwrap();
    let mut most = 0;
    for _ in 0..100 {
        let (max, _, _) = pair.conn(Server).test_path_ids();
        pair.conn_mut(Client).test_send_path_abandon(1..=max);
        run_for(&mut pair, Duration::from_millis(25));
        most = most.max(pair.server.local_cid_paths(server));
    }
    assert!(alive(&mut pair));
    assert!(most <= 2 * limit as usize, "state for {most} paths");
    Ok(())
}

/// A late packet of an abandoned path causes no stateless reset, also when the id of the path was
/// replaced already. The path keeps its connection ids for 3 PTO.
#[test]
fn late_packet_of_an_abandoned_path_causes_no_stateless_reset() -> TestResult {
    let latency = Duration::from_millis(10);
    let mut pair = slow_pair(8, latency);
    let id = pair.open_path(Client, good(), PathStatus::Available)?;
    pair.drive_client();
    let mut held = Vec::new();
    while let Some((_, packet)) = pair.server.inbound.pop_first() {
        held.push(packet);
    }
    assert!(!held.is_empty());
    pair.close_path(Client, id, 0u8.into())?;
    run_for(&mut pair, latency * 3);
    assert_eq!(pair.conn(Server).test_path_ids().1, 1);

    let answers = |pair: &mut ConnPair| {
        pair.server.outbound.clear();
        let now = pair.time;
        for packet in &held {
            pair.server.inbound.push(now, packet.clone());
        }
        // A stateless reset is an answer of the endpoint. The connection sends nothing here.
        pair.server.drive_incoming(now);
        pair.server.outbound.len()
    };
    assert_eq!(answers(&mut pair), 0, "while the path drains");
    run_for(&mut pair, Duration::from_secs(5));
    assert!(answers(&mut pair) > 0, "the control: the ids are gone now");
    Ok(())
}
