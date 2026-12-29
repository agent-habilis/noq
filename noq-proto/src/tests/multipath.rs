//! Tests for multipath

use std::net::{Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use assert_matches::assert_matches;
use testresult::TestResult;
use tracing::info;

use crate::{
    ClientConfig, ConnectionHandle, ConnectionId, ConnectionIdGenerator, Endpoint, EndpointConfig,
    FourTuple, IdleTimeout, Instant, LOCAL_CID_COUNT, NetworkChangeHint, PathId, PathStatus,
    RandomConnectionIdGenerator, ServerConfig, Side::*, TransportConfig, cid_queue::CidQueue,
};
use crate::{
    ClosePathError, ConnectionError, Dir, Event, PathAbandonReason, PathError, PathEvent,
    StreamEvent, TransportErrorCode, n0_nat_traversal,
};

use super::util::{
    ConnPair, MAX_MULTIPATH_PATHS, ManyToManyRouting, Pair, SimpleFirewallRouting, client_config,
    min_opt, server_config, subscribe,
};

const MAX_PATHS: u32 = 3;

#[test]
fn non_zero_length_cids() {
    let _guard = subscribe();
    let multipath_transport_cfg = Arc::new(TransportConfig {
        max_concurrent_multipath_paths: NonZeroU32::new(3 as _),
        // Assume a low-latency connection so pacing doesn't interfere with the test
        initial_rtt: Duration::from_millis(10),
        ..TransportConfig::default()
    });
    let server_cfg = Arc::new(ServerConfig {
        transport: multipath_transport_cfg.clone(),
        ..server_config()
    });
    let server = Endpoint::new(Default::default(), Some(server_cfg), true);

    struct ZeroLenCidGenerator;

    impl ConnectionIdGenerator for ZeroLenCidGenerator {
        fn generate_cid(&mut self) -> ConnectionId {
            ConnectionId::new(&[])
        }

        fn cid_len(&self) -> usize {
            0
        }

        fn cid_lifetime(&self) -> Option<Duration> {
            None
        }
    }

    let mut ep_config = EndpointConfig::default();
    ep_config.cid_generator(Arc::new(|| Box::new(ZeroLenCidGenerator)));
    let client = Endpoint::new(Arc::new(ep_config), None, true);

    let mut pair = Pair::new_from_endpoint(client, server);
    let client_cfg = ClientConfig {
        transport: multipath_transport_cfg,
        ..client_config()
    };
    pair.begin_connect(client_cfg);
    pair.drive();
    let accept_err = pair
        .server
        .accepted
        .take()
        .expect("server didn't try connecting")
        .expect_err("server did not raise error for connection");
    match accept_err {
        crate::ConnectionError::TransportError(error) => {
            assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);
        }
        _ => panic!("Not a TransportError"),
    }
}

#[test]
fn path_acks() {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let stats = pair.stats(Client);
    assert!(stats.frame_rx.path_acks > 0);
    assert!(stats.frame_tx.path_acks > 0);
}

#[test]
fn path_status() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let prev_status = pair.set_path_status(Client, PathId::ZERO, PathStatus::Backup)?;
    assert_eq!(prev_status, PathStatus::Available);

    // Send the frame to the server
    pair.drive();

    assert_eq!(
        pair.remote_path_status(Server, PathId::ZERO),
        Some(PathStatus::Backup)
    );

    let client_stats = pair.stats(Client);
    assert_eq!(client_stats.frame_tx.path_status_available, 0);
    assert_eq!(client_stats.frame_tx.path_status_backup, 1);
    assert_eq!(client_stats.frame_rx.path_status_available, 0);
    assert_eq!(client_stats.frame_rx.path_status_backup, 0);

    let server_stats = pair.stats(Server);
    assert_eq!(server_stats.frame_tx.path_status_available, 0);
    assert_eq!(server_stats.frame_tx.path_status_backup, 0);
    assert_eq!(server_stats.frame_rx.path_status_available, 0);
    assert_eq!(server_stats.frame_rx.path_status_backup, 1);
    Ok(())
}

#[test]
fn path_close_last_path() {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Closing the last path via the local API is not allowed.
    // Use Connection::close() to end the connection instead.
    assert_matches!(
        pair.close_path(Client, PathId::ZERO, 0u8.into()),
        Err(ClosePathError::LastOpenPath)
    );

    // Connection should still be alive
    assert!(!pair.is_closed(Client));
    assert!(!pair.is_closed(Server));
}

#[test]
fn cid_issued_multipath() {
    let _guard = subscribe();
    const ACTIVE_CID_LIMIT: u64 = CidQueue::LEN as _;
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let client_stats = pair.stats(Client);
    dbg!(&client_stats);

    // The client does not send NEW_CONNECTION_ID frames when multipath is enabled as they
    // are all sent after the handshake is completed.
    assert_eq!(client_stats.frame_tx.new_connection_id, 0);
    assert_eq!(
        client_stats.frame_tx.path_new_connection_id,
        MAX_PATHS as u64 * ACTIVE_CID_LIMIT
    );

    // The server sends NEW_CONNECTION_ID frames before the handshake is completed.
    // Multipath is only enabled *after* the handshake completes.  The first server-CID is
    // not issued but assigned by the client and changed by the server.
    assert_eq!(
        client_stats.frame_rx.new_connection_id,
        ACTIVE_CID_LIMIT - 1
    );
    assert_eq!(
        client_stats.frame_rx.path_new_connection_id,
        (MAX_PATHS - 1) as u64 * ACTIVE_CID_LIMIT
    );
}

#[test]
fn multipath_cid_rotation() {
    let _guard = subscribe();
    const CID_TIMEOUT: Duration = Duration::from_secs(2);

    let cid_generator_factory: fn() -> Box<dyn ConnectionIdGenerator> =
        || Box::new(*RandomConnectionIdGenerator::new(8).set_lifetime(CID_TIMEOUT));

    // Only test cid rotation on server side to have a clear output trace
    let mut pair = ConnPair::builder()
        .enable_multipath()
        .with_server_endpoint_cfg(EndpointConfig {
            connection_id_generator_factory: Arc::new(cid_generator_factory),
            ..Default::default()
        })
        .connect();

    let mut round: u64 = 1;
    let mut stop = pair.time;
    let end = pair.time + 5 * CID_TIMEOUT;

    let mut active_cid_num = CidQueue::LEN as u64 + 1;
    active_cid_num = active_cid_num.min(LOCAL_CID_COUNT);
    let mut left_bound = 0;
    let mut right_bound = active_cid_num - 1;

    while pair.time < end {
        stop += CID_TIMEOUT;
        // Run a while until PushNewCID timer fires
        while pair.time < stop {
            if !pair.step()
                && let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup())
            {
                pair.time = time;
            }
        }
        info!(
            "Checking active cid sequence range before {:?} seconds",
            round * CID_TIMEOUT.as_secs()
        );
        let _bound = (left_bound, right_bound);
        for path_id in 0..MAX_PATHS {
            assert_matches!(pair.conn(Server).active_local_path_cid_seq(path_id), _bound);
        }
        round += 1;
        left_bound += active_cid_num;
        right_bound += active_cid_num;
        pair.drive_server();
    }

    let stats = pair.stats(Server);

    // Server sends CIDs for PathId::ZERO before multipath is negotiated.
    assert_eq!(stats.frame_tx.new_connection_id, (CidQueue::LEN - 1) as u64);

    // For the first batch the PathId::ZERO CIDs have already been sent.
    let initial_batch: u64 = (MAX_PATHS - 1) as u64 * CidQueue::LEN as u64;
    // Each round expires all CIDs, so they all get re-issued.
    let each_round: u64 = MAX_PATHS as u64 * CidQueue::LEN as u64;
    // The final round only pushes one set of CIDs with expires_before, the round is not run
    // to completion to wait for the expiry messages from the client.
    let final_round: u64 = MAX_PATHS as u64;
    let path_new_cids = initial_batch + (round - 2) * each_round + final_round;
    debug_assert_eq!(path_new_cids, 73);
    assert_eq!(stats.frame_tx.path_new_connection_id, path_new_cids);

    // We don't retire any CIDs before multipath is negotiated.
    assert_eq!(stats.frame_tx.retire_connection_id, 0);

    // Server expires the CID of the initial sent by the client.
    assert_eq!(stats.frame_tx.path_retire_connection_id, 1);

    // Client only sends CIDs after multipath is negotiated.
    assert_eq!(stats.frame_rx.new_connection_id, 0);

    // Client does not expire CIDs, only the initial set for all the paths.
    assert_eq!(
        stats.frame_rx.path_new_connection_id,
        MAX_PATHS as u64 * CidQueue::LEN as u64
    );
    assert_eq!(stats.frame_rx.retire_connection_id, 0);

    // Test stops before last batch of retirements is sent.
    let path_retire_cids = MAX_PATHS as u64 * CidQueue::LEN as u64 * (round - 2);
    debug_assert_eq!(path_retire_cids, 60);
    assert_eq!(stats.frame_rx.path_retire_connection_id, path_retire_cids);
}

#[test]
fn issue_max_path_id() -> TestResult {
    let _guard = subscribe();

    // We enable multipath but initially do not allow any paths to be opened.
    // The client is allowed to create more paths immediately.
    let mut builder = ConnPair::builder().enable_multipath();
    builder
        .server_transport_cfg
        .max_concurrent_multipath_paths(1);
    let mut pair = builder.connect();

    pair.drive();
    info!("connected");

    // Server should only have sent NEW_CONNECTION_ID frames for now.
    let server_new_cids = CidQueue::LEN as u64 - 1;
    let mut server_path_new_cids = 0;
    let stats = pair.stats(Server);
    assert_eq!(stats.frame_tx.max_path_id, 0);
    assert_eq!(stats.frame_tx.new_connection_id, server_new_cids);
    assert_eq!(stats.frame_tx.path_new_connection_id, server_path_new_cids);

    // Client should have sent PATH_NEW_CONNECTION_ID frames for PathId::ZERO.
    let client_new_cids = 0;
    let mut client_path_new_cids = CidQueue::LEN as u64;
    assert_eq!(stats.frame_rx.new_connection_id, client_new_cids);
    assert_eq!(stats.frame_rx.path_new_connection_id, client_path_new_cids);

    // Server increases MAX_PATH_ID.
    pair.set_max_concurrent_paths(Server, MAX_PATHS)?;
    pair.drive();
    let stats = pair.stats(Server);

    // Server should have sent MAX_PATH_ID and new CIDs
    server_path_new_cids += (MAX_PATHS as u64 - 1) * CidQueue::LEN as u64;
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_tx.new_connection_id, server_new_cids);
    assert_eq!(stats.frame_tx.path_new_connection_id, server_path_new_cids);

    // Client should have sent CIDs for new paths
    client_path_new_cids += (MAX_PATHS as u64 - 1) * CidQueue::LEN as u64;
    assert_eq!(stats.frame_rx.new_connection_id, client_new_cids);
    assert_eq!(stats.frame_rx.path_new_connection_id, client_path_new_cids);

    Ok(())
}

/// A copy of [`issue_max_path_id`], but reordering the `MAX_PATH_ID` frame
/// that's sent from the server to the client, so that some `NEW_CONNECTION_ID`
/// frames arrive with higher path IDs than the most recently received
/// `MAX_PATH_ID` frame on the client side.
#[test]
fn issue_max_path_id_reordered() -> TestResult {
    let _guard = subscribe();

    // We enable multipath but initially do not allow any paths to be opened.
    // The client is allowed to create more paths immediately.
    let mut builder = ConnPair::builder().enable_multipath();
    builder
        .server_transport_cfg
        .max_concurrent_multipath_paths(1);
    let mut pair = builder.connect();

    pair.drive();
    info!("connected");

    // Server should only have sent NEW_CONNECTION_ID frames for now.
    let server_new_cids = CidQueue::LEN as u64 - 1;
    let mut server_path_new_cids = 0;
    let stats = pair.stats(Server);
    assert_eq!(stats.frame_tx.max_path_id, 0);
    assert_eq!(stats.frame_tx.new_connection_id, server_new_cids);
    assert_eq!(stats.frame_tx.path_new_connection_id, server_path_new_cids);

    // Client should have sent PATH_NEW_CONNECTION_ID frames for PathId::ZERO.
    let client_new_cids = 0;
    let mut client_path_new_cids = CidQueue::LEN as u64;
    assert_eq!(stats.frame_rx.new_connection_id, client_new_cids);
    assert_eq!(stats.frame_rx.path_new_connection_id, client_path_new_cids);

    // Server increases MAX_PATH_ID, but we reorder the frame
    pair.set_max_concurrent_paths(Server, MAX_PATHS)?;
    pair.drive_server();
    // reorder the frames on the incoming side
    pair.reorder_inbound(Client);
    pair.drive();
    let stats = pair.stats(Server);

    // Server should have sent MAX_PATH_ID and new CIDs
    server_path_new_cids += (MAX_PATHS as u64 - 1) * CidQueue::LEN as u64;
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_tx.new_connection_id, server_new_cids);
    assert_eq!(stats.frame_tx.path_new_connection_id, server_path_new_cids);

    // Client should have sent CIDs for new paths
    client_path_new_cids += (MAX_PATHS as u64 - 1) * CidQueue::LEN as u64;
    assert_eq!(stats.frame_rx.new_connection_id, client_new_cids);
    assert_eq!(stats.frame_rx.path_new_connection_id, client_path_new_cids);

    Ok(())
}

#[test]
fn open_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let server_addr = pair.routes.public_server_addr();
    let path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );

    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );
    Ok(())
}

#[test]
fn open_path_key_update() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let server_addr = pair.routes.public_server_addr();
    let path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;

    // Do a key-update at the same time as opening the new path.
    pair.force_key_update(Client);

    pair.drive();
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );

    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );
    Ok(())
}

/// Client starts opening a path but the server fails to validate the path
///
/// The client should receive an event closing the path.
#[test]
fn open_path_validation_fails_server_side() -> TestResult {
    let _guard = subscribe();
    let client_addr_two = "[::1:2]:1".parse()?;
    let server_addr_two = "[::2:2]:1".parse()?;
    let mut builder = ConnPair::builder()
        .enable_multipath()
        .disable_mtud_discovery()
        .with_routes(
            // server_addr_two can send to client_addr_two, but the reverse is broken.
            ManyToManyRouting::from_routes(
                [(Pair::CLIENT_ADDR, 0), (client_addr_two, 1)],
                [(Pair::SERVER_ADDR, 0), (server_addr_two, 0)],
            ),
        );
    builder
        .server_transport_cfg
        .default_path_max_idle_timeout(Some(Duration::from_secs(8)));
    builder
        .client_transport_cfg
        .default_path_max_idle_timeout(Some(Duration::from_secs(8)));
    let mut pair = builder.connect();

    // Open a path from ::1:2 to ::2:2. Client datagrams will arrive from ::1:2 which is not
    // allowed so they will be dropped.
    let network_path = FourTuple {
        remote: server_addr_two,
        local_ip: Some(client_addr_two.ip()),
    };
    let path_id = pair.open_path(Client, network_path, PathStatus::Available)?;

    info!("client opens path, drive to just before idle");
    pair.drive();

    info!("manual keep-alive of PathId::ZERO");
    pair.ping_path(Client, PathId::ZERO)?;
    pair.drive();

    info!("advancing time to past client path {path_id} idle");
    pair.advance_time();
    pair.drive();

    // The client gave up first and timed out.
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Abandoned { id, reason: PathAbandonReason::TimedOut  }))
            if id == path_id
    );
    // The server sees a closed path being abandoned, never emits this to the application.
    assert_matches!(pair.poll(Server), None);
    Ok(())
}

/// client starts opening a path but the client fails to validate the path
///
/// The server should receive an event close the path
#[test]
fn open_path_validation_fails_client_side() -> TestResult {
    let _guard = subscribe();
    let client_addr_two = "[::1:2]:1".parse()?;
    let server_addr_two = "[::2:2]:1".parse()?;
    let mut builder = ConnPair::builder()
        .enable_multipath()
        .disable_mtud_discovery()
        .with_routes(
            // client_addr_two can send to server_addr_two, but the reverse is broken.
            ManyToManyRouting::from_routes(
                [(Pair::CLIENT_ADDR, 0), (client_addr_two, 0)],
                [(Pair::SERVER_ADDR, 0), (server_addr_two, 1)],
            ),
        );
    builder
        .server_transport_cfg
        .default_path_max_idle_timeout(Some(Duration::from_secs(30)));
    builder
        .client_transport_cfg
        .default_path_max_idle_timeout(Some(Duration::from_secs(30)));
    let mut pair = builder.connect();

    // Open a path from ::1:2 to ::2:2. Client datagrams can be routed. Server datagrams
    // will arrive at ::1:2 from ::2:2, but only ::2:1 is allowed to send to ::1:2, so
    // server datagrams will be dropped.
    let network_path = FourTuple {
        remote: server_addr_two,
        local_ip: None,
    };
    let path_id = pair.open_path(Client, network_path, PathStatus::Available)?;

    info!("client opens path, drive to just before idle");
    pair.drive();

    info!("manual keep-alive of PathId::ZERO");
    pair.ping_path(Client, PathId::ZERO)?;

    info!("drive past new path idle");
    pair.drive();

    // The client gave up first and timed out.
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Abandoned { id, reason: PathAbandonReason::TimedOut  }))
            if id == path_id
    );
    // Server would also fail to validate, but the client already abandoned.
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Abandoned {
            id,
            reason: PathAbandonReason::RemoteAbandoned { .. }
        }))
        if id == path_id
    );
    Ok(())
}

/// Client opens a path, then abandons, then calls open_path_ensure.
///
/// In the end there should be an open path.
#[test]
fn open_path_ensure_after_abandon() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();
    let mut second_client_addr = pair.routes.as_basic().client_addr;
    let mut second_server_addr = pair.routes.as_basic().server_addr;
    second_client_addr.set_port(second_client_addr.port() + 1);
    second_server_addr.set_port(second_server_addr.port() + 1);
    pair.routes = ManyToManyRouting::simple_symmetric(
        [pair.routes.as_basic().client_addr, second_client_addr],
        [pair.routes.as_basic().server_addr, second_server_addr],
    )
    .into();

    let second_path = FourTuple {
        local_ip: Some(second_client_addr.ip()),
        remote: second_server_addr,
    };

    info!("opening path 1");
    let path_id = pair.open_path(Client, second_path, PathStatus::Available)?;
    pair.drive();

    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );

    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );

    info!("closing path {path_id}");
    pair.close_path(Client, path_id, 0u8.into())?;
    pair.drive();

    // The path should be closed:
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Abandoned {
            id,
            reason: PathAbandonReason::ApplicationClosed { error_code }
        }))
            if id == path_id && error_code == 0u8.into()
    );

    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Abandoned {
            id,
            reason: PathAbandonReason::RemoteAbandoned { error_code }
        }))
            if id == path_id && error_code == 0u8.into()
    );

    pair.drive();

    // The path should be discarded:
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Discarded { id, .. })) if id == path_id
    );

    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Discarded { id, .. })) if id == path_id
    );

    info!("opening path 2");
    let (path_id, existed) = pair.open_path_ensure(Client, second_path, PathStatus::Available)?;
    pair.drive();

    assert!(!existed);

    // The path should have been opened:
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );

    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );
    Ok(())
}

#[test]
fn close_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let server_addr = pair.routes.public_server_addr();
    let path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();
    assert_ne!(path_id, PathId::ZERO);

    let stats0 = pair.stats(Client);
    assert_eq!(stats0.frame_tx.path_abandon, 0);
    assert_eq!(stats0.frame_rx.path_abandon, 0);
    assert_eq!(stats0.frame_tx.max_path_id, 0);
    assert_eq!(stats0.frame_rx.max_path_id, 0);

    info!("closing path 0");
    pair.close_path(Client, PathId::ZERO, 0u8.into())?;
    pair.drive();

    let stats1 = pair.stats(Client);
    assert_eq!(stats1.frame_tx.path_abandon, 1);
    assert_eq!(stats1.frame_rx.path_abandon, 1);
    assert_eq!(stats1.frame_tx.max_path_id, 1);
    assert_eq!(stats1.frame_rx.max_path_id, 1);
    assert!(stats1.frame_tx.path_new_connection_id > stats0.frame_tx.path_new_connection_id);
    assert!(stats1.frame_rx.path_new_connection_id > stats0.frame_rx.path_new_connection_id);
    Ok(())
}

/// Regression: We never emit [`PathEvent::Established`] after [`PathEvent::Abandoned`].
///
/// It may happen that a PATH_RESPONSE validating a path is received after a
/// PATH_ABANDON (due to reordering or the different path latencies). We used to
/// emit a [`PathEvent::Establish`] *after* [`PathEvent::Abandoned`], which makes
/// no sense. This was fixed, and this test ensures that this doesn't happen again.
#[test]
fn no_establish_after_abandon() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let server_addr = pair.routes.public_server_addr();
    let path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    assert_ne!(path_id, PathId::ZERO);

    // Client sends PATH_CHALLENGE
    pair.drive_client();
    pair.advance_time();
    // Server receives PATH_CHALLENGE and replies with PATH_RESPONSE and its
    // own PATH_CHALLENGE. Server has *not* validated the path yet.
    pair.drive_server();
    pair.advance_time();
    // Client receives PATH_RESPONSE and PATH_CHALLENGE. It has now validated
    // the path, and sends a PATH_RESPONSE. We hold back the packet containing
    // the PATH_RESPONSE.
    pair.drive_client();
    let withheld: Vec<_> = pair.server.inbound.drain().collect();
    assert!(
        !withheld.is_empty(),
        "expected the client's PATH_RESPONSE to be in flight"
    );

    // Now abandon the path on the client and deliver the PATH_ABANDON frame to
    // the server.
    pair.close_path(Client, path_id, 0u8.into())?;
    pair.advance_time();
    pair.drive_client();
    pair.drive_server();

    // Now deliver the withheld PATH_RESPONSE. It validates the *already
    // abandoned* path.
    let now = pair.time;
    for (_, pkt) in withheld {
        pair.server.inbound.push(now, pkt);
    }
    pair.advance_time();
    pair.drive_client();
    pair.drive_server();

    // On the client, we get Established and then Abandoned
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id }))
        if id == path_id
    );
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Abandoned {
            id,
            reason: PathAbandonReason::ApplicationClosed { .. }
        }))
        if id == path_id
    );
    assert_matches!(pair.poll(Client), None);

    // Server only gets a PathEvent::Abandoned. This is the actual regression test:
    // Before the fix, we would get a PathEvent::Established after Abandoned.
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Abandoned {
            id,
            reason: PathAbandonReason::RemoteAbandoned { .. }
        }))
        if id == path_id
    );
    assert_matches!(pair.poll(Server), None);

    Ok(())
}

/// A path that the peer never saw gives its id back when it is abandoned.
///
/// The peer answers the PATH_ABANDON as for a path that it has, so both sides drop the state of
/// the path and allow a new id.
#[test]
fn a_path_that_the_peer_never_saw_gives_its_id_back() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();
    let (client_addr, server_addr) = {
        let routes = pair.routes.as_basic();
        (routes.client_addr, routes.server_addr)
    };
    pair.routes = ManyToManyRouting::simple_symmetric([client_addr], [server_addr]).into();
    let nobody = FourTuple::from_remote("[::9:9]:1".parse()?);
    let cids = pair.server.known_cids();

    for n in 0..2 * MAX_MULTIPATH_PATHS {
        let path_id = pair.open_path(Client, nobody, PathStatus::Available);
        let path_id = path_id.unwrap_or_else(|err| panic!("path {n} gets an id: {err}"));
        pair.drive_client();
        pair.close_path(Client, path_id, 0u8.into())?;
        pair.drive();
        assert_matches!(
            pair.poll(Client),
            Some(Event::Path(PathEvent::Abandoned { id, .. })) if id == path_id
        );
        assert_matches!(
            pair.poll(Client),
            Some(Event::Path(PathEvent::Discarded { id, .. })) if id == path_id
        );
        assert_matches!(pair.poll(Server), None);
        assert_eq!(pair.server.known_cids(), cids, "path {n}: the CIDs move on");
    }

    let network_path = FourTuple::from_remote(server_addr);
    let path_id = pair.open_path(Client, network_path, PathStatus::Available)?;
    pair.drive();
    for side in [Client, Server] {
        assert_matches!(
            pair.poll(side),
            Some(Event::Path(PathEvent::Established { id })) if id == path_id
        );
    }
    Ok(())
}

/// A peer can abandon each path id that it may use, and no more until the first ones are drained.
#[test]
fn the_ids_of_paths_that_never_opened_limit_the_abandons_of_a_peer() -> TestResult {
    let _guard = subscribe();
    for (more, allowed) in [(0, true), (1, false)] {
        let mut pair = ConnPair::builder().enable_multipath().connect();
        for id in 1..MAX_MULTIPATH_PATHS + more {
            pair.conn_mut(Client).send_path_abandon(PathId::from(id));
        }
        pair.drive_client();
        pair.advance_time();
        pair.drive_server();
        assert_eq!(!pair.is_closed(Server), allowed, "{more} above the limit");
        pair.drive();
        if !allowed {
            assert_matches!(
                pair.poll(Server),
                Some(Event::ConnectionLost { reason: ConnectionError::TransportError(error) })
                    if error.code == TransportErrorCode::PROTOCOL_VIOLATION
            );
        }
    }
    Ok(())
}

/// The number of path IDs above 0 that the client may use at the start.
const FIRST_PATH_IDS: u32 = MAX_MULTIPATH_PATHS - 1;

/// More than the time in which an abandoned path is drained.
const DRAINED: Duration = Duration::from_secs(5);

/// The client abandons a path that never opened, and gets nothing from the server for `time`.
fn abandon_with_no_reply(pair: &mut ConnPair, path_id: u32, time: Duration) {
    pair.conn_mut(Client)
        .send_path_abandon(PathId::from(path_id));
    for wait in [Duration::ZERO, time] {
        pair.time += wait;
        pair.drive_client();
        pair.advance_time();
        pair.drive_server();
        pair.client.inbound.clear();
    }
}

/// A pair with no idle timeout, whose client allows the server more path IDs than it gets.
fn pair_that_waits() -> ConnPair {
    let mut builder = ConnPair::builder().enable_multipath();
    builder.server_transport_cfg.max_idle_timeout = None;
    builder.client_transport_cfg.max_idle_timeout = None;
    builder
        .client_transport_cfg
        .max_concurrent_multipath_paths(MAX_MULTIPATH_PATHS * 3);
    let mut pair = builder.connect();
    pair.drive();
    pair
}

/// A pair whose server cannot validate the address of the client, so the PATH_ABANDON for each path
/// ID that the client may use waits there.
fn pair_with_abandons_that_wait() -> ConnPair {
    let mut pair = pair_that_waits();
    pair.routes.as_basic_mut().passive_migration(Client);
    for path_id in 1..=FIRST_PATH_IDS {
        abandon_with_no_reply(&mut pair, path_id, DRAINED);
        assert!(!pair.is_closed(Server), "the client may use {path_id}");
    }
    pair
}

/// A path ID that ended gives no new one while the PATH_ABANDON for it waits to be sent.
#[test]
fn an_abandon_that_waits_gives_no_new_path_id() -> TestResult {
    let _guard = subscribe();
    let mut pair = pair_with_abandons_that_wait();
    abandon_with_no_reply(&mut pair, FIRST_PATH_IDS + 1, DRAINED);
    assert!(pair.is_closed(Server), "the server allowed one more ID");
    while let Some(event) = pair.poll(Server) {
        if let Event::ConnectionLost { reason } = event {
            assert_matches!(
                reason,
                ConnectionError::TransportError(error)
                    if error.code == TransportErrorCode::PROTOCOL_VIOLATION
            );
            return Ok(());
        }
    }
    panic!("the server tells why it closed the connection");
}

/// The client gets the new path IDs as soon as the server can send again: one for each that ended.
#[test]
fn an_abandon_that_is_sent_gives_a_new_path_id() -> TestResult {
    let _guard = subscribe();
    let mut pair = pair_with_abandons_that_wait();
    pair.routes.as_basic_mut().passive_migration(Client);
    pair.ping(Client);
    pair.drive();
    let network_path = FourTuple::from_remote(pair.routes.public_server_addr());
    for n in 1..=FIRST_PATH_IDS {
        let path_id = pair.open_path(Client, network_path, PathStatus::Available)?;
        assert_eq!(path_id, PathId::from(FIRST_PATH_IDS + n));
        pair.drive();
    }
    let more = pair.open_path(Client, network_path, PathStatus::Available);
    assert_eq!(more, Err(PathError::MaxPathIdReached));
    Ok(())
}

/// The client may use each path ID that it got, also while a later PATH_ABANDON waits.
#[test]
fn an_abandon_that_waits_takes_no_path_id_back() -> TestResult {
    let _guard = subscribe();
    let mut pair = pair_that_waits();
    pair.conn_mut(Client).send_path_abandon(PathId::from(1u8));
    pair.drive();
    pair.time += DRAINED;
    pair.drive();
    let new = FIRST_PATH_IDS + 1;

    pair.routes.as_basic_mut().passive_migration(Client);
    for path_id in 2..=new {
        abandon_with_no_reply(&mut pair, path_id, Duration::ZERO);
        assert!(!pair.is_closed(Server), "the client may use {path_id}");
    }
    Ok(())
}

/// The endpoint forgets the reset token of a path that the peer abandoned, also if the path never
/// opened here.
#[test]
fn a_path_that_never_opened_leaves_no_reset_token() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();
    pair.drive();
    let before = pair.server.known_reset_tokens();
    let ended = PathId::from(1u8);
    let now = pair.time;
    pair.conn_mut(Client).rotate_local_cid(ended, 1, now);
    pair.drive();
    assert_eq!(
        pair.server.known_reset_tokens(),
        before + 1,
        "the path has a token"
    );

    pair.conn_mut(Client).send_path_abandon(ended);
    pair.drive();
    assert_eq!(pair.server.known_reset_tokens(), before);
    Ok(())
}

/// The paths of the client after path 1 ended and the server set its limit again before the drain of
/// that path ended.
fn paths_after_one_ended(opened: bool) -> TestResult<Vec<PathId>> {
    let mut builder = ConnPair::builder().enable_multipath();
    builder
        .client_transport_cfg
        .max_concurrent_multipath_paths(MAX_PATHS * 3);
    let mut pair = builder.connect();
    let network_path = FourTuple::from_remote(pair.routes.public_server_addr());
    let ended = PathId::from(1u8);
    if opened {
        pair.open_path(Client, network_path, PathStatus::Available)?;
        pair.drive();
        pair.close_path(Server, ended, 0u8.into())?;
    } else {
        pair.conn_mut(Client).send_path_abandon(ended);
        pair.drive_client();
        pair.advance_time();
        pair.drive_server();
    }
    pair.set_max_concurrent_paths(Server, MAX_PATHS)?;
    pair.drive();
    pair.time += Duration::from_secs(5);
    pair.drive();

    let mut paths = vec![PathId::ZERO];
    let refusal = loop {
        match pair.open_path(Client, network_path, PathStatus::Available) {
            Ok(path_id) => paths.push(path_id),
            Err(err) => break err,
        }
        pair.drive();
    };
    assert_eq!(refusal, PathError::MaxPathIdReached, "{paths:?}");
    Ok(paths)
}

/// A path that ended gives the peer 1 new path id, also when the limit is set again before the peer
/// may use it.
#[test]
fn a_path_that_ended_gives_one_path_id() -> TestResult {
    let _guard = subscribe();
    let paths = [0u8, 2, 3].map(PathId::from).to_vec();
    assert_eq!(
        [paths_after_one_ended(false)?, paths_after_one_ended(true)?],
        [paths.clone(), paths],
        "the path that ended never opened, and was open"
    );
    Ok(())
}

/// An idle timeout can be so long that its deadline is no [`Instant`]. The path then never ends by it.
#[test]
fn an_idle_timeout_that_no_clock_reaches_ends_no_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();
    pair.set_path_max_idle_timeout(Client, PathId::ZERO, Some(Duration::from_secs(1)))?;
    pair.drive();

    pair.set_path_max_idle_timeout(Client, PathId::ZERO, Some(Duration::MAX))?;
    pair.ping_path(Client, PathId::ZERO)?;
    pair.drive();
    let network_path = FourTuple::from_remote(pair.routes.public_server_addr());
    pair.open_path(Client, network_path, PathStatus::Available)?;
    pair.drive();
    pair.time += Duration::from_secs(5);
    pair.drive();

    assert_matches!(pair.path_status(Client, PathId::ZERO), Ok(_));
    Ok(())
}

/// A keep-alive interval can be so long that its end is no [`Instant`]. It then sends nothing, and it
/// ends the shorter interval before it.
#[test]
fn a_keep_alive_interval_that_no_clock_reaches_sends_nothing() -> TestResult {
    let _guard = subscribe();
    let mut builder = ConnPair::builder().enable_multipath();
    builder
        .client_transport_cfg
        .keep_alive_interval(Some(Duration::MAX));
    let mut pair = builder.connect();
    for interval in [Duration::from_secs(1), Duration::MAX] {
        pair.set_path_keep_alive_interval(Client, PathId::ZERO, Some(interval))?;
        pair.ping_path(Client, PathId::ZERO)?;
        pair.drive();
    }

    let sent = pair.stats(Client).frame_tx.ping;
    pair.time += Duration::from_secs(5);
    pair.drive();

    assert_eq!(pair.stats(Client).frame_tx.ping, sent, "a keep-alive");
    Ok(())
}

/// The first packet of a path can arrive after its PATH_ABANDON. It opens nothing.
///
/// The endpoint still knows the CID of the packet, so it gives no stateless reset.
#[test]
fn a_packet_after_the_abandon_opens_no_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();
    let network_path = FourTuple::from_remote(pair.routes.public_server_addr());
    let path_id = pair.open_path(Client, network_path, PathStatus::Available)?;
    pair.drive_client();
    let late: Vec<_> = pair.server.inbound.drain().collect();
    assert!(
        !late.is_empty(),
        "the first packet of the path is on its way"
    );

    pair.close_path(Client, path_id, 0u8.into())?;
    pair.drive_client();
    pair.advance_time();
    pair.drive_server();
    pair.time += Duration::from_millis(1);
    pair.drive_server();
    let answers = pair.client.inbound.len();
    let now = pair.time;
    for (_, packet) in late {
        pair.server.inbound.push(now, packet);
    }
    let warnings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let _guard = tracing::subscriber::set_default(CountsWarnings(Arc::clone(&warnings)));
        pair.drive_server();
    }

    assert_eq!(
        pair.client.inbound.len(),
        answers,
        "the late packet gets no answer"
    );
    assert_eq!(
        warnings.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "a late packet is no fault"
    );
    assert!(
        pair.path_status(Server, path_id).is_err(),
        "it opens no path"
    );
    pair.drive();
    assert_matches!(pair.poll(Server), None);
    assert!(!pair.is_closed(Client) && !pair.is_closed(Server));
    Ok(())
}

#[test]
fn close_last_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let server_addr = pair.routes.public_server_addr();
    let path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();
    assert_ne!(path_id, PathId::ZERO);

    info!("client closes path 0");
    pair.close_path(Client, PathId::ZERO, 0u8.into())?;

    info!("server closes path 1");
    pair.close_path(Server, PathId(1), 0u8.into())?;

    pair.drive();

    assert!(pair.is_closed(Server));
    assert!(pair.is_closed(Client));
    Ok(())
}

#[test]
fn per_path_observed_address() -> TestResult {
    let _guard = subscribe();
    // create the endpoint pair with both address discovery and multipath enabled
    let transport_cfg = TransportConfig {
        max_concurrent_multipath_paths: NonZeroU32::new(MAX_PATHS),
        address_discovery_role: crate::address_discovery::Role::both(),
        ..TransportConfig::default()
    };
    let (mut pair, client_events, _server_events) = ConnPair::builder()
        .with_transport_cfg(transport_cfg)
        .lax_connect();

    info!("connected");
    pair.drive();

    let first_addr = pair.routes.as_basic().client_addr;
    let first_server_addr = pair.routes.as_basic().server_addr;
    let mut second_client_addr = first_addr;
    let mut second_server_addr = first_server_addr;
    second_client_addr.set_port(second_client_addr.port() + 1);
    second_server_addr.set_port(second_server_addr.port() + 1);
    pair.routes = ManyToManyRouting::simple_symmetric(
        [first_addr, second_client_addr],
        [first_server_addr, second_server_addr],
    )
    .into();

    let second_path = FourTuple {
        local_ip: Some(second_client_addr.ip()),
        remote: second_server_addr,
    };
    let path_id = pair.open_path(Client, second_path, PathStatus::Available)?;
    pair.drive();

    let mut found_first = false;
    let mut found_second = false;
    let post_connect_events = std::iter::from_fn(|| pair.poll(Client));
    for event in client_events.into_iter().chain(post_connect_events) {
        if let Event::Path(PathEvent::ObservedAddr { id, addr }) = event {
            if id == PathId::ZERO && addr == first_addr {
                found_first = true;
            } else if id == path_id && addr == second_client_addr {
                found_second = true;
            }
        }
    }
    assert!(found_first);
    assert!(found_second);

    Ok(())
}

#[test]
fn mtud_on_two_paths() -> TestResult {
    let _guard = subscribe();

    let mut builder = ConnPair::builder()
        .with_mtu(1200) // Start with a small MTU
        .enable_multipath();
    builder.server_transport_cfg.max_idle_timeout = None;
    builder.client_transport_cfg.max_idle_timeout = None;
    let mut pair = builder.connect();

    assert_eq!(pair.conn(Client).path_mtu(PathId::ZERO), 1200);

    // Open a 2nd path.
    let server_addr = pair.routes.public_server_addr();
    let path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();

    // Ensure the path opened correctly.
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );

    // MTU should be 1200 for both paths.
    assert_eq!(pair.conn(Client).path_mtu(PathId::ZERO), 1200);
    assert_eq!(pair.conn(Client).path_mtu(path_id), 1200);

    // The default MtuDiscoveryConfig::upper_bound is 1452, the default
    // MtuDiscoveryConfig::interval is 600s.
    pair.mtu = 1452;
    pair.time += Duration::from_secs(600);
    info!("Bumping MTU to: {}", pair.mtu);
    pair.drive();

    info!("MTU Path 0: {}", pair.conn(Client).path_mtu(PathId::ZERO));
    info!(
        "MTU Path {}: {}",
        path_id,
        pair.conn(Client).path_mtu(path_id)
    );

    // Both paths should have found the new MTU.
    assert_eq!(pair.conn(Client).path_mtu(PathId::ZERO), 1452);
    assert_eq!(pair.conn(Client).path_mtu(path_id), 1452);
    Ok(())
}

/// Closing a path locally may be rejected if this leaves the endpoint without validated paths. For
/// paths closed by the remote, however, a `PATH_ABANDON` frame must be accepted. In
/// particular, it should not kill the connection.
///
/// This is a regression test.
#[test]
fn remote_can_close_last_validated_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    pair.routes.as_basic_mut().passive_migration(Client);
    let route = FourTuple {
        remote: pair.routes.public_server_addr(),
        local_ip: None,
    };
    pair.open_path(Client, route, PathStatus::Available)?;
    pair.drive_client();
    pair.close_path(Client, PathId::ZERO, 0u8.into())?;
    pair.drive();

    // Neither side of the connection should error on close
    let mut close = None;
    for side in [Client, Server] {
        while let Some(event) = pair.poll(side) {
            if let Event::ConnectionLost { reason } = event {
                close = Some(reason);
            }
        }
        assert_eq!(close, None);
    }

    Ok(())
}

/// With multipath and hint=None, the client defaults to non-recoverable: the old path is closed
/// with PATH_UNSTABLE_OR_POOR and a new path is opened. Data still flows on the new path.
#[test]
fn network_change_multipath_no_hint_replaces_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Simulate a passive migration + network change with no hint
    pair.routes.as_basic_mut().passive_migration(Client);
    pair.handle_network_change(Client, None);

    pair.drive();

    // A new path should be opened and the old one should be closed
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Abandoned {
            id: PathId(0),
            reason: PathAbandonReason::UnusableAfterNetworkChange
        }))
    );
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id: PathId(1) }))
    );

    // The server sees the old path closed with PATH_UNSTABLE_OR_POOR
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Abandoned {
            id: PathId::ZERO,
            reason: PathAbandonReason::RemoteAbandoned { error_code }
        }))
        if error_code == TransportErrorCode::PATH_UNSTABLE_OR_POOR.into()
    );
    // And then sees the new path
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Established { id: PathId(1) }))
    );
    // Both client and server see the old path as discarded
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Discarded {
            id: PathId::ZERO,
            ..
        }))
    );
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Discarded {
            id: PathId::ZERO,
            ..
        }))
    );

    // Data should flow on the new path
    let s = pair.streams(Client).open(Dir::Uni).unwrap();
    const MSG: &[u8] = b"after network change";
    pair.send_stream(Client, s).write(MSG).unwrap();
    pair.send_stream(Client, s).finish().unwrap();
    pair.drive();

    assert_matches!(
        pair.poll(Server),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    assert_matches!(pair.streams(Server).accept(Dir::Uni), Some(stream) if stream == s);
    let mut recv = pair.recv_stream(Server, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.bytes == MSG
    );
    let _ = chunks.finalize();

    Ok(())
}

/// With two paths open and a selective hint, only the non-recoverable path gets replaced.
/// The recoverable path is kept and pinged for liveness.
#[test]
fn network_change_selective_hint() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Open a second path
    let server_addr = pair.routes.public_server_addr();
    let second_path = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();

    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id })) if id == second_path
    );
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Established { id })) if id == second_path
    );

    // A hint that says PathId::ZERO is recoverable but the second path is not
    #[derive(Debug)]
    struct SelectiveHint(PathId);
    impl NetworkChangeHint for SelectiveHint {
        fn is_path_recoverable(&self, path_id: PathId, _network_path: FourTuple) -> bool {
            path_id == self.0
        }
    }
    let hint = SelectiveHint(PathId::ZERO);

    pair.routes.as_basic_mut().passive_migration(Client);
    pair.handle_network_change(Client, Some(&hint));

    pair.drive();

    // The second path (non-recoverable) should be replaced: a new path opens
    // PathId::ZERO (recoverable) should stay open (no Closed event for it)
    let mut client_events = Vec::new();
    while let Some(event) = pair.poll(Client) {
        client_events.push(event);
    }

    // There should be an Opened event for the replacement path
    assert!(
        client_events
            .iter()
            .any(|e| matches!(e, Event::Path(PathEvent::Established { .. }))),
        "expected an Opened event for the replacement path, got: {client_events:?}"
    );
    // PathId::ZERO should NOT have been closed
    assert!(
        !client_events.iter().any(|e| matches!(
            e,
            Event::Path(PathEvent::Discarded {
                id: PathId::ZERO,
                ..
            })
        )),
        "PathId::ZERO should not have been closed: {client_events:?}"
    );

    Ok(())
}

/// Server-side network change with two paths and a selective hint.
///
/// The non-recoverable path is abandoned, leaving only the recoverable one.
#[test]
fn network_change_server_two_paths_selective_hint() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Open a second path from the client side.
    let server_addr = pair.routes.public_server_addr();
    let second_path = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();

    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id })) if id == second_path
    );
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Established { id })) if id == second_path
    );

    // Hint: The provided PathId is recoverable, others are not.
    #[derive(Debug)]
    struct SelectiveHint(PathId);
    impl NetworkChangeHint for SelectiveHint {
        fn is_path_recoverable(&self, path_id: PathId, _network_path: FourTuple) -> bool {
            path_id == self.0
        }
    }

    // Signal network change without actually changing the server's local address. This
    // means the client will not see an actual network change and keep accepting the packets
    // from the server. If the server's address would change it would discard the server's
    // packets since the server may not migrate.
    pair.handle_network_change(Server, Some(&SelectiveHint(second_path)));

    pair.drive();

    // The non-recoverable path is abandoned on the server. No replacement opens because
    // servers cannot call open_path.
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Abandoned {
            id,
            reason: PathAbandonReason::UnusableAfterNetworkChange,
        })) if id == PathId::ZERO
    );
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Discarded { id, .. })) if id == PathId::ZERO
    );
    assert_matches!(pair.poll(Server), None);

    // The client sees PathId::ZERO abandoned by the remote, then discards it.
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Abandoned {
            id: PathId::ZERO,
            reason: PathAbandonReason::RemoteAbandoned { .. },
        }))
    );
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Discarded {
            id: PathId::ZERO,
            ..
        }))
    );
    assert_matches!(pair.poll(Client), None);

    Ok(())
}

/// Server-side network change with a single path and a non-recoverable hint.
///
/// The path cannot be closed because it is the last one.
#[test]
fn network_change_server_single_path_non_recoverable_falls_back() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Hint that says all paths are non-recoverable
    #[derive(Debug)]
    struct NonRecoverableHint;
    impl NetworkChangeHint for NonRecoverableHint {
        fn is_path_recoverable(&self, _path_id: PathId, _network_path: FourTuple) -> bool {
            false
        }
    }

    // Signal network change without actually changing the server's local address. This
    // means the client will not see an actual network change and keep accepting the packets
    // from the server. If the server's address would change it would discard the server's
    // packets since the server may not migrate.
    pair.handle_network_change(Server, Some(&NonRecoverableHint));
    pair.drive();

    // The path should NOT be abandoned. The last open path cannot be closed.
    assert_matches!(pair.poll(Server), None);
    assert_matches!(pair.poll(Client), None);

    Ok(())
}

/// Server-side network change with no hint defaults to recoverable. Both paths stay open.
#[test]
fn network_change_server_no_hint_recovers() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Open a second path from the client side.
    let server_addr = pair.routes.public_server_addr();
    let second_path = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();

    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id })) if id == second_path
    );
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Established { id })) if id == second_path
    );

    // Signal network change without actually changing the server's local address. This
    // means the client will not see an actual network change and keep accepting the packets
    // from the server. If the server's address would change it would discard the server's
    // packets since the server may not migrate.
    pair.handle_network_change(Server, None);
    pair.drive();

    // No path events: the server defaults to recoverable when no hint is provided.
    // Neither path should be abandoned.
    assert_matches!(pair.poll(Server), None);
    assert_matches!(pair.poll(Client), None);

    Ok(())
}

/// Checks that the deadline given before a path fails to be considered open start only when the
/// first packet is sent.
///
/// This is a regression test. See <https://github.com/n0-computer/noq/issues/435>
#[test]
fn path_open_deadline_is_set_on_send() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let server_addr = pair.routes.public_server_addr();
    let path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;

    // Fast-forward time well past 3×PTO without letting any transmit happen on the new
    // path.
    let far_future = pair.time + Duration::from_secs(5);
    pair.handle_timeout(Client, far_future);

    assert!(
        pair.poll(Client).is_none(),
        "path was abandoned before any challenge was sent (issue #456)"
    );

    // Now let the challenge be sent and the path to be opened.
    pair.time = far_future;
    pair.drive();

    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id })) if id == path_id,
        "path should open successfully after the challenge is sent"
    );

    Ok(())
}

#[test]
fn path_scheduling_path_status() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    info!("Setting Path 0 to PathStatus::Backup");
    let prev_status = pair.set_path_status(Client, PathId::ZERO, PathStatus::Backup)?;
    assert_eq!(prev_status, PathStatus::Available);

    // Send the frame to the server
    pair.drive();

    assert_eq!(
        pair.remote_path_status(Server, PathId::ZERO),
        Some(PathStatus::Backup)
    );

    info!("Opening Path 1 with PathStatus::Available");
    let server_addr = pair.routes.public_server_addr();
    let path_1 = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();

    let stats_path0_t0 = pair.conn_mut(Client).path_stats(PathId::ZERO).unwrap();
    let stats_path1_t0 = pair.conn_mut(Client).path_stats(path_1).unwrap();

    info!("Sending STREAM frame");
    let s = pair.streams(Client).open(Dir::Uni).unwrap();
    pair.send_stream(Client, s).write(b"hello").unwrap();
    pair.drive();

    let stats_path0_t1 = pair.conn_mut(Client).path_stats(PathId::ZERO).unwrap();
    let stats_path1_t1 = pair.conn_mut(Client).path_stats(path_1).unwrap();

    info!("assert");
    assert!((stats_path0_t1.udp_tx.datagrams - stats_path0_t0.udp_tx.datagrams) == 0);
    assert!((stats_path1_t1.udp_tx.datagrams - stats_path1_t0.udp_tx.datagrams) > 0);

    Ok(())
}

#[test]
fn server_abandon_last_verified_path() -> TestResult {
    // The client abandons the last verified path the server has. The server is expected to
    // send PATH_ABANDON on the abandoned path itself in this case.

    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Passively migrate the client and immediately open a second path. This way the client
    // will assume the 2nd path is validated but to the server it will be
    // un-validated. Otherwise the client would not allow closing path 0 since there would
    // be no validated path left over.
    pair.routes.as_basic_mut().passive_migration(Client);
    let route = FourTuple {
        remote: pair.routes.public_server_addr(),
        local_ip: None,
    };
    pair.open_path(Client, route, PathStatus::Available)?;
    pair.close_path(Client, PathId::ZERO, 0u8.into())?;
    pair.drive();

    // We need to move past the Abandoned and Open events, we really only care about getting
    // the stats from the abandoned path.
    let evt = pair.poll(Server);
    assert!(matches!(
        evt,
        Some(Event::Path(PathEvent::Abandoned { .. }))
    ));
    let evt = pair.poll(Server);
    assert!(matches!(
        evt,
        Some(Event::Path(PathEvent::Established { .. }))
    ));

    let evt = pair.poll(Server);
    let Some(Event::Path(PathEvent::Discarded { path_stats, .. })) = evt else {
        panic!("did not get path discarded event");
    };

    assert_eq!(path_stats.frame_tx.path_abandon, 1);

    Ok(())
}

/// Remote abandons a non-last path: error code is propagated in the event.
#[test]
fn remote_path_abandon_with_remaining_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let server_addr = pair.routes.public_server_addr();
    let _path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    pair.close_path(Server, PathId::ZERO, 42u8.into())?;
    pair.drive();

    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Abandoned {
            id: PathId::ZERO,
            reason: PathAbandonReason::RemoteAbandoned { error_code }
        })) if error_code == 42u8.into()
    );
    assert!(!pair.is_closed(Client));
    assert!(!pair.is_closed(Server));

    Ok(())
}

/// Remote abandons the last path, no new path opened: connection closes after grace period.
#[test]
fn remote_path_abandon_last_path_closes_connection() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Open a second path so we can close path 0 normally
    let server_addr = pair.routes.public_server_addr();
    let _path1 = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    // Close path 0 normally (path 1 remains)
    pair.close_path(Client, PathId::ZERO, 0u8.into())?;
    pair.drive();
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    // Simulate remote abandoning path 1 (now the client's last path)
    // We use force_remote_abandon because in a real scenario the PATH_ABANDON
    // arrives via a packet on the same path, which auto-creates the path on
    // the receiver if it doesn't exist, making packet-dropping approaches
    // unable to create a true last-path scenario in tests.
    pair.force_remote_abandon(Client, PathId::from(1u8));
    pair.drive();

    // After the grace period (no new path opened), the client should be closed.
    assert!(
        pair.is_closed(Client),
        "client should be closed after grace period expired"
    );

    // Verify the client saw the abandon and connection close events.
    let mut saw_abandon = false;
    let mut saw_close = false;
    while let Some(event) = pair.poll(Client) {
        match event {
            Event::Path(PathEvent::Abandoned {
                reason: PathAbandonReason::RemoteAbandoned { .. },
                ..
            }) => saw_abandon = true,
            Event::ConnectionLost { .. } => saw_close = true,
            _ => {}
        }
    }
    assert!(
        saw_abandon,
        "client should see path abandon event for last path"
    );
    assert!(saw_close, "client should see connection lost event");

    Ok(())
}

/// Remote abandons the last path, client opens a new path within grace period: connection survives.
#[test]
fn remote_path_abandon_last_path_client_opens_new() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Open path 1, close path 0 normally
    let server_addr = pair.routes.public_server_addr();
    let _path1 = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    pair.close_path(Client, PathId::ZERO, 0u8.into())?;
    pair.drive();
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    // Simulate remote abandoning path 1 (client's last path)
    pair.force_remote_abandon(Client, PathId::from(1u8));

    // Client opens a new path within the grace period
    let new_path = pair.routes.public_server_addr();
    let new_path_id = pair.open_path(
        Client,
        FourTuple::from_remote(new_path),
        PathStatus::Available,
    )?;
    pair.drive();

    assert!(!pair.is_closed(Client), "client should survive");
    assert!(!pair.is_closed(Server), "server should survive");

    let mut saw_abandon = false;
    let mut saw_opened = false;
    while let Some(event) = pair.poll(Client) {
        match event {
            Event::Path(PathEvent::Abandoned {
                reason: PathAbandonReason::RemoteAbandoned { .. },
                ..
            }) => saw_abandon = true,
            Event::Path(PathEvent::Established { id }) if id == new_path_id => saw_opened = true,
            _ => {}
        }
    }
    assert!(saw_abandon, "client should see abandon for last path");
    assert!(saw_opened, "client should see new path opened");

    Ok(())
}

#[test]
fn abandon_path_data_continues() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Open a second path
    let server_addr = pair.routes.public_server_addr();
    let path1 = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();

    // Drain open events
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    // Client abandons path 0 (picoquic: `picoquic_abandon_path(cnx_client, 0, 0, "test", time)`)
    info!("client abandons path 0");
    pair.close_path(Client, PathId::ZERO, 0u8.into())?;
    pair.drive();

    // Drain abandon + discard events
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    // Picoquic verification: both sides should have exactly 1 path remaining.
    // In noq, we check that path 0 is abandoned and path 1 is still alive.
    assert!(
        pair.path_status(Client, path1).is_ok(),
        "client should still have path 1"
    );
    assert!(
        pair.path_status(Server, path1).is_ok(),
        "server should still have path 1"
    );

    // Data should still flow on the remaining path (picoquic sends test_scenario_multipath)
    let s = pair.streams(Client).open(Dir::Uni).unwrap();
    const MSG: &[u8] = b"data after path abandon";
    pair.send_stream(Client, s).write(MSG).unwrap();
    pair.send_stream(Client, s).finish().unwrap();
    pair.drive();

    assert_matches!(
        pair.poll(Server),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    assert_matches!(pair.streams(Server).accept(Dir::Uni), Some(stream) if stream == s);
    let mut recv = pair.recv_stream(Server, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.bytes == MSG
    );
    let _ = chunks.finalize();

    // Connection alive
    assert!(!pair.is_closed(Client));
    assert!(!pair.is_closed(Server));

    Ok(())
}

/// Regression test: a NewIdentifiers reply arriving after a path is abandoned
/// must not result in the frames being queued for transmission in
/// `pending.new_cids`.
#[test]
fn new_identifiers_after_abandon_does_not_panic() -> TestResult {
    use crate::shared::{ConnectionEvent, ConnectionEventInner, IssuedCid};
    use crate::token::ResetToken;

    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    // A second path is needed so close_path(0) is not the last open path.
    let server_addr = pair.routes.public_server_addr();
    let _path1 = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();

    let cid_seq_before = pair.conn(Client).active_local_path_cid_seq(0);

    pair.close_path(Client, PathId::ZERO, 0u8.into())?;
    pair.drive_client();
    pair.drive_server();
    pair.drive_client();

    // Inject a NewIdentifiers reply for the just-abandoned path.
    let synthetic_seq = cid_seq_before.1 + 1;
    let issued = vec![IssuedCid {
        path_id: PathId::ZERO,
        sequence: synthetic_seq,
        id: ConnectionId::new(&[0xAAu8; 8]),
        reset_token: ResetToken::from([0u8; crate::RESET_TOKEN_SIZE]),
    }];
    let late_event = ConnectionEvent(ConnectionEventInner::NewIdentifiers(
        issued, pair.time, 8, None,
    ));
    pair.handle_event(Client, late_event);

    // The CID must not have been added to local_cid_state, otherwise it would be
    // queued in `pending.new_cids` and later sent as a NEW_CONNECTION_ID frame
    // for an abandoned path.
    let cid_seq_after = pair.conn(Client).active_local_path_cid_seq(0);
    assert_eq!(cid_seq_before, cid_seq_after);

    Ok(())
}

/// Ported from picoquic `multipath_test_ab1`. Abandon + reopen cycle, 3 rounds.
#[test]
fn abandon_cycle() -> TestResult {
    let _guard = subscribe();

    let mut pair = ConnPair::builder().enable_multipath().connect();

    // Set up addresses for multiple paths
    let routing = pair.routes.as_basic();
    let mut addrs_client = vec![routing.client_addr];
    let mut addrs_server = vec![routing.server_addr];
    for i in 1..6u16 {
        let mut ca = routing.client_addr;
        ca.set_port(ca.port() + i);
        addrs_client.push(ca);
        let mut sa = routing.server_addr;
        sa.set_port(sa.port() + i);
        addrs_server.push(sa);
    }
    pair.routes =
        ManyToManyRouting::simple_symmetric(addrs_client.clone(), addrs_server.clone()).into();

    // Cycle: open a second path, abandon path 0, verify cleanup, repeat with new paths.
    // Each cycle uses a fresh pair of addresses.
    let mut current_path = PathId::ZERO;
    for cycle in 0..3u16 {
        let addr_idx = (cycle as usize) + 1;
        let new_path_net = FourTuple {
            local_ip: Some(addrs_client[addr_idx].ip()),
            remote: addrs_server[addr_idx],
        };

        info!("cycle {cycle}: opening new path on addr index {addr_idx}");
        let new_path = pair.open_path(Client, new_path_net, PathStatus::Available)?;
        pair.drive();

        // Drain events
        while pair.poll(Client).is_some() {}
        while pair.poll(Server).is_some() {}

        info!("cycle {cycle}: abandoning path {current_path}");
        pair.close_path(Client, current_path, 0u8.into())?;
        pair.drive();

        // Drain events (abandon + discard)
        while pair.poll(Client).is_some() {}
        while pair.poll(Server).is_some() {}

        // Verify the abandoned path is gone and the new path remains
        assert!(
            pair.path_status(Client, current_path).is_err(),
            "cycle {cycle}: abandoned path should be gone"
        );
        assert!(
            pair.path_status(Client, new_path).is_ok(),
            "cycle {cycle}: new path should be alive"
        );

        // Verify connection is alive
        assert!(
            !pair.is_closed(Client),
            "cycle {cycle}: client should be alive"
        );
        assert!(
            !pair.is_closed(Server),
            "cycle {cycle}: server should be alive"
        );

        // Picoquic verifies CID stash has >= 2 entries; we verify data still works.
        let s = pair.streams(Client).open(Dir::Uni).unwrap();
        let msg = format!("cycle {cycle}");
        pair.send_stream(Client, s).write(msg.as_bytes()).unwrap();
        pair.send_stream(Client, s).finish().unwrap();
        pair.drive();

        // Server should receive the data
        assert_matches!(
            pair.poll(Server),
            Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
        );
        assert_matches!(pair.streams(Server).accept(Dir::Uni), Some(stream) if stream == s);
        let mut recv = pair.recv_stream(Server, s);
        let mut chunks = recv.read(false).unwrap();
        assert_matches!(
            chunks.next(usize::MAX),
            Ok(Some(chunk)) if chunk.bytes == msg.as_bytes()
        );
        let _ = chunks.finalize();

        current_path = new_path;
    }

    Ok(())
}

/// NAT traversal round revalidates an existing path via new PATH_CHALLENGE.
#[test]
fn nat_traversal_revalidates_existing_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder()
        .enable_multipath()
        .enable_nat_traversal()
        .connect();

    let server_addr = pair.routes.as_basic().server_addr;
    let client_addr = pair.routes.as_basic().client_addr;

    pair.add_nat_traversal_address(Server, server_addr)?;
    pair.add_nat_traversal_address(Client, client_addr)?;
    pair.drive();

    let probed = pair.initiate_nat_traversal_round(Client)?;
    assert_eq!(probed.len(), 1);
    assert_eq!(probed[0], server_addr);
    pair.drive();

    assert_eq!(
        pair.path_status(Client, PathId::ZERO)?,
        PathStatus::Available
    );

    let challenges_before = pair.stats(Client).frame_tx.path_challenge;

    // Second round with the same addresses should trigger revalidation
    let probed = pair.initiate_nat_traversal_round(Client)?;
    assert_eq!(probed.len(), 1);
    pair.drive_bounded(20);

    let challenges_after = pair.stats(Client).frame_tx.path_challenge;
    assert!(
        challenges_after > challenges_before,
        "expected new PATH_CHALLENGE for existing path \
         (before={challenges_before}, after={challenges_after})"
    );

    Ok(())
}

/// After a silent gap, PTO backs off exponentially and can reach minutes.
/// The 2s PTO cap ensures recovery happens promptly once connectivity returns.
#[test]
fn path_recovers_after_silent_gap_via_keepalive() -> TestResult {
    let _guard = subscribe();

    let mut builder = ConnPair::builder().enable_multipath();
    builder
        .server_transport_cfg
        .default_path_max_idle_timeout(Some(Duration::from_secs(60)));
    builder
        .client_transport_cfg
        .default_path_max_idle_timeout(Some(Duration::from_secs(60)));
    let mut pair = builder.connect();

    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    let s = pair.streams(Server).open(Dir::Uni).unwrap();
    pair.send_stream(Server, s).write(&[42u8; 5000]).unwrap();
    pair.drive();

    assert_matches!(
        pair.poll(Client),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );
    assert_matches!(pair.streams(Client).accept(Dir::Uni), Some(stream) if stream == s);
    let mut recv = pair.recv_stream(Client, s);
    let mut chunks = recv.read(false).unwrap();
    let mut total_read = 0;
    while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
        total_read += chunk.bytes.len();
    }
    let _ = chunks.finalize();
    info!("read {total_read} bytes before gap");
    assert!(total_read > 0, "should have received initial data");

    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    pair.send_stream(Server, s).write(&[43u8; 5000]).unwrap();

    info!("starting silent gap");
    let gap_start = pair.time;
    for _ in 0..10 {
        if !pair.blackhole_step(true, true) {
            break;
        }
    }
    let gap_duration = pair.time - gap_start;
    info!("gap lasted {:?}", gap_duration);

    pair.send_stream(Server, s).write(b"after gap").unwrap();
    pair.send_stream(Server, s).finish().unwrap();

    info!("gap ended, driving to recovery");
    let mut received_post_gap = false;
    for i in 0..50 {
        if pair.is_closed(Client) || pair.is_closed(Server) {
            info!("connection died at step {i}");
            break;
        }
        pair.step();

        while let Some(event) = pair.poll(Client) {
            if matches!(&event, Event::Stream(StreamEvent::Readable { .. })) {
                info!("client received data at step {i}");
                received_post_gap = true;
            }
        }
        if received_post_gap {
            break;
        }
    }

    assert!(!pair.is_closed(Client), "client should survive the gap");
    assert!(!pair.is_closed(Server), "server should survive the gap");
    assert!(
        received_post_gap,
        "client should receive data after the gap recovers"
    );

    Ok(())
}

/// Tests NAT traversal manages to open a 2nd path.
#[test]
fn test_simple_nat_traveral_opens_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder()
        .enable_multipath()
        .enable_nat_traversal()
        .with_routes(SimpleFirewallRouting::new())
        .connect();

    info!("adding addrs");
    pair.add_nat_traversal_address(Server, SimpleFirewallRouting::SERVER_FW_ADDR)?;
    pair.add_nat_traversal_address(Client, SimpleFirewallRouting::CLIENT_FW_ADDR)?;
    pair.drive();

    let event = pair.poll(Client).expect("should have event");
    assert_matches!(
        event,
        Event::NatTraversal(n0_nat_traversal::Event::AddressAdded(_))
    );

    info!("init NAT traversal");
    pair.initiate_nat_traversal_round(Client)?;

    // Ensure we have no more events queued
    assert_matches!(pair.poll(Client), None);
    assert_matches!(pair.poll(Server), None);

    pair.drive();

    let event = pair.poll(Client).expect("should have event");
    assert_matches!(event, Event::Path(PathEvent::Established { .. }));

    let event = pair.poll(Server).expect("should have event");
    assert_matches!(event, Event::Path(PathEvent::Established { .. }));

    Ok(())
}

/// Test that a PATH_CHALLENGE is added to a PATH_RESPONSE for NAT traversal.
#[test]
fn test_simple_nat_traversal_challenge_with_response() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder()
        .enable_multipath()
        .enable_nat_traversal()
        .connect();

    info!("setting routes, adding addrs");
    pair.routes = SimpleFirewallRouting::new().into();
    pair.add_nat_traversal_address(Server, SimpleFirewallRouting::SERVER_FW_ADDR)?;
    pair.add_nat_traversal_address(Client, SimpleFirewallRouting::CLIENT_FW_ADDR)?;
    pair.drive();

    let event = pair.poll(Client).expect("should have event");
    assert_matches!(
        event,
        Event::NatTraversal(n0_nat_traversal::Event::AddressAdded(_))
    );

    info!("init NAT traversal");
    pair.initiate_nat_traversal_round(Client)?;

    // Ensure we have no more events queued
    assert_matches!(pair.poll(Client), None);
    assert_matches!(pair.poll(Server), None);

    // Client sends probe (blocked) + REACH_OUT, server send probe. Both firewalls open.
    pair.step();

    // Client receives probe, includes its own challenge with the response.
    let stats0 = pair.stats(Client);
    pair.step();
    let stats1 = pair.stats(Client);

    // Without the challenge-with-response only a PATH_RESPONSE would have been sent.
    assert_eq!(
        stats1.frame_tx.path_response - stats0.frame_tx.path_response,
        1
    );
    assert_eq!(
        stats1.frame_tx.path_challenge - stats0.frame_tx.path_challenge,
        1
    );

    // Continue till the end.
    pair.drive();

    let event = pair.poll(Client).expect("should have event");
    assert_matches!(event, Event::Path(PathEvent::Established { .. }));

    let event = pair.poll(Server).expect("should have event");
    assert_matches!(event, Event::Path(PathEvent::Established { .. }));

    Ok(())
}

/// Tests a "very easy NAT" for the server with a "hard NAT" for the client.
///
/// Here "very easy NAT" is an EIM+EIF NAT. The port is opened by the QAD probe. "hard NAT"
/// is an EDM NAT.
#[test]
fn test_hard_nat_client_opens_path() -> TestResult {
    let _guard = subscribe();
    let mut routing = SimpleFirewallRouting::new();
    // By configuring the server side to be open it emulates an EIM+EIF NAT: the QAD probe
    // already opened the firewall.
    routing.server_firewall_open = true;
    let mut pair = ConnPair::builder()
        .enable_multipath()
        .enable_nat_traversal()
        .with_routes(routing)
        .connect();

    info!("adding addrs");
    pair.add_nat_traversal_address(Server, SimpleFirewallRouting::SERVER_FW_ADDR)?;
    // By adding a dummy address the client can start NAT traversal but does not advertise
    // its real public interface, thus emulating a hard NAT. Choose the last addr in the
    // client subnet.
    let dummy_addr: SocketAddr = "[::1:ffff]:1".parse()?;
    pair.add_nat_traversal_address(Client, dummy_addr)?;
    pair.drive();

    let event = pair.poll(Client).expect("should have event");
    assert_matches!(
        event,
        Event::NatTraversal(n0_nat_traversal::Event::AddressAdded(_))
    );

    info!("init NAT traversal");
    pair.initiate_nat_traversal_round(Client)?;

    // Ensure we have no more events queued
    assert_matches!(pair.poll(Client), None);
    assert_matches!(pair.poll(Server), None);

    pair.drive();

    let event = pair.poll(Client).expect("should have event");
    assert_matches!(event, Event::Path(PathEvent::Established { .. }));

    let event = pair.poll(Server).expect("should have event");
    assert_matches!(event, Event::Path(PathEvent::Established { .. }));

    Ok(())
}

/// Tests a "very easy NAT" for the client with a "hard NAT" for the server.
///
/// Here "very easy NAT" is an EIM+EIF NAT. The port is opened by the QAD probe. "hard NAT"
/// is an EDM NAT.
#[test]
fn test_hard_nat_server_opens_path() -> TestResult {
    let _guard = subscribe();
    let mut routing = SimpleFirewallRouting::new();
    // By configuring the client side to be open it emulates an EIM+EIF NAT: the QAD probe
    // already opened the firewall.
    routing.client_firewall_open = true;
    let mut pair = ConnPair::builder()
        .enable_multipath()
        .enable_nat_traversal()
        .with_routes(routing)
        .connect();

    info!("adding addrs");
    // By adding a dummy address the client can start NAT traversal but does not advertise
    // its real public interface, thus emulating a hard NAT. Choose the last addr in the
    // server subnet.
    let dummy_addr: SocketAddr = "[::2:ffff]:1".parse()?;
    pair.add_nat_traversal_address(Server, dummy_addr)?;
    pair.add_nat_traversal_address(Client, SimpleFirewallRouting::CLIENT_FW_ADDR)?;
    pair.drive();

    let event = pair.poll(Client).expect("should have event");
    assert_matches!(
        event,
        Event::NatTraversal(n0_nat_traversal::Event::AddressAdded(_))
    );

    info!("init NAT traversal");
    pair.initiate_nat_traversal_round(Client)?;

    // Ensure we have no more events queued
    assert_matches!(pair.poll(Client), None);
    assert_matches!(pair.poll(Server), None);

    pair.drive();

    let event = pair.poll(Client).expect("should have event");
    assert_matches!(event, Event::Path(PathEvent::Established { .. }));

    let event = pair.poll(Server).expect("should have event");
    assert_matches!(event, Event::Path(PathEvent::Established { .. }));

    Ok(())
}

/// If the client is not allowed to migrate, it should still be allowed to send NAT
/// traversal probes and be able to hole-punch.
#[test]
fn test_peer_may_probe() -> TestResult {
    let _guard = subscribe();

    let builder = ConnPair::builder()
        .enable_multipath()
        .enable_nat_traversal()
        .disable_mtud_discovery()
        .with_routes(SimpleFirewallRouting::new());
    let server_cfg = ServerConfig {
        transport: Arc::new(builder.server_transport_cfg.clone()),
        migration: false,
        ..server_config()
    };
    let mut pair = builder.with_server_cfg(server_cfg).connect();

    pair.add_nat_traversal_address(Server, SimpleFirewallRouting::SERVER_FW_ADDR)?;
    pair.add_nat_traversal_address(Client, SimpleFirewallRouting::CLIENT_FW_ADDR)?;
    pair.drive();

    let event = pair.poll(Client).expect("should have event");
    assert_matches!(
        event,
        Event::NatTraversal(n0_nat_traversal::Event::AddressAdded(_))
    );

    info!("init NAT traversal");
    pair.initiate_nat_traversal_round(Client)?;

    // Ensure we have no more events queued
    assert_matches!(pair.poll(Client), None);
    assert_matches!(pair.poll(Server), None);

    pair.drive();

    let event = pair.poll(Client).expect("should have event");
    assert_matches!(event, Event::Path(PathEvent::Established { .. }));

    let event = pair.poll(Server).expect("should have event");
    assert_matches!(event, Event::Path(PathEvent::Established { .. }));

    Ok(())
}

#[test]
fn path_open_challenge_lost() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder()
        .enable_multipath()
        .disable_mtud_discovery()
        .connect();

    info!("opening path");
    let server_addr = pair.routes.public_server_addr();
    let path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    let first_challenge = pair.time;
    pair.drive_client();

    // Drop the 1st PATH_CHALLENGE
    let client_stats = pair.path_stats(Client, path_id).unwrap();
    assert_eq!(client_stats.frame_tx.path_challenge, 1);
    assert!(pair.path_stats(Server, path_id).is_none());
    info!("dropping client's packet");
    pair.server.inbound.clear();

    // Drop the 2nd PATH_CHALLENGE
    pair.time = pair
        .client
        .next_wakeup()
        .expect("couldn't drive client forward");
    info!("advancing to {:?} for client", pair.time - pair.epoch);
    let second_challenge = pair.time;
    pair.drive_client();
    let client_stats = pair.path_stats(Client, path_id).unwrap();
    assert_eq!(client_stats.frame_tx.path_challenge, 2);
    assert!(pair.path_stats(Server, path_id).is_none());
    info!("dropping client's packet");
    pair.server.inbound.clear();

    // Send the 3rd PATH_CHALLENGE
    pair.time = pair
        .client
        .next_wakeup()
        .expect("couldn't drive client forward");
    info!("advancing to {:?} for client", pair.time - pair.epoch);
    let third_challenge = pair.time;
    pair.drive_client();
    let client_stats = pair.path_stats(Client, path_id).unwrap();
    assert_eq!(client_stats.frame_tx.path_challenge, 3);
    assert!(pair.path_stats(Server, path_id).is_none());

    let first_delay = second_challenge - first_challenge;
    let second_delay = third_challenge - second_challenge;
    assert!(
        first_delay < second_delay,
        "delays must monotonically increase"
    );

    // Open path, drive to completion
    pair.drive_server();
    let server_stats = pair.path_stats(Server, path_id).unwrap();
    assert_eq!(server_stats.frame_rx.path_challenge, 1);
    pair.advance_time();
    pair.drive();
    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Established { id  })) if id == path_id
    );
    Ok(())
}

#[test]
fn paths_blocked_retransmission() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let server_addr = pair.routes.public_server_addr();
    for _ in 1..MAX_PATHS {
        pair.open_path(
            Client,
            FourTuple::from_remote(server_addr),
            PathStatus::Available,
        )?;
    }
    pair.drive_client(); // Open all the paths we are allowed to open
    pair.drive_server(); // Let the server process all these newly opened paths
    pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )
    .expect_err("expected PathError::MaxPathIdReached");
    pair.drive_client(); // Let the client produce the PATHS_BLOCKED frame
    assert_eq!(pair.stats(Client).frame_tx.paths_blocked, 1);
    pair.server.inbound.clear(); // We drop the PATHS_BLOCKED frame
    pair.drive();
    assert_eq!(pair.stats(Client).frame_tx.paths_blocked, 2);
    Ok(())
}

/// This test used to generate a PROTOCOL_VIOLATION error from just packet loss and delayed packets.
///
/// The problem was receiving a PATH_CIDS_BLOCKED frame with path_id=1 and next_seq=1 when the server
/// side had already abandoned and discarded path 1.
/// In that case, we assumed the other side would violate the protocol, whereas in reality it's just
/// a (very) delayed packet.
///
/// The fix was to properly check if the path was already abandoned that the PATH_CIDS_BLOCKED frame
/// referred to.
#[test]
fn regression_delayed_path_cids_blocked() -> TestResult {
    let _guard = subscribe();

    let (mut pair, client_cfg) = ConnPair::builder().enable_multipath().build_pair();
    info!("connecting");
    let client_ch = pair.begin_connect(client_cfg);
    pair.drive_client(); // Client sends Initial
    pair.drive_server(); // Server receives Initial, sends Handshake
    pair.drive_client(); // Client receives Handshake, sends handshake confirmed
    pair.drive_server(); // Server receives handshake confirmed, sends PATH_NEW_CONNECTION_ID and confirms handshake itself
    // Capture the server's PATH_NEW_CONNECTION_ID frames so the client generates a PATH_CIDS_BLOCKED frame on the next open_path call.
    // This only works, because the server's outbound packet is constructed inefficiently:
    // The PATH_NEW_CONNECTION_ID frames should *actually* be coaleced together with the server's handshake response instead of
    // being put into a separate datagram. See also <https://github.com/n0-computer/noq/issues/66>
    let (_, captured_server_cids) = pair.client.inbound.pop_last().unwrap();
    pair.drive_client(); // Client receives confirmed handshake, but not PATH_NEW_CONNECTION_ID frames
    let server_ch = pair.server.assert_accept();
    pair.finish_connect(client_ch, server_ch);

    // Attempting to open a path on the client side will fail, because we're missing the CIDs for path 1 and more
    let mut pair = ConnPair::new(pair, client_ch, server_ch);
    let server_addr = pair.routes.public_server_addr();
    pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )
    .expect_err("expected RemoteCidsExhausted error");

    pair.drive_client(); // Client generates PATH_CIDS_BLOCKED
    // We intentionally drop the client's PATH_CIDS_BLOCKED frame.
    pair.server.inbound.pop_last().unwrap();
    // After the client has sent the PATH_CIDS_BLOCKED frame, we give it all the server's CIDs.
    let now = pair.time;
    pair.client.inbound.push(now, captured_server_cids);
    pair.drive_client(); // Client processes the delayed server's PATH_NEW_CONNECTION_ID

    info!("Skipping forward 80ms");
    pair.time += Duration::from_millis(80); // Trigger the client's loss detection timer for the PATH_CIDS_BLOCKED frame
    pair.drive_client(); // Client generates another PATH_CIDS_BLOCKED
    // This is now an encrypted datagram containing a PATH_CIDS_BLOCKED path_id=1 next_seq=1 frame.
    let (_, captured_client_cids_blocked) = pair.server.inbound.pop_last().unwrap();

    let path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive(); // Fully open the path on both ends
    pair.close_path(Client, path_id, 42u32.into())?;
    pair.drive(); // Fully process closing the path on both ends, including discarding path state

    // Now we send the delayed PATH_CIDS_BLOCKED frame, and it'll trigger a protocol violation
    let now = pair.time;
    pair.server.inbound.push(now, captured_client_cids_blocked);
    pair.drive();

    // The server must not close the connection over the stale frame.
    while let Some(event) = pair.poll(Server) {
        if let Event::ConnectionLost {
            reason: crate::ConnectionError::TransportError(error),
        } = event
        {
            assert_ne!(
                error.code,
                TransportErrorCode::PROTOCOL_VIOLATION,
                "stale PATH_CIDS_BLOCKED should not trigger PROTOCOL_VIOLATION: {}",
                error.reason
            );
        }
    }
    Ok(())
}

#[test]
fn regression_discarded_path_stats_are_up_to_date() -> TestResult {
    let _guard = subscribe();
    let mut pair = ConnPair::builder().enable_multipath().connect();

    let server_addr = pair.routes.public_server_addr();
    let path_id = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();

    // Drain establishment events.
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    // Close the path and drive until both sides discard it.
    pair.close_path(Client, path_id, 0u8.into())?;
    pair.drive();

    assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Abandoned { id, .. })) if id == path_id
    );
    assert_matches!(
        pair.poll(Server),
        Some(Event::Path(PathEvent::Abandoned { id, .. })) if id == path_id
    );

    pair.drive();

    let discarded_stats = assert_matches!(
        pair.poll(Client),
        Some(Event::Path(PathEvent::Discarded { id, path_stats })) if id == path_id
        => *path_stats
    );

    // After a full handshake + MTU probing on the second path, these must be non-zero.
    assert_ne!(discarded_stats.cwnd, 0);
    assert_ne!(discarded_stats.current_mtu, 0);

    Ok(())
}

/// The close timer takes the max PTO of the open paths only. An abandoned path cannot
/// carry CONNECTION_CLOSE, and its RTT is stale, so it must not stretch the drain.
#[test]
fn close_timer_skips_an_abandoned_path() -> TestResult {
    let _guard = subscribe();
    let fast = Duration::from_millis(1);
    let slow = Duration::from_millis(500);
    let mut pair = ConnPair::builder()
        .enable_multipath()
        .disable_mtud_discovery()
        .with_latency(fast)
        .connect();

    // Open path 1 on the fast link, then make the link slow and sample the RTT of path 1
    // alone. Path 0 sends nothing ack-eliciting meanwhile, so its RTT stays fast.
    let server_addr = pair.routes.public_server_addr();
    let path1 = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();
    pair.routes.set_latency(slow);
    for _ in 0..3 {
        pair.ping_path(Client, path1)?;
        pair.drive();
    }
    pair.routes.set_latency(fast);
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    let rtt_open = pair.rtt(Client, PathId::ZERO).expect("path 0 is open");
    let rtt_abandoned = pair.rtt(Client, path1).expect("path 1 is open");
    assert!(
        rtt_open < 10 * fast && rtt_abandoned > 100 * rtt_open,
        "the setup needs a fast open path and a slow abandoned one: \
         rtt_open={rtt_open:?} rtt_abandoned={rtt_abandoned:?}"
    );

    // Abandon path 1 and close at once, while the abandoned path still drains.
    pair.close_path(Client, path1, 0u8.into())?;
    pair.close(Client, 0, b"done");
    let closed_at = pair.time;
    loop {
        let busy = pair.step();
        if pair.is_drained(Client) {
            break;
        }
        assert!(busy, "the client never drained");
    }
    let drained_after = pair.time - closed_at;

    assert!(
        drained_after < 3 * rtt_abandoned,
        "the close timer followed the abandoned path: drained after {drained_after:?}, \
         rtt_open={rtt_open:?} rtt_abandoned={rtt_abandoned:?}"
    );
    // PTO = srtt + max(4 * rttvar, 1 ms) + max_ack_delay (25 ms by default), and rttvar
    // is below srtt on a steady link.
    let pto_open_at_most = 5 * rtt_open + Duration::from_millis(26);
    assert!(
        drained_after <= 3 * pto_open_at_most,
        "the drain is longer than 3 * PTO of the open path: drained after {drained_after:?}, \
         rtt_open={rtt_open:?}"
    );
    Ok(())
}

/// The close timer ignores a backup path while a path that is not backup is open. A backup
/// path carries no data, so its RTT estimate is sampled rarely and its variance is large: it
/// must not stretch the drain of a connection that has a fast path to close on.
#[test]
fn close_timer_skips_a_backup_path() -> TestResult {
    let _guard = subscribe();
    let fast = Duration::from_millis(1);
    let slow = Duration::from_millis(500);
    let mut pair = ConnPair::builder()
        .enable_multipath()
        .disable_mtud_discovery()
        .with_latency(fast)
        .connect();

    // Open path 1 as a backup path, then make the link slow and sample the RTT of path 1
    // alone. Path 0 sends nothing ack-eliciting meanwhile, so its RTT stays fast.
    let server_addr = pair.routes.public_server_addr();
    let path1 = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Backup,
    )?;
    pair.drive();
    pair.routes.set_latency(slow);
    for _ in 0..3 {
        pair.ping_path(Client, path1)?;
        pair.drive();
    }
    pair.routes.set_latency(fast);
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    let rtt_open = pair.rtt(Client, PathId::ZERO).expect("path 0 is open");
    let rtt_backup = pair.rtt(Client, path1).expect("path 1 is open");
    assert!(
        rtt_open < 10 * fast && rtt_backup > 100 * rtt_open,
        "the setup needs a fast open path and a slow backup one: \
         rtt_open={rtt_open:?} rtt_backup={rtt_backup:?}"
    );

    // Close at once. The backup path stays open: it is not abandoned.
    pair.close(Client, 0, b"done");
    let closed_at = pair.time;
    loop {
        let busy = pair.step();
        if pair.is_drained(Client) {
            break;
        }
        assert!(busy, "the client never drained");
    }
    let drained_after = pair.time - closed_at;

    assert!(
        drained_after < 3 * rtt_backup,
        "the close timer followed the backup path: drained after {drained_after:?}, \
         rtt_open={rtt_open:?} rtt_backup={rtt_backup:?}"
    );
    // PTO = srtt + max(4 * rttvar, 1 ms) + max_ack_delay (25 ms by default), and rttvar
    // is below srtt on a steady link.
    let pto_open_at_most = 5 * rtt_open + Duration::from_millis(26);
    assert!(
        drained_after <= 3 * pto_open_at_most,
        "the drain is longer than 3 * PTO of the open path: drained after {drained_after:?}, \
         rtt_open={rtt_open:?}"
    );
    Ok(())
}

/// Counts the WARN and ERROR events of the thread that installs it.
struct CountsWarnings(Arc<std::sync::atomic::AtomicUsize>);

impl tracing::Subscriber for CountsWarnings {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() <= tracing::Level::WARN {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// A client that waits for the handshake for `silence`, while the server gets nothing. The idle
/// timeout of its paths is 1 s, and the one of the connection is `idle`.
fn client_in_a_silent_handshake(idle: Duration, silence: Duration) -> (Pair, ConnectionHandle) {
    let mut builder = ConnPair::builder().enable_multipath();
    builder
        .client_transport_cfg
        .default_path_max_idle_timeout(Some(Duration::from_secs(1)))
        .max_idle_timeout(Some(idle.try_into().expect("a short time")));
    let (mut pair, client_cfg) = builder.build_pair();
    let client = pair.begin_connect(client_cfg);
    let end = pair.time + silence;
    // A step does not advance the time to an idle timer.
    while pair.time < end && (pair.blackhole_step(true, true) || pair.advance_time()) {}
    (pair, client)
}

/// The idle timer of the path of a handshake is no fault, and it does not end the handshake: the
/// path is the only one, and the connection idle timeout governs it.
#[test]
fn the_idle_timeout_of_the_path_does_not_end_a_handshake() {
    let warnings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(CountsWarnings(Arc::clone(&warnings)));
    let idle = Duration::from_secs(5);
    for (silence, ends) in [(idle * 9 / 10, false), (idle * 2, true)] {
        let (mut pair, client) = client_in_a_silent_handshake(idle, silence);
        let conn = pair.client_conn_mut(client);
        let mut end = None;
        while let Some(event) = conn.poll() {
            end = Some(event);
        }
        if ends {
            let timed_out = Event::ConnectionLost {
                reason: ConnectionError::TimedOut,
            };
            assert_eq!(
                format!("{end:?}"),
                format!("{:?}", Some(timed_out)),
                "after {silence:?}"
            );
        } else {
            assert!(end.is_none(), "after {silence:?}: {end:?}");
            assert!(conn.is_handshaking(), "after {silence:?}");
        }
    }
    assert_eq!(
        warnings.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "the idle timer of the only path is not a fault"
    );
}

/// The path of a handshake that took longer than its idle timeout has this timeout after the
/// handshake: each packet that the path receives sets its timer again.
#[test]
fn the_path_of_a_slow_handshake_keeps_its_idle_timeout() -> TestResult {
    let (mut pair, client) =
        client_in_a_silent_handshake(Duration::from_secs(60), Duration::from_secs(3));
    while pair.client_conn_mut(client).is_handshaking() {
        assert!(pair.step() || pair.advance_time(), "the client waits");
    }
    pair.drive();
    let server = pair.server.assert_accept();
    pair.finish_connect(client, server);
    let mut pair = ConnPair::new(pair, client, server);
    let server_addr = pair.routes.public_server_addr();
    pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    let mut abandoned = None;
    for _ in 0..20 {
        pair.drive();
        while let Some(event) = pair.poll(Client) {
            if let Event::Path(PathEvent::Abandoned { id, reason }) = event {
                abandoned = abandoned.or(Some((id, reason)));
            }
        }
        if abandoned.is_some() {
            break;
        }
        pair.advance_time();
    }
    assert_eq!(abandoned, Some((PathId::ZERO, PathAbandonReason::TimedOut)));
    Ok(())
}

/// The idle timer of an abandoned path is no fault: the application can set the timeout before it
/// knows that the path is abandoned.
#[test]
fn the_idle_timer_of_an_abandoned_path_is_not_a_warning() -> TestResult {
    let mut pair = ConnPair::builder().enable_multipath().connect();
    let server_addr = pair.routes.public_server_addr();
    let path = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();
    let warnings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(CountsWarnings(Arc::clone(&warnings)));
    pair.close_path(Client, path, 0u8.into())?;
    pair.set_path_max_idle_timeout(Client, path, Some(Duration::from_nanos(1)))?;
    pair.drive();
    assert_eq!(
        warnings.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "the idle timer of an abandoned path is not a fault"
    );
    Ok(())
}

/// The idle timer of the last open path fires without a warning. Two paths carry the same idle
/// timeout and no traffic: the first to expire is abandoned, the second is the last open path,
/// which stays, and the connection idle timeout governs it from there.
#[test]
fn an_idle_timer_on_the_last_open_path_is_not_a_warning() -> TestResult {
    let warnings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _guard = tracing::subscriber::set_default(CountsWarnings(Arc::clone(&warnings)));
    let mut builder = ConnPair::builder()
        .enable_multipath()
        .disable_mtud_discovery();
    builder
        .server_transport_cfg
        .default_path_max_idle_timeout(Some(Duration::from_secs(8)));
    builder
        .client_transport_cfg
        .default_path_max_idle_timeout(Some(Duration::from_secs(8)));
    // The connection idle timeout is off, so that only the path timers end anything here.
    builder.server_transport_cfg.max_idle_timeout = None;
    builder.client_transport_cfg.max_idle_timeout = None;
    let mut pair = builder.connect();
    let server_addr = pair.routes.public_server_addr();
    let path1 = pair.open_path(
        Client,
        FourTuple::from_remote(server_addr),
        PathStatus::Available,
    )?;
    pair.drive();
    while pair.poll(Client).is_some() {}
    while pair.poll(Server).is_some() {}

    // No traffic: both idle timers expire. The first path goes, the second must stay.
    let mut first_gone = false;
    for _ in 0..20 {
        pair.advance_time();
        pair.drive();
        while let Some(event) = pair.poll(Client) {
            if matches!(
                event,
                Event::Path(PathEvent::Abandoned {
                    id: PathId::ZERO,
                    reason: PathAbandonReason::TimedOut
                })
            ) {
                first_gone = true;
            }
        }
        if first_gone {
            break;
        }
    }
    assert!(first_gone, "the first idle path was abandoned");
    // The idle timer of the last open path fires in one of the next steps.
    for _ in 0..10 {
        pair.advance_time();
        pair.drive();
    }

    assert!(
        pair.paths(Client).contains(&path1),
        "the last open path stays: {:?}",
        pair.paths(Client)
    );
    assert!(!pair.is_closed(Client), "the connection stays open");
    assert_eq!(
        warnings.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "the idle timer of the last open path logged a warning"
    );
    Ok(())
}

/// The idle timeout of each path in [`pair_with_idle_paths`].
const PATH_IDLE: Duration = Duration::from_secs(4);

/// A pair where only the idle timeout of a path ends something, with no events that wait.
fn pair_with_idle_paths() -> ConnPair {
    pair_with_idle_timeouts(None)
}

/// A pair with the idle timeout [`PATH_IDLE`] for each path and `connection` for the connection,
/// with no events that wait.
fn pair_with_idle_timeouts(connection: Option<IdleTimeout>) -> ConnPair {
    let mut builder = ConnPair::builder()
        .enable_multipath()
        .disable_mtud_discovery();
    for config in [
        &mut builder.server_transport_cfg,
        &mut builder.client_transport_cfg,
    ] {
        config.default_path_max_idle_timeout(Some(PATH_IDLE));
        config.max_idle_timeout(connection);
    }
    let mut pair = builder.connect();
    pair.drive();
    while pair.poll(Client).is_some() {}
    pair
}

/// Runs the pair for `time`, with the packets of both sides lost if `silent`. Returns what happened
/// to the paths of the client.
fn path_events_in(pair: &mut ConnPair, time: Duration, silent: bool) -> Vec<PathEvent> {
    let end = pair.time + time;
    while pair.time < end {
        timed_step(pair, silent);
    }
    std::iter::from_fn(|| pair.poll(Client))
        .filter_map(|event| match event {
            Event::Path(event @ (PathEvent::Idle { .. } | PathEvent::Established { .. })) => {
                Some(event)
            }
            Event::Path(event @ PathEvent::Abandoned { .. }) => Some(event),
            _ => None,
        })
        .collect()
}

/// The only established path stays when it is idle, also while another one opens, and the
/// application gets one event in an idle period.
#[test]
fn the_only_established_path_stays_and_tells_that_it_is_idle() -> TestResult {
    let mut pair = pair_with_idle_paths();
    let idle = PathEvent::Idle { id: PathId::ZERO };
    let server_addr = FourTuple::from_remote(pair.routes.public_server_addr());
    // The first send after a received packet starts the idle period. A keep-alive does the same.
    pair.ping_path(Client, PathId::ZERO)?;
    let opening = pair.open_path(Client, server_addr, PathStatus::Backup)?;
    let ended = PathEvent::Abandoned {
        id: opening,
        reason: PathAbandonReason::TimedOut,
    };
    let events = path_events_in(&mut pair, PATH_IDLE * 3, true);
    assert_eq!(events, [idle.clone(), ended], "the peer is silent");

    pair.set_path_max_idle_timeout(Client, PathId::ZERO, Some(PATH_IDLE))?;
    let events = path_events_in(&mut pair, PATH_IDLE * 3, true);
    assert_eq!(events, [], "the same idle period");

    pair.ping_path(Client, PathId::ZERO)?;
    let events = path_events_in(&mut pair, PATH_IDLE / 2, false);
    assert_eq!(events, [], "the peer answers");
    pair.ping_path(Client, PathId::ZERO)?;
    let events = path_events_in(&mut pair, PATH_IDLE * 3, true);
    assert_eq!(events, [idle], "the peer is silent again");
    assert!(!pair.is_closed(Client), "the connection stays open");
    Ok(())
}

/// The only path stays when it is idle, and it does not hold the connection: a connection to a
/// silent peer ends at its own idle timeout, also when a path opens in that time.
#[test]
fn a_connection_with_an_idle_only_path_ends_at_its_own_idle_timeout() -> TestResult {
    let idle = PATH_IDLE * 3;
    let mut pair = pair_with_idle_timeouts(Some(idle.try_into()?));
    // The first send after a received packet starts both idle periods.
    pair.ping_path(Client, PathId::ZERO)?;
    let start = pair.time;
    let events = path_events_in(&mut pair, PATH_IDLE * 3 / 2, true);
    assert_eq!(events, [PathEvent::Idle { id: PathId::ZERO }], "the path");

    let server_addr = FourTuple::from_remote(pair.routes.public_server_addr());
    pair.open_path(Client, server_addr, PathStatus::Backup)?;
    let mut end = None;
    while end.is_none() && pair.time < start + idle * 3 {
        let now = timed_step(&mut pair, true);
        while let Some(event) = pair.poll(Client) {
            if matches!(
                event,
                Event::ConnectionLost {
                    reason: ConnectionError::TimedOut
                }
            ) {
                end = Some(now - start);
            }
        }
    }
    let end = end.expect("the connection to a silent peer ends");
    assert!(
        (idle..idle + Duration::from_secs(1)).contains(&end),
        "the connection ended after {end:?}, its idle timeout is {idle:?}"
    );
    Ok(())
}

/// A path that stayed while it was idle ends when another path is established, and it stays when it
/// received a packet before that.
#[test]
fn an_idle_path_ends_when_another_one_is_established() -> TestResult {
    for answers in [false, true] {
        let mut pair = pair_with_idle_paths();
        let first = PathId::ZERO;
        let events = path_events_in(&mut pair, PATH_IDLE * 2, true);
        assert_eq!(events, [PathEvent::Idle { id: first }], "{answers}");

        if answers {
            pair.ping_path(Client, first)?;
        }
        let server_addr = FourTuple::from_remote(pair.routes.public_server_addr());
        let second = pair.open_path(Client, server_addr, PathStatus::Backup)?;
        let events = path_events_in(&mut pair, PATH_IDLE / 2, false);
        let mut expected = vec![PathEvent::Established { id: second }];
        if !answers {
            expected.push(PathEvent::Abandoned {
                id: first,
                reason: PathAbandonReason::TimedOut,
            });
        }
        assert_eq!(events, expected, "the first path answers: {answers}");
    }
    Ok(())
}

/// The event comes once in an idle period, also when another path is established and ends, or when
/// the timeout of the path is set again.
#[test]
fn a_path_that_opens_and_ends_starts_no_new_idle_period() -> TestResult {
    let mut pair = pair_with_idle_paths();
    let first = PathId::ZERO;
    let idle = PathEvent::Idle { id: first };
    let events = path_events_in(&mut pair, PATH_IDLE * 2, true);
    assert_eq!(events, std::slice::from_ref(&idle), "the peer is silent");

    let server_addr = FourTuple::from_remote(pair.routes.public_server_addr());
    let second = pair.open_path(Client, server_addr, PathStatus::Backup)?;
    let limit = pair.time + PATH_IDLE;
    let is_established = |event| matches!(event, Event::Path(PathEvent::Established { .. }));
    while !std::iter::from_fn(|| pair.poll(Client)).any(is_established) {
        assert!(pair.time < limit, "the second path opens");
        timed_step(&mut pair, false);
    }
    pair.close_path(Client, second, 0u8.into())?;
    let events = path_events_in(&mut pair, PATH_IDLE * 3, true);
    // When the second path opens, a packet on the first one starts 1 new idle period of it.
    assert_eq!(
        events.iter().filter(|event| **event == idle).count(),
        1,
        "{events:?}"
    );

    pair.set_path_max_idle_timeout(Client, first, None)?;
    pair.set_path_max_idle_timeout(Client, first, Some(PATH_IDLE))?;
    let events = path_events_in(&mut pair, PATH_IDLE * 3, true);
    assert_eq!(
        events,
        [],
        "the timeout was set again in the same idle period"
    );
    Ok(())
}

/// The time from a packet of the client to the next send of the server in
/// [`pair_after_a_failed_migration`].
const BEFORE_THE_SEND: Duration = Duration::from_millis(20);

/// A pair whose client moved two times and is silent since the returned time. The server cannot
/// validate the last address and gives it up, after `in_the_migration` ran.
fn pair_after_a_failed_migration(
    in_the_migration: impl FnOnce(&mut ConnPair) -> TestResult,
) -> TestResult<(ConnPair, Instant)> {
    let mut pair = pair_with_idle_paths();
    let path = PathId::ZERO;
    let mut last_packet = pair.time;
    let stream = pair.streams(Client).open(Dir::Uni).expect("a stream");
    for moves in [true, true, false] {
        if moves {
            pair.routes.as_basic_mut().passive_migration(Client);
        }
        // The server can send 3 times as many bytes as it received from an address with no proof.
        pair.send_stream(Client, stream).write(&[0; 1000])?;
        pair.drive_client();
        pair.drive_server();
        pair.client.inbound.clear();
        last_packet = pair.time;
        pair.time += BEFORE_THE_SEND;
    }
    while pair.poll(Server).is_some() {}
    let moved = pair.network_path(Server, path)?;
    in_the_migration(&mut pair)?;

    let end = last_packet + PATH_IDLE / 2;
    while pair.time < end {
        timed_step(&mut pair, true);
    }
    assert_ne!(
        pair.network_path(Server, path)?,
        moved,
        "the server gave the last address up"
    );
    Ok((pair, last_packet))
}

/// The time from the last packet of the client to the idle event of the server, when a migration
/// fails and `then` runs.
fn idle_event_after_a_failed_migration(
    then: impl FnOnce(&mut ConnPair) -> TestResult,
) -> TestResult<Duration> {
    let (mut pair, last_packet) = pair_after_a_failed_migration(|_| Ok(()))?;
    then(&mut pair)?;
    let end = pair.time + PATH_IDLE * 2;
    loop {
        let now = pair.time;
        pair.blackhole_step(true, true);
        if let Some(Event::Path(PathEvent::Idle { .. })) = pair.poll(Server) {
            return Ok(now - last_packet);
        }
        assert!(pair.time < end, "the path gets idle");
        pair.advance_time();
    }
}

/// The idle period belongs to the path and not to its network path: a migration that fails does not
/// change it.
#[test]
fn a_migration_that_fails_keeps_the_idle_period() -> TestResult {
    let _guard = subscribe();
    let path = PathId::ZERO;
    // The last packet starts a period, and only the first send after it restarts that period.
    let idle_event = BEFORE_THE_SEND + PATH_IDLE;
    assert_eq!(idle_event_after_a_failed_migration(|_| Ok(()))?, idle_event);
    assert_eq!(
        idle_event_after_a_failed_migration(|pair| {
            pair.set_path_max_idle_timeout(Server, path, Some(PATH_IDLE))?;
            Ok(())
        })?,
        idle_event,
        "the same timeout, set again, moved the idle event"
    );
    Ok(())
}

/// What the server knows of a path ID: its own status, the status of the client, the idle timeout
/// and the keep-alive interval.
type PathIdSettings = (
    PathStatus,
    Option<PathStatus>,
    Option<Duration>,
    Option<Duration>,
);

/// The settings that [`set_the_path_id`] makes.
const PATH_ID_SETTINGS: PathIdSettings = (
    PathStatus::Backup,
    Some(PathStatus::Backup),
    Some(Duration::from_secs(9)),
    Some(Duration::from_secs(7)),
);

fn set_the_path_id(pair: &mut ConnPair, path: PathId) -> TestResult {
    let (status, _, idle_timeout, keep_alive) = PATH_ID_SETTINGS;
    pair.set_path_status(Server, path, status)?;
    pair.set_path_max_idle_timeout(Server, path, idle_timeout)?;
    pair.set_path_keep_alive_interval(Server, path, keep_alive)?;
    Ok(())
}

fn path_id_settings(pair: &mut ConnPair, path: PathId) -> TestResult<PathIdSettings> {
    Ok((
        pair.path_status(Server, path)?,
        pair.remote_path_status(Server, path),
        pair.set_path_max_idle_timeout(Server, path, None)?,
        pair.set_path_keep_alive_interval(Server, path, None)?,
    ))
}

/// The settings belong to the path ID: a migration to another address does not change them.
#[test]
fn a_migration_keeps_the_settings_of_the_path() -> TestResult {
    let _guard = subscribe();
    let mut pair = pair_with_idle_paths();
    let path = PathId::ZERO;
    set_the_path_id(&mut pair, path)?;
    pair.set_path_status(Client, path, PathStatus::Backup)?;
    pair.drive();
    let before = pair.network_path(Server, path)?;

    pair.routes.as_basic_mut().passive_migration(Client);
    pair.ping_path(Client, path)?;
    pair.drive_bounded(200);
    assert_ne!(pair.network_path(Server, path)?, before, "the path moved");
    assert_eq!(path_id_settings(&mut pair, path)?, PATH_ID_SETTINGS);
    Ok(())
}

/// Settings that the application makes while a migration is in work stay when the migration fails.
#[test]
fn a_migration_that_fails_keeps_the_settings_of_the_path() -> TestResult {
    let _guard = subscribe();
    let path = PathId::ZERO;
    let (mut pair, _) = pair_after_a_failed_migration(|pair| set_the_path_id(pair, path))?;
    let (status, _, idle_timeout, keep_alive) = path_id_settings(&mut pair, path)?;
    let (own, _, idle, keep) = PATH_ID_SETTINGS;
    assert_eq!((status, idle_timeout, keep_alive), (own, idle, keep));
    Ok(())
}

/// The peer hears of a new status also after a migration.
#[test]
fn a_status_that_is_set_after_a_migration_reaches_the_peer() -> TestResult {
    let _guard = subscribe();
    let mut pair = pair_with_idle_paths();
    let path = PathId::ZERO;
    for status in [PathStatus::Backup, PathStatus::Available] {
        pair.set_path_status(Server, path, status)?;
        pair.drive_bounded(200);
    }
    pair.routes.as_basic_mut().passive_migration(Client);
    pair.ping_path(Client, path)?;
    pair.drive_bounded(200);

    pair.set_path_status(Server, path, PathStatus::Backup)?;
    pair.drive_bounded(200);
    assert_eq!(
        pair.remote_path_status(Client, path),
        Some(PathStatus::Backup)
    );
    Ok(())
}

/// One step of a pair, with the packets of both sides lost if `silent`. Returns the time at which
/// the timers of this step fired.
fn timed_step(pair: &mut ConnPair, silent: bool) -> Instant {
    let now = pair.time;
    if !pair.blackhole_step(silent, silent) {
        pair.time += Duration::from_millis(100);
    }
    now
}

/// The client asks the server for probes to an address off the path, and it is silent after one
/// more packet. Returns the time of the first probe that the server sends after that packet.
fn probe_after_the_last_packet(pair: &mut ConnPair) -> TestResult<Instant> {
    pair.initiate_nat_traversal_round(Client)?;
    let start = pair.time;
    let mut now = start;
    while now < start + Duration::from_secs(1) {
        now = timed_step(pair, false);
    }
    // Now the server pauses between two probes. The packet comes in such a pause.
    pair.time = now + Duration::from_millis(100);

    pair.ping_path(Client, PathId::ZERO)?;
    let received = pair.stats(Server).udp_rx.datagrams;
    let mut last_packet = pair.time;
    while pair.stats(Server).udp_rx.datagrams == received {
        assert!(pair.time < now + Duration::from_secs(1), "the ping came");
        last_packet = timed_step(pair, false);
    }

    let probes = pair.stats(Server).frame_tx.path_challenge;
    let mut probe_at = pair.time;
    while pair.stats(Server).frame_tx.path_challenge == probes {
        assert!(pair.time < now + Duration::from_secs(5), "a probe left");
        probe_at = timed_step(pair, true);
    }
    assert!(probe_at > last_packet, "the probe left after the packet");
    while pair.poll(Server).is_some() {}
    Ok(probe_at)
}

/// Two endpoints where the server can send probes, with this idle timeout for the connection.
fn pair_with_probes(idle: Option<Duration>) -> TestResult<ConnPair> {
    let mut builder = ConnPair::builder()
        .enable_multipath()
        .enable_nat_traversal()
        .with_routes(SimpleFirewallRouting::new())
        .disable_mtud_discovery();
    let idle = idle.map(TryInto::try_into).transpose()?;
    builder.server_transport_cfg.max_idle_timeout(idle);
    builder.client_transport_cfg.max_idle_timeout(idle);
    // The pause between two probes grows with this value.
    builder
        .server_transport_cfg
        .initial_rtt(Duration::from_millis(333));
    let mut pair = builder.connect();
    // The server has no address for the client to probe, so only the server sends probes.
    pair.add_nat_traversal_address(Client, SimpleFirewallRouting::CLIENT_FW_ADDR)?;
    pair.drive();
    Ok(pair)
}

/// A probe to an address off the path is an ack-eliciting packet. So the first probe after a
/// received packet restarts the idle timeout, and a later packet on the path does not.
#[test]
fn a_probe_off_the_path_restarts_the_idle_timeout_and_the_next_send_does_not() -> TestResult {
    let _guard = subscribe();
    let idle = Duration::from_secs(30);
    let mut pair = pair_with_probes(Some(idle))?;
    let probe_at = probe_after_the_last_packet(&mut pair)?;

    let ping_at = probe_at + idle / 3;
    let (mut pinged, mut end) = (false, None);
    while end.is_none() && pair.time < probe_at + 3 * idle {
        if !pinged && pair.time >= ping_at {
            pinged = true;
            pair.ping(Server);
        }
        let now = timed_step(&mut pair, true);
        while let Some(event) = pair.poll(Server) {
            if matches!(
                event,
                Event::ConnectionLost {
                    reason: ConnectionError::TimedOut
                }
            ) {
                end = Some(now - probe_at);
            }
        }
    }
    assert!(pinged, "the server sent on the path before the end");
    let end = end.expect("the connection to a silent peer ends");
    assert!(
        end >= idle && end < idle + Duration::from_secs(2),
        "the connection ended {end:?} after the first probe"
    );
    Ok(())
}

/// A probe to an address off the path does not go out on the path. So the idle timeout of the path
/// restarts on the first packet that does, also when a probe left before it.
#[test]
fn a_probe_off_the_path_does_not_count_for_the_idle_timeout_of_the_path() -> TestResult {
    let _guard = subscribe();
    let idle = Duration::from_secs(8);
    let mut pair = pair_with_probes(None)?;
    // A path ends by its timeout only if another path is open.
    let network_path = FourTuple::from_remote(pair.routes.public_server_addr());
    pair.open_path(Client, network_path, PathStatus::Available)?;
    pair.drive();
    pair.set_path_max_idle_timeout(Server, PathId::ZERO, Some(idle))?;
    let probe_at = probe_after_the_last_packet(&mut pair)?;

    let ping_at = probe_at + idle / 2;
    let (mut pinged_at, mut end) = (None, None);
    while end.is_none() && pair.time < probe_at + 4 * idle {
        if pinged_at.is_none() && pair.time >= ping_at {
            pinged_at = Some(pair.time);
            pair.ping_path(Server, PathId::ZERO)?;
        }
        let now = timed_step(&mut pair, true);
        while let Some(event) = pair.poll(Server) {
            if let Event::Path(PathEvent::Abandoned { id, reason }) = event {
                assert_eq!(id, PathId::ZERO, "only this path has a timeout");
                assert_matches!(reason, PathAbandonReason::TimedOut);
                end = Some(now);
            }
        }
    }
    let pinged_at = pinged_at.expect("the server sent on the path before the end");
    let end = end.expect("the silent path is abandoned") - pinged_at;
    assert!(
        end >= idle && end < idle + Duration::from_secs(2),
        "the path ended {end:?} after the first packet on it"
    );
    Ok(())
}

/// A path that opens while the peer is silent does not start the idle timeout of the connection
/// again. RFC 9000, section 10.1: "An endpoint also restarts its idle timer when sending an
/// ack-eliciting packet if no other ack-eliciting packets have been sent since last receiving and
/// processing a packet."
#[test]
fn a_new_path_does_not_restart_the_idle_timeout_of_a_silent_peer() -> TestResult {
    let _guard = subscribe();
    let idle = Duration::from_secs(30);
    let mut builder = ConnPair::builder()
        .enable_multipath()
        .disable_mtud_discovery();
    builder
        .server_transport_cfg
        .max_idle_timeout(Some(idle.try_into()?));
    builder
        .client_transport_cfg
        .max_idle_timeout(Some(idle.try_into()?));
    let mut pair = builder.connect();
    pair.drive();
    while pair.poll(Client).is_some() {}

    let pinged_at = pair.time;
    pair.ping(Client);
    let (mut opened, mut end) = (false, None);
    while end.is_none() && pair.time < pinged_at + 4 * idle {
        if !opened && pair.time >= pinged_at + idle / 2 {
            opened = true;
            let network_path = FourTuple::from_remote(pair.routes.public_server_addr());
            pair.open_path(Client, network_path, PathStatus::Available)?;
        }
        let now = timed_step(&mut pair, true);
        while let Some(event) = pair.poll(Client) {
            if matches!(
                event,
                Event::ConnectionLost {
                    reason: ConnectionError::TimedOut
                }
            ) {
                end = Some(now - pinged_at);
            }
        }
    }
    assert!(opened, "the second path opened before the end");
    let end = end.expect("the connection to a silent peer ends");
    assert!(
        end >= idle && end < idle + Duration::from_secs(2),
        "the connection ended {end:?} after the ping that had no answer"
    );
    Ok(())
}

/// A packet on any path restarts the idle timeout of the connection. The first path is dead here,
/// so the last packet of the server comes on the second one.
#[test]
fn a_packet_on_a_second_path_restarts_the_idle_timeout() -> TestResult {
    let _guard = subscribe();
    let idle = Duration::from_secs(30);
    let addr =
        |last: u16, port| SocketAddr::new(Ipv6Addr::new(1, 0, 0, 0, 0, 0, 0, last).into(), port);
    let (clients, servers) = (
        [addr(1, 44433), addr(2, 44433)],
        [addr(3, 4433), addr(4, 4433)],
    );
    let mut builder = ConnPair::builder()
        .enable_multipath()
        .with_routes(ManyToManyRouting::simple_symmetric(clients, servers))
        .disable_mtud_discovery();
    builder
        .server_transport_cfg
        .max_idle_timeout(Some(idle.try_into()?));
    builder
        .client_transport_cfg
        .max_idle_timeout(Some(idle.try_into()?));
    let mut pair = builder.connect();
    let network_path = FourTuple::from_remote(servers[1]);
    let path = pair.open_path(Client, network_path, PathStatus::Available)?;
    pair.drive();
    while pair.poll(Client).is_some() {}
    pair.routes = ManyToManyRouting::simple_symmetric([clients[1]], [servers[1]]).into();

    pair.time += idle / 3;
    let received = pair.stats(Client).udp_rx.datagrams;
    let sent_at = pair.time;
    pair.ping_path(Server, path)?;
    let mut last_packet = sent_at;
    while pair.stats(Client).udp_rx.datagrams == received {
        assert!(pair.time < sent_at + idle / 3, "the ping came");
        last_packet = timed_step(&mut pair, false);
    }

    let mut end = None;
    while end.is_none() && pair.time < last_packet + 3 * idle {
        let now = timed_step(&mut pair, true);
        while let Some(event) = pair.poll(Client) {
            if matches!(
                event,
                Event::ConnectionLost {
                    reason: ConnectionError::TimedOut
                }
            ) {
                end = Some(now - last_packet);
            }
        }
    }
    let end = end.expect("the connection to a silent peer ends");
    assert!(
        end >= idle && end < idle + Duration::from_secs(2),
        "the connection ended {end:?} after the last packet of the peer"
    );
    Ok(())
}

/// The first ack-eliciting packet after a receive restarts the idle timeout of the connection: a
/// packet that goes out late in the timeout has one full timeout to get its answer.
#[test]
fn the_first_send_after_a_receive_restarts_the_idle_timeout() -> TestResult {
    let _guard = subscribe();
    let idle = Duration::from_secs(30);
    let mut builder = ConnPair::builder().disable_mtud_discovery();
    builder
        .server_transport_cfg
        .max_idle_timeout(Some(idle.try_into()?));
    builder
        .client_transport_cfg
        .max_idle_timeout(Some(idle.try_into()?));
    let mut pair = builder.connect();
    pair.drive();
    while pair.poll(Client).is_some() {}

    pair.time += idle / 2;
    let sent_at = pair.time;
    pair.ping(Client);
    let mut end = None;
    while end.is_none() && pair.time < sent_at + 3 * idle {
        let now = timed_step(&mut pair, true);
        while let Some(event) = pair.poll(Client) {
            if matches!(
                event,
                Event::ConnectionLost {
                    reason: ConnectionError::TimedOut
                }
            ) {
                end = Some(now - sent_at);
            }
        }
    }
    let end = end.expect("the connection to a silent peer ends");
    assert!(
        end >= idle && end < idle + Duration::from_secs(2),
        "the connection ended {end:?} after the packet that had no answer"
    );
    Ok(())
}

/// The first ack-eliciting packet on a path after a receive on it restarts the idle timeout of
/// that path, also when another path of the connection sends first.
#[test]
fn the_first_send_on_a_path_restarts_the_idle_timeout_of_that_path() -> TestResult {
    let _guard = subscribe();
    let idle = Duration::from_secs(8);
    let mut builder = ConnPair::builder()
        .enable_multipath()
        .disable_mtud_discovery();
    // Only the client has a timeout for a path, and the connection has none.
    builder.server_transport_cfg.max_idle_timeout = None;
    builder.client_transport_cfg.max_idle_timeout = None;
    let mut pair = builder.connect();
    let network_path = FourTuple::from_remote(pair.routes.public_server_addr());
    let path = pair.open_path(Client, network_path, PathStatus::Available)?;
    pair.drive();
    pair.set_path_max_idle_timeout(Client, path, Some(idle))?;
    // The peer sends on this path. An ACK alone can come on the other path.
    pair.ping_path(Server, path)?;
    pair.drive();
    while pair.poll(Client).is_some() {}

    pair.time += idle / 2;
    let sent_at = pair.time;
    pair.ping(Client);
    let mut end = None;
    while end.is_none() && pair.time < sent_at + 3 * idle {
        let now = timed_step(&mut pair, true);
        while let Some(event) = pair.poll(Client) {
            if let Event::Path(PathEvent::Abandoned { id, reason }) = event {
                assert_eq!(id, path, "only this path has a timeout");
                assert_matches!(reason, PathAbandonReason::TimedOut);
                end = Some(now - sent_at);
            }
        }
    }
    let end = end.expect("the silent path is abandoned");
    assert!(
        end >= idle && end < idle + Duration::from_secs(2),
        "the path ended {end:?} after the packet that had no answer"
    );
    Ok(())
}
