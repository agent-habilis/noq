//! The source Connection ID of the packets of a handshake.

use alloc::{format, sync::Arc, vec::Vec};
use core::{mem, net::SocketAddr, time::Duration};

use bytes::BytesMut;

use crate::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use crate::{
    ClientConfig, ConnectionHandle, ConnectionId, DatagramEvent, Endpoint, FourTuple, Instant,
    MIN_INITIAL_SIZE, PathId, ServerConfig, Side, TransportConfig,
};

use super::{
    CONNECTION_CLOSE_FRAME, PING_FRAME, forged_initial_from,
    util::{
        Inbound, Pair, TestEndpoint, client_crypto_with_alpn, server_config,
        server_crypto_with_alpn, subscribe,
    },
};

fn other_addr() -> SocketAddr {
    "[::2:2]:1".parse().unwrap()
}

/// A client whose first flight has more than 1 datagram, and 2 servers that get it.
struct Handshake {
    pair: Pair,
    client: ConnectionHandle,
    other: TestEndpoint,
    /// The datagrams of the flight. A server gets the first one on its own.
    flight: Vec<Inbound>,
}

impl Handshake {
    /// The hello of the client is long, the hello of a server fits into 1 packet.
    fn start() -> Self {
        let protocols: Vec<Vec<u8>> = (0..100)
            .map(|n| format!("test-protocol-{n:03}").into_bytes())
            .collect();
        let server = server_crypto_with_alpn(protocols[..1].to_vec());
        Self::start_with(client_crypto_with_alpn(protocols), server)
    }

    /// The hello of a server needs 2 packets, as its key share is long.
    #[cfg(feature = "ring-ml-kem")]
    fn start_with_long_key_shares() -> Self {
        let provider = Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: alloc::vec![crate::crypto::rustls::X25519MLKEM768],
            ..rustls::crypto::ring::default_provider()
        });
        let versions = &[&rustls::version::TLS13];
        let certified = &super::util::CERTIFIED_KEY;
        let cert = certified.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(alloc::vec![cert], key)
            .unwrap();
        Self::start_with(client.try_into().unwrap(), server.try_into().unwrap())
    }

    fn start_with(client: QuicClientConfig, server: QuicServerConfig) -> Self {
        let mut transport = TransportConfig::default();
        transport.server_handshake_migration(true);
        let mut client_config = ClientConfig::new(Arc::new(client));
        client_config.transport_config(Arc::new(transport));
        let server = ServerConfig::with_crypto(Arc::new(server));

        let mut pair = Pair::new(Default::default(), server.clone());
        let other = Pair::new(Default::default(), server).server;
        let client = pair.begin_connect(client_config);
        pair.drive_client();
        let flight: Vec<_> = pair.server.inbound.drain().map(|(_, sent)| sent).collect();
        assert!(flight.len() > 1, "the flight fits into 1 datagram");
        Self {
            pair,
            client,
            other,
            flight,
        }
    }

    /// The client gets the answer of the server to the first datagram.
    fn server_answers_the_first_datagram(&mut self) {
        let first = self.flight[0].clone();
        self.pair.server.inbound.push(self.pair.time, first);
        self.pair.drive_server();
        self.pair.client.drive(self.pair.time);
    }

    /// The other server gets the flight, `at_once` datagrams at a time. The client gets all its
    /// answers.
    fn other_server_answers(&mut self, at_once: usize) {
        let now = self.pair.time;
        for datagrams in self.flight.chunks(at_once) {
            for datagram in datagrams {
                self.other.inbound.push(now, datagram.clone());
            }
            self.other.drive(now);
        }
        let answers = mem::take(&mut self.other.outbound);
        assert!(answers.len() > 1, "the other server sent 1 datagram");
        for (transmit, packet) in answers {
            let answer = Inbound {
                ecn: transmit.ecn,
                packet: packet.as_ref().into(),
                remote: other_addr(),
                dst_ip: Some(Pair::CLIENT_ADDR.ip()),
            };
            self.pair.client.inbound.push(now, answer);
        }
        self.pair.client.drive_incoming(now);
        self.pair.client.drive_outgoing(now);
    }

    /// The server gets the rest of the flight. The handshake must complete `within` this time.
    fn completes(mut self, within: Duration) {
        let start = self.pair.time;
        for datagram in self.flight.drain(1..) {
            self.pair.server.inbound.push(start, datagram);
        }
        while self.pair.client_conn_mut(self.client).is_handshaking() {
            assert!(self.pair.step(), "the handshake stalled");
            let elapsed = self.pair.time - start;
            assert!(elapsed <= within, "no handshake after {elapsed:?}");
        }
        assert!(!self.pair.client_conn_mut(self.client).is_closed());
    }

    fn remote(&mut self) -> SocketAddr {
        let connection = self.pair.client_conn_mut(self.client);
        connection.network_path(PathId::ZERO).unwrap().remote
    }
}

/// The handshake goes on with the server whose Connection ID the client took. The number of the
/// other packet does not count, so no packet of the server is sent again.
#[test]
fn a_packet_with_another_source_cid_does_not_delay_the_handshake() {
    let _guard = subscribe();
    let mut handshake = Handshake::start();
    handshake.server_answers_the_first_datagram();
    handshake.other_server_answers(1);
    handshake.completes(Duration::ZERO);
}

/// The client acknowledges only packets of the server whose Connection ID it took.
#[cfg(feature = "ring-ml-kem")]
#[test]
fn a_packet_with_another_source_cid_is_not_acknowledged() {
    let _guard = subscribe();
    let mut handshake = Handshake::start_with_long_key_shares();
    handshake.server_answers_the_first_datagram();
    handshake.other_server_answers(2);
    handshake.completes(Duration::from_secs(10));
}

#[test]
fn a_packet_with_another_source_cid_does_not_move_the_path() {
    let _guard = subscribe();
    let mut handshake = Handshake::start();
    handshake.server_answers_the_first_datagram();
    assert_eq!(handshake.remote(), Pair::SERVER_ADDR);

    handshake.other_server_answers(1);

    assert_eq!(handshake.remote(), Pair::SERVER_ADDR);
}

#[test]
fn a_packet_with_another_source_cid_does_not_wait_for_keys() {
    let _guard = subscribe();
    let mut handshake = Handshake::start();
    handshake.server_answers_the_first_datagram();

    handshake.other_server_answers(1);

    let client = handshake.client;
    let waiting = handshake.pair.client_conn_mut(client).undecryptable_cids();
    assert!(waiting.is_empty(), "{waiting:?} wait");
}

/// A server drops such a packet too. The packet of its client that has the same number counts.
#[test]
fn a_server_drops_a_packet_with_another_source_cid() {
    let _guard = subscribe();
    let config = Arc::new(server_config());
    let mut server = Endpoint::new(Default::default(), Some(config.clone()), true);
    let (now, mut buf) = (Instant::now(), Vec::new());
    let network_path = FourTuple {
        remote: Pair::CLIENT_ADDR,
        local_ip: None,
    };
    let (client, other) = (ConnectionId::new(&[2; 8]), ConnectionId::new(&[3; 8]));
    let packet = |src_cid, number, frames: &[u8]| {
        let size = usize::from(MIN_INITIAL_SIZE);
        BytesMut::from(&forged_initial_from(src_cid, &config, number, 0, frames, size)[..])
    };

    let first = packet(client, 0, &PING_FRAME);
    let event = server.handle(now, network_path, None, first, &mut buf);
    let Some(DatagramEvent::NewConnection(incoming)) = event else {
        panic!("expected a new connection");
    };
    let (_, mut connection) = server.accept(incoming, now, &mut buf, None).unwrap();
    let mut is_draining_after = |packet| {
        let event = server.handle(now, network_path, None, packet, &mut buf);
        let Some(DatagramEvent::ConnectionEvent(_, event)) = event else {
            panic!("expected a packet of the connection");
        };
        connection.handle_event(event);
        connection.is_draining()
    };

    assert!(!is_draining_after(packet(
        other,
        1,
        &CONNECTION_CLOSE_FRAME
    )));
    assert!(is_draining_after(packet(
        client,
        1,
        &CONNECTION_CLOSE_FRAME
    )));
}

/// The first packet of a server gives its Connection ID, and with
/// [`TransportConfig::server_handshake_migration`] it can come from another address.
#[test]
fn the_first_packet_of_a_server_moves_the_path() {
    let _guard = subscribe();
    let mut handshake = Handshake::start();
    assert_eq!(handshake.remote(), Pair::SERVER_ADDR);

    handshake.other_server_answers(1);

    assert_eq!(handshake.remote(), other_addr());
    let client = handshake.client;
    let connection = handshake.pair.client_conn_mut(client);
    assert_eq!(connection.side(), Side::Client);
    assert!(!connection.is_handshaking() && !connection.is_closed());
}
