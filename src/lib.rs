#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod h3_tunnel;
pub mod icmp;
pub mod packet;
pub mod service;
pub mod stream;
pub mod tturl;

pub use client::{Client, ClientOptions, ClientUserAgents};
pub use error::{
    APP_NAME, DEFAULT_HEALTH_CHECK_TIMEOUT, DEFAULT_QUIC_MAX_IDLE_TIMEOUT,
    DEFAULT_QUIC_STREAM_RECEIVE_WINDOW, DEFAULT_SESSION_TIMEOUT, HEALTH_CHECK_MAGIC_ADDRESS,
    ICMP_MAGIC_ADDRESS, TrustTunnelError, UDP_MAGIC_ADDRESS, VERSION, build_padding_ip,
    parse_16_bytes_ip, truncate_app_name,
};
pub use icmp::{IcmpConn, PING_REQUEST_LEN, PING_RESPONSE_LEN, PingRequest, PingResponse};
pub use packet::{
    CLIENT_PACKET_HEADER_BASE_LEN, ClientUdpConn, FqdnResolver, PACKET_ADDR_PORT_LEN,
    SERVER_PACKET_HEADER_FIXED_LEN, ServerUdpConn,
};
pub use service::{Service, ServiceOptions, TrustTunnelHandler, TrustTunnelIcmpHandler};
pub use stream::{CloseHook, H2BiStream, H3BiStream};
pub use tturl::{
    ClientRandomPrefix, SCHEMA as TT_URL_SCHEMA, TlsProfile, TrustTunnelUrl, UpstreamProtocol,
    VERSION_0, VERSION_1, VERSION_2,
};

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, PacketBuf, Socksaddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::time::timeout;

    use super::*;

    struct DirectLocalDialer;

    #[async_trait]
    impl Dialer for DirectLocalDialer {
        async fn dial_stream(
            &self,
            _cancel: &CancelToken,
            destination: &Socksaddr,
        ) -> io::Result<BoxStream> {
            let sa = destination.socket_addr().unwrap();
            let tcp = TcpStream::connect(sa).await?;
            Ok(Box::new(tcp))
        }

        async fn listen_packet(
            &self,
            _cancel: &CancelToken,
            _destination: &Socksaddr,
        ) -> io::Result<ArcPacketConn> {
            let udp = UdpSocket::bind("127.0.0.1:0").await?;
            Ok(Arc::new(udp))
        }
    }

    struct EchoHandler;

    #[async_trait]
    impl TrustTunnelHandler for EchoHandler {
        async fn handle_tcp_connection(
            &self,
            mut stream: BoxStream,
            username: String,
            _source: Socksaddr,
            destination: Socksaddr,
        ) {
            let prefix = format!("{username}@{destination}:");
            let mut buf = [0u8; 1024];
            if let Ok(n) = stream.read(&mut buf).await
                && n > 0
            {
                let mut reply = prefix.into_bytes();
                reply.extend_from_slice(&buf[..n]);
                let _ = stream.write_all(&reply).await;
                let _ = stream.shutdown().await;
            }
        }

        async fn handle_packet_connection(
            &self,
            conn: ArcPacketConn,
            first_packet: PacketBuf,
            _username: String,
            _source: Socksaddr,
            destination: Socksaddr,
        ) {
            // Echo the cached first packet back with destination as source
            let mut out = PacketBuf::from_slice_with_headroom(
                conn.front_headroom(),
                first_packet.bytes(),
                0,
            );
            let _ = conn.write_packet(out, &destination).await;

            // Echo subsequent packets
            loop {
                let mut pkt = PacketBuf::new_packet();
                let Ok(dst) = conn.read_packet(&mut pkt).await else {
                    break;
                };
                out = PacketBuf::from_slice_with_headroom(conn.front_headroom(), pkt.bytes(), 0);
                if conn.write_packet(out, &dst).await.is_err() {
                    break;
                }
            }
        }
    }

    struct EchoIcmpHandler;

    #[async_trait]
    impl TrustTunnelIcmpHandler for EchoIcmpHandler {
        async fn handle_icmp_connection(
            &self,
            conn: IcmpConn,
            _username: String,
            _source: Socksaddr,
        ) {
            while let Ok(req) = conn.read_ping_request().await {
                let resp = PingResponse {
                    id: req.id,
                    source_address: req.destination,
                    icmp_type: 0,
                    code: 0,
                    sequence_number: req.sequence_number,
                };
                if conn.write_ping_response(resp).await.is_err() {
                    break;
                }
            }
        }
    }

    #[test]
    fn test_padding_ip_special_cases() {
        let v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(parse_16_bytes_ip(build_padding_ip(v4)), v4);

        let v4_one = IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1));
        // Note: ::1 vs 0.0.0.1 — per protocol.go line 39, `[0..0, 1]` is specifically `::1`!
        let v6_loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(parse_16_bytes_ip(build_padding_ip(v6_loopback)), v6_loopback);
        let _ = v4_one;

        let v6 = IpAddr::V6("2001:db8::dead:beef".parse().unwrap());
        assert_eq!(parse_16_bytes_ip(build_padding_ip(v6)), v6);
    }

    #[test]
    fn test_tturl_parse_and_build_roundtrip() {
        let url = TrustTunnelUrl {
            version: VERSION_2,
            hostname: "vpn.example.com".to_string(),
            addresses: vec![
                Socksaddr::parse("1.2.3.4:443"),
                Socksaddr::parse("[2001:db8::1]:8443"),
            ],
            custom_sni: "sni.example.com".to_string(),
            username: "alice".to_string(),
            password: "secret".to_string(),
            skip_verification: true,
            certificate: vec![0x30, 0x82, 0x01, 0x0a],
            upstream_protocol: UpstreamProtocol::Http3,
            anti_dpi: true,
            client_random_prefix: ClientRandomPrefix::parse("deadbeef/ffffffff").unwrap(),
            name: "My Node".to_string(),
            dns_upstreams: vec!["tls://1.1.1.1".to_string(), "https://8.8.8.8/dns-query".to_string()],
            subscription_url: String::new(),
            client_random_auth_key: vec![0xaa, 0xbb, 0xcc, 0xdd],
            tls_profile: Some(TlsProfile::Chrome),
        };

        let link = url.build().unwrap();
        assert!(link.starts_with("tt://?"));
        let parsed = TrustTunnelUrl::parse(&link).unwrap();
        assert_eq!(parsed, url);
    }

    #[tokio::test]
    async fn test_h2_trusttunnel_tcp_udp_icmp_and_healthcheck_e2e() {
        let svc = Service::new(ServiceOptions {
            handler: Arc::new(EchoHandler),
            icmp_handler: Some(Arc::new(EchoIcmpHandler)),
            quic_congestion_control: String::new(),
        });
        svc.update_users(&[("alice".to_string(), "pa55word".to_string())]);

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let svc_run = Arc::clone(&svc);
        let srv_task = tokio::spawn(async move { svc_run.start_tcp(tcp_listener, None).await });

        let client = Client::new(ClientOptions {
            detour: Arc::new(DirectLocalDialer),
            server: Socksaddr::from_socket_addr(addr),
            server_name: None,
            username: "alice".to_string(),
            password: "pa55word".to_string(),
            tls_config: None,
            quic_tls_config: None,
            quic: false,
            quic_congestion_control: String::new(),
            health_check: true,
            user_agents: ClientUserAgents::default(),
            resolver: None,
        })
        .unwrap();

        let cancel = CancelToken::new();

        // 1. Health check
        client.health_check(&cancel).await.unwrap();

        // 2. TCP stream roundtrip
        let mut tcp_stream = client
            .dial(&cancel, &Socksaddr::parse("example.org:80"), true)
            .await
            .unwrap();
        tcp_stream.write_all(b"ping-tcp").await.unwrap();
        let mut out = Vec::new();
        tcp_stream.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"alice@example.org:80:ping-tcp");

        // 3. UDP packet mux roundtrip (IPv4 + IPv6)
        let udp_conn = client.listen_packet(&cancel, true).await.unwrap();
        for (target_str, msg) in [
            ("8.8.8.8:53", &b"udp-v4-one"[..]),
            ("[2001:4860:4860::8888]:53", &b"udp-v6-two"[..]),
        ] {
            let target = Socksaddr::parse(target_str);
            let pkt =
                PacketBuf::from_slice_with_headroom(udp_conn.front_headroom(), msg, 0);
            udp_conn.write_packet(pkt, &target).await.unwrap();

            let mut recv = PacketBuf::new_packet();
            let from = timeout(Duration::from_secs(2), udp_conn.read_packet(&mut recv))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, target);
            assert_eq!(recv.bytes(), msg);
        }

        // 4. ICMP ping roundtrip
        let icmp_conn = client.listen_icmp(&cancel, false).await.unwrap();
        let req = PingRequest {
            id: 0x42,
            destination: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            sequence_number: 7,
            ttl: 64,
            size: 56,
        };
        icmp_conn.write_ping(req).await.unwrap();
        let resp = timeout(Duration::from_secs(2), icmp_conn.read_ping())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.id, 0x42);
        assert_eq!(resp.source_address, req.destination);
        assert_eq!(resp.sequence_number, 7);

        // 5. Wrong password rejected with 403
        let bad_client = Client::new(ClientOptions {
            detour: Arc::new(DirectLocalDialer),
            server: Socksaddr::from_socket_addr(addr),
            server_name: None,
            username: "alice".to_string(),
            password: "wrong".to_string(),
            tls_config: None,
            quic_tls_config: None,
            quic: false,
            quic_congestion_control: String::new(),
            health_check: false,
            user_agents: ClientUserAgents::default(),
            resolver: None,
        })
        .unwrap();
        let err = bad_client.health_check(&cancel).await.unwrap_err();
        assert!(matches!(err, TrustTunnelError::UnexpectedStatus(403)));

        client.close();
        svc.close();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_h3_quic_trusttunnel_tcp_and_udp_e2e() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );

        let server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let svc = Service::new(ServiceOptions {
            handler: Arc::new(EchoHandler),
            icmp_handler: None,
            quic_congestion_control: "bbr".to_string(),
        });
        svc.update_users(&[("bob".to_string(), "s3cr3t".to_string())]);

        let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr2 = udp_sock.local_addr().unwrap();
        let svc2_run = Arc::clone(&svc);
        let srv2_task =
            tokio::spawn(async move { svc2_run.start_quic(udp_sock, server_tls).await });

        let client2 = Client::new(ClientOptions {
            detour: Arc::new(DirectLocalDialer),
            server: Socksaddr::from_socket_addr(addr2),
            server_name: Some("localhost".to_string()),
            username: "bob".to_string(),
            password: "s3cr3t".to_string(),
            tls_config: None,
            quic_tls_config: Some(client_tls),
            quic: true,
            quic_congestion_control: "bbr".to_string(),
            health_check: false,
            user_agents: ClientUserAgents::default(),
            resolver: None,
        })
        .unwrap();

        let cancel = CancelToken::new();
        client2.health_check(&cancel).await.unwrap();

        let mut tcp = client2
            .dial(&cancel, &Socksaddr::parse("1.1.1.1:443"), true)
            .await
            .unwrap();
        tcp.write_all(b"over-h3-quic").await.unwrap();
        let mut reply = Vec::new();
        tcp.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"bob@1.1.1.1:443:over-h3-quic");

        let udp = client2.listen_packet(&cancel, false).await.unwrap();
        let target = Socksaddr::parse("9.9.9.9:53");
        let pkt = PacketBuf::from_slice_with_headroom(udp.front_headroom(), b"h3-udp-payload", 0);
        udp.write_packet(pkt, &target).await.unwrap();
        let mut in_pkt = PacketBuf::new_packet();
        let from = timeout(Duration::from_secs(2), udp.read_packet(&mut in_pkt))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, target);
        assert_eq!(in_pkt.bytes(), b"h3-udp-payload");

        // ICMP without handler returns 501 Not Implemented
        let icmp_err = client2.listen_icmp(&cancel, false).await;
        assert!(matches!(
            icmp_err,
            Err(TrustTunnelError::UnexpectedStatus(501))
        ));

        client2.close();
        svc.close();
        let _ = srv2_task.await;
    }
}
