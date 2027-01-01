//! Carries packets between a virtual adapter and its WireGuard peer over one
//! pinned UDP socket: boringtun does the crypto, this just moves the bytes.

use boringtun::noise::{errors::WireGuardError, Tunn, TunnResult};
use std::time::Duration;
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time,
};

use super::translate::Translator;

// Sized for the largest UDP datagram plus WireGuard's 32-byte overhead; a handshake
// initiation (148 bytes) fits comfortably too.
const BUF: usize = 65_535 + 32;

/// The default 64 KB holds about 45 packets, so a fast download overflows it.
const RECV_BUFFER: usize = 4 * 1024 * 1024;

pub fn make_room_for_bursts(socket: &UdpSocket) {
    if let Err(err) = socket2::SockRef::from(socket).set_recv_buffer_size(RECV_BUFFER) {
        log::warn!("couldn't enlarge the VPN receive buffer: {err}");
    }
}

async fn send_net(socket: &UdpSocket, bytes: &[u8]) {
    // Windows reports an unreachable peer port as ConnectionReset on a connected socket;
    // that must not kill the tunnel, so log and carry on.
    if let Err(err) = socket.send(bytes).await {
        log::debug!("wireguard socket send failed: {err}");
    }
}

async fn restart(tunn: &mut Tunn, socket: &UdpSocket, buf: &mut [u8]) {
    // update_timers leaves the handshake expired with sessions cleared; a fresh
    // handshake initiation clears the stale timers and is what revives the tunnel.
    match tunn.format_handshake_initiation(buf, true) {
        TunnResult::WriteToNetwork(bytes) => send_net(socket, bytes).await,
        TunnResult::Err(err) => log::debug!("wireguard handshake restart failed: {err:?}"),
        _ => {}
    }
}

/// Pumps packets between the adapter channels and the connected peer socket until
/// `stop` is set or its sender is dropped, or either adapter channel is closed.
#[cfg(test)]
pub async fn run(
    tunn: Tunn,
    socket: UdpSocket,
    from_adapter: mpsc::Receiver<Vec<u8>>,
    to_adapter: mpsc::Sender<Vec<u8>>,
    stop: watch::Receiver<bool>,
) {
    run_inner(tunn, socket, from_adapter, to_adapter, stop, None).await;
}

/// Same as [`run`], translating every packet between the port's internal
/// address and the VPN config's own address.
pub async fn run_translated(
    tunn: Tunn,
    socket: UdpSocket,
    from_adapter: mpsc::Receiver<Vec<u8>>,
    to_adapter: mpsc::Sender<Vec<u8>>,
    translator: Translator,
    stop: watch::Receiver<bool>,
) {
    run_inner(
        tunn,
        socket,
        from_adapter,
        to_adapter,
        stop,
        Some(translator),
    )
    .await;
}

async fn run_inner(
    mut tunn: Tunn,
    socket: UdpSocket,
    mut from_adapter: mpsc::Receiver<Vec<u8>>,
    to_adapter: mpsc::Sender<Vec<u8>>,
    mut stop: watch::Receiver<bool>,
    translator: Option<Translator>,
) {
    let mut in_buf = vec![0u8; BUF];
    let mut out_buf = vec![0u8; BUF];
    let mut timer = time::interval(Duration::from_millis(250));

    'outer: loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break 'outer;
                }
            }
            packet = from_adapter.recv() => {
                let Some(packet) = packet else { break 'outer };
                let packets = match &translator {
                    Some(translator) => translator.outgoing(packet),
                    None => vec![packet],
                };
                for packet in packets {
                    // encapsulate panics on a too-small dst, so oversized packets are dropped.
                    if packet.len() + 32 > out_buf.len() {
                        log::debug!("wireguard dropping oversized packet from adapter");
                        continue;
                    }
                    match tunn.encapsulate(&packet, &mut out_buf) {
                        TunnResult::WriteToNetwork(bytes) => send_net(&socket, bytes).await,
                        TunnResult::Err(WireGuardError::ConnectionExpired) => {
                            restart(&mut tunn, &socket, &mut out_buf).await;
                            break;
                        }
                        TunnResult::Err(err) => {
                            log::debug!("wireguard encapsulate failed: {err:?}")
                        }
                        TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                            log::debug!("wireguard encapsulate returned a tunnel packet");
                        }
                        TunnResult::Done => {}
                    }
                }
            }
            received = socket.recv(&mut in_buf) => {
                match received {
                    Ok(len) => {
                        let mut result = tunn.decapsulate(None, &in_buf[..len], &mut out_buf);
                        loop {
                            match result {
                                TunnResult::Done => break,
                                TunnResult::WriteToNetwork(bytes) => {
                                    send_net(&socket, bytes).await;
                                    // Queued packets only leave on a repeat call with an empty datagram.
                                    result = tunn.decapsulate(None, &[], &mut out_buf);
                                }
                                TunnResult::WriteToTunnelV4(bytes, _) => {
                                    let packet = match &translator {
                                        Some(translator) => {
                                            match translator.incoming(bytes.to_vec()) {
                                                Some(packet) => packet,
                                                None => break,
                                            }
                                        }
                                        None => bytes.to_vec(),
                                    };
                                    // A full channel drops the packet like a real link would;
                                    // a closed one means nobody is reading any more.
                                    match to_adapter.try_send(packet) {
                                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                            break 'outer
                                        }
                                    }
                                    break;
                                }
                                // IPv6 inside the tunnel is not carried yet.
                                TunnResult::WriteToTunnelV6(..) => break,
                                TunnResult::Err(WireGuardError::ConnectionExpired) => {
                                    restart(&mut tunn, &socket, &mut out_buf).await;
                                    break;
                                }
                                TunnResult::Err(err) => {
                                    log::debug!("wireguard decapsulate failed: {err:?}");
                                    break;
                                }
                            }
                        }
                    }
                    Err(err) => {
                        // e.g. Windows ConnectionReset when the peer port is unreachable:
                        // not fatal, but pause so a repeating error cannot busy-loop.
                        log::debug!("wireguard socket recv failed: {err}");
                        time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            _ = timer.tick() => {
                match tunn.update_timers(&mut out_buf) {
                    TunnResult::WriteToNetwork(bytes) => send_net(&socket, bytes).await,
                    TunnResult::Err(WireGuardError::ConnectionExpired) => {
                        restart(&mut tunn, &socket, &mut out_buf).await
                    }
                    TunnResult::Err(err) => log::debug!("wireguard timers failed: {err:?}"),
                    TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                        log::debug!("wireguard timers returned a tunnel packet");
                    }
                    TunnResult::Done => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use boringtun::{
        noise::Tunn,
        x25519::{PublicKey, StaticSecret},
    };
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::{
        net::UdpSocket,
        sync::{mpsc, watch},
        time::timeout,
    };

    use super::run;

    fn fresh_key(seed: u128) -> [u8; 32] {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            ^ seed;
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = ((n >> ((i % 16) * 8)) ^ u128::from(i as u32 * 37 + 11)) as u8;
        }
        key
    }

    fn pair() -> (Tunn, Tunn) {
        let a_secret = StaticSecret::from(fresh_key(0xa11ce));
        let a_public = PublicKey::from(&a_secret);
        let b_secret = StaticSecret::from(fresh_key(0xb0b));
        let b_public = PublicKey::from(&b_secret);
        (
            Tunn::new(a_secret, b_public, None, None, 1, None),
            Tunn::new(b_secret, a_public, None, None, 2, None),
        )
    }

    async fn connected_sockets() -> (UdpSocket, UdpSocket) {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.connect(b.local_addr().unwrap()).await.unwrap();
        b.connect(a.local_addr().unwrap()).await.unwrap();
        (a, b)
    }

    fn ipv4_packet() -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([10, 77, 0, 1], [1, 1, 1, 1], 64).udp(50000, 53);
        let mut packet = Vec::with_capacity(header.size(0));
        header.write(&mut packet, &[]).unwrap();
        assert_eq!(packet.len(), 28);
        packet
    }

    #[tokio::test]
    async fn a_packet_crosses_the_tunnel() {
        let (tun_a, tun_b) = pair();
        let (sock_a, sock_b) = connected_sockets().await;
        let (from_a, to_a) = (mpsc::channel(4), mpsc::channel(4));
        let (from_b, mut to_b) = (mpsc::channel(4), mpsc::channel(4));
        let (_stop_a_tx, stop_a) = watch::channel(false);
        let (_stop_b_tx, stop_b) = watch::channel(false);

        let handle_a = tokio::spawn(run(tun_a, sock_a, from_a.1, to_a.0, stop_a));
        let handle_b = tokio::spawn(run(tun_b, sock_b, from_b.1, to_b.0, stop_b));

        let packet = ipv4_packet();
        from_a.0.send(packet.clone()).await.unwrap();
        let got = timeout(Duration::from_secs(5), to_b.1.recv())
            .await
            .expect("packet within 5s")
            .expect("channel open");
        assert_eq!(got, packet);

        handle_a.abort();
        handle_b.abort();
    }

    #[tokio::test]
    async fn a_packet_is_translated_across_the_tunnel() {
        use super::super::translate::Translator;
        use std::net::Ipv4Addr;

        let internal = Ipv4Addr::new(10, 77, 1, 2);
        let external = Ipv4Addr::new(198, 51, 100, 7);
        let remote = Ipv4Addr::new(203, 0, 113, 9);
        let (tun_a, tun_b) = pair();
        let (sock_a, sock_b) = connected_sockets().await;
        let (from_a, mut to_a) = (mpsc::channel(4), mpsc::channel(4));
        let (from_b, mut to_b) = (mpsc::channel(4), mpsc::channel(4));
        let (_stop_a_tx, stop_a) = watch::channel(false);
        let (_stop_b_tx, stop_b) = watch::channel(false);
        let handle_a = tokio::spawn(super::run_translated(
            tun_a,
            sock_a,
            from_a.1,
            to_a.0,
            Translator::new(internal, external, 1280),
            stop_a,
        ));
        let handle_b = tokio::spawn(run(tun_b, sock_b, from_b.1, to_b.0, stop_b));

        let builder =
            etherparse::PacketBuilder::ipv4(internal.octets(), remote.octets(), 64).udp(50000, 443);
        let mut outbound = Vec::new();
        builder.write(&mut outbound, b"hello").unwrap();
        let expected_out = Translator::new(internal, external, 1280).outgoing(outbound.clone());
        from_a.0.send(outbound).await.unwrap();
        let got = timeout(Duration::from_secs(5), to_b.1.recv())
            .await
            .expect("outbound packet within 5s")
            .unwrap();
        assert_eq!(got, expected_out[0]);

        let builder =
            etherparse::PacketBuilder::ipv4(remote.octets(), external.octets(), 64).udp(443, 50000);
        let mut inbound = Vec::new();
        builder.write(&mut inbound, b"reply").unwrap();
        let expected_in = Translator::new(internal, external, 1280)
            .incoming(inbound.clone())
            .unwrap();
        from_b.0.send(inbound).await.unwrap();
        let got = timeout(Duration::from_secs(5), to_a.1.recv())
            .await
            .expect("inbound packet within 5s")
            .unwrap();
        assert_eq!(got, expected_in);

        handle_a.abort();
        handle_b.abort();
    }

    #[tokio::test]
    async fn a_burst_waits_in_the_socket() {
        let (receiver, sender) = connected_sockets().await;
        super::make_room_for_bursts(&receiver);
        for _ in 0..1000 {
            sender.send(&[0; 1400]).await.unwrap();
        }
        let mut buf = [0; 1400];
        let mut got = 0;
        while let Ok(Ok(_)) = timeout(Duration::from_millis(200), receiver.recv(&mut buf)).await {
            got += 1;
        }
        assert_eq!(got, 1000);
    }

    #[tokio::test]
    async fn the_pump_ends_when_stop_is_set() {
        let (tun, _peer) = pair();
        let (sock, _other) = connected_sockets().await;
        let (_from_tx, from_rx) = mpsc::channel::<Vec<u8>>(4);
        let (to, _out_rx) = mpsc::channel::<Vec<u8>>(4);
        let (stop_tx, stop) = watch::channel(false);

        let handle = tokio::spawn(run(tun, sock, from_rx, to, stop));
        stop_tx.send(true).unwrap();
        timeout(Duration::from_secs(5), handle)
            .await
            .expect("pump ends within 5s")
            .unwrap();
    }
}
