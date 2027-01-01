//! Relays one captured UDP flow (one app socket talking to one destination)
//! through the network the balancer picks.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use ipstack::IpStackUdpStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::flows::Flow;
use super::owners::Owners;
use super::MTU;
use crate::net::router::{Lease, Router, Via};
use crate::sys;

const DNS_PORT: u16 = 53;
/// The adapter never hands over a bigger datagram, and the stack cuts replies
/// to what fits in one packet, so a bigger buffer is only memory held by every
/// flow (thousands at once with peer-to-peer apps).
const DATAGRAM_BUFFER: usize = MTU as usize;
const RECHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

pub(crate) type ViaFuture = Pin<Box<dyn Future<Output = Via> + Send + 'static>>;

pub(crate) trait DatagramSocket {
    fn send<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;
    fn recv<'a>(
        &'a self,
        data: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;
}

impl DatagramSocket for UdpSocket {
    fn send<'a>(
        &'a self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(UdpSocket::send(self, data))
    }

    fn recv<'a>(
        &'a self,
        data: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(UdpSocket::recv(self, data))
    }
}

pub async fn handle(
    inbound: IpStackUdpStream,
    router: Arc<Router>,
    flow: Arc<Flow>,
    owners: Arc<Owners>,
) {
    let dst = flow.dst;
    let via = super::flow_via(&router, &flow, &owners).await;
    // QUIC hides the site name, so flows stick by destination address.
    let key = dst.ip().to_string();
    let (lease, socket) = match router.bind_udp(dst, Some(&key), via) {
        Ok(bound) => bound,
        Err(err) => {
            log::debug!("udp {dst}: {err}");
            return;
        }
    };
    flow.carried_by(&lease);
    if let Err(err) = socket.connect(dst).await {
        log::debug!("udp {dst}: {err}");
        return;
    }
    let (in_r, in_w) = tokio::io::split(inbound);
    let router_recheck = router.clone();
    let flow_recheck = flow.clone();
    let owners_recheck = owners.clone();
    let recheck = move || -> ViaFuture {
        let router = router_recheck.clone();
        let flow = flow_recheck.clone();
        let owners = owners_recheck.clone();
        Box::pin(async move { super::flow_via(&router, &flow, &owners).await })
    };
    relay(in_r, in_w, &socket, dst, via, recheck, &lease, &flow).await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay<R, W, S, C>(
    mut in_r: R,
    mut in_w: W,
    socket: &S,
    dst: SocketAddr,
    mut via: Via,
    mut recheck: C,
    lease: &Lease,
    flow: &Flow,
) where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
    S: DatagramSocket + Sync,
    C: FnMut() -> ViaFuture + Send,
{
    let mut up = vec![0u8; DATAGRAM_BUFFER];
    let mut down = vec![0u8; DATAGRAM_BUFFER];
    let mut unanswered: u32 = 0;
    let mut last_send = Instant::now();
    loop {
        tokio::select! {
            // Questions first, so one already waiting is sent before an
            // answer can end a DNS flow.
            biased;
            // The stack ends the flow (with an error) after it has been idle.
            read = in_r.read(&mut up) => {
                let Ok(n @ 1..) = read else { break };
                if via == Via::Direct && last_send.elapsed() >= RECHECK_INTERVAL {
                    via = recheck().await;
                    if via != Via::Direct {
                        break;
                    }
                    last_send = Instant::now();
                }
                if socket.send(&up[..n]).await.is_ok() {
                    lease.count_tx(n as u64);
                    flow.add_tx(n as u64);
                    unanswered += 1;
                    last_send = Instant::now();
                }
            }
            received = socket.recv(&mut down) => match received {
                Ok(n) => {
                    if in_w.write_all(&down[..n]).await.is_err() {
                        break;
                    }
                    lease.count_rx(n as u64);
                    flow.add_rx(n as u64);
                    // A DNS lookup is done once every question has its
                    // answer. glibc asks for A and AAAA from one socket.
                    unanswered = unanswered.saturating_sub(1);
                    if dst.port() == DNS_PORT && unanswered == 0 {
                        break;
                    }
                }
                // An ICMP "port unreachable" for an earlier datagram; the
                // flow itself may carry on.
                Err(err) if err.kind() == io::ErrorKind::ConnectionReset => {}
                // A reply too big for one packet; it couldn't reach the app.
                Err(err) if sys::is_oversized_datagram(&err) => {}
                Err(_) => break,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Flows;
    use crate::net::links::{Link, LinkInfo};
    use crate::net::router::Proto;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;
    use tokio::time::Duration;

    #[derive(Default)]
    struct FakeSocket {
        sent: Mutex<Vec<Vec<u8>>>,
        sent_notify: Notify,
        replies: tokio::sync::Mutex<VecDeque<Vec<u8>>>,
        reply_ready: Notify,
    }

    impl DatagramSocket for FakeSocket {
        fn send<'a>(
            &'a self,
            data: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
            Box::pin(async move {
                self.sent.lock().unwrap().push(data.to_vec());
                self.sent_notify.notify_one();
                Ok(data.len())
            })
        }

        fn recv<'a>(
            &'a self,
            data: &'a mut [u8],
        ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
            Box::pin(async move {
                loop {
                    if let Some(reply) = self.replies.lock().await.pop_front() {
                        let n = reply.len().min(data.len());
                        data[..n].copy_from_slice(&reply[..n]);
                        return Ok(n);
                    }
                    self.reply_ready.notified().await;
                }
            })
        }
    }

    fn test_link() -> Arc<Link> {
        Arc::new(Link::new(
            "wifi".into(),
            LinkInfo {
                if_index: 1,
                name: "wifi".into(),
                description: String::new(),
                kind: "wifi",
                ipv4: Some(std::net::Ipv4Addr::new(192, 168, 1, 2)),
                ipv6: None,
                gateway: None,
                speed_bps: None,
                present: true,
            },
        ))
    }

    fn test_flow() -> (Arc<Flow>, Lease) {
        let link = test_link();
        let lease = Lease::new(link, Proto::Udp, 0, Via::Direct);
        let flow = Flows::default().open(
            Proto::Udp,
            "10.77.0.1:5000".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        );
        (flow, lease)
    }

    #[tokio::test(start_paused = true)]
    async fn a_reused_udp_port_ends_the_direct_flow_before_the_next_datagram() {
        let (inbound, mut app) = tokio::io::duplex(1024);
        let (in_r, in_w) = tokio::io::split(inbound);
        let socket = FakeSocket::default();
        let (flow, lease) = test_flow();
        let dst = flow.dst;
        let rechecks = Arc::new(AtomicUsize::new(0));
        let vpn = Arc::new(AtomicBool::new(false));
        let recheck = {
            let rechecks = rechecks.clone();
            let vpn = vpn.clone();
            move || -> ViaFuture {
                let rechecks = rechecks.clone();
                let vpn = vpn.clone();
                Box::pin(async move {
                    rechecks.fetch_add(1, Ordering::SeqCst);
                    if vpn.load(Ordering::SeqCst) {
                        Via::Vpn
                    } else {
                        Via::Direct
                    }
                })
            }
        };
        let driver = async {
            app.write_all(b"one").await.unwrap();
            socket.sent_notify.notified().await;
            // A reply four seconds later must not count as sending.
            tokio::time::advance(Duration::from_secs(4)).await;
            socket.replies.lock().await.push_back(b"pong".to_vec());
            socket.reply_ready.notify_one();
            let mut reply = [0u8; 4];
            app.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            tokio::time::advance(Duration::from_secs(2)).await;
            vpn.store(true, Ordering::SeqCst);
            app.write_all(b"two").await.unwrap();
        };
        let run = async {
            tokio::join!(
                relay(
                    in_r,
                    in_w,
                    &socket,
                    dst,
                    Via::Direct,
                    recheck,
                    &lease,
                    &flow
                ),
                driver,
            );
        };
        tokio::time::timeout(Duration::from_secs(60), run)
            .await
            .expect("relay did not end the direct flow");
        assert_eq!(
            *socket.sent.lock().unwrap(),
            vec![b"one".to_vec()],
            "the datagram was sent after the owner changed"
        );
        assert_eq!(rechecks.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn vpn_udp_flows_are_not_rechecked() {
        let (inbound, mut app) = tokio::io::duplex(1024);
        let (in_r, in_w) = tokio::io::split(inbound);
        let socket = FakeSocket::default();
        let (flow, lease) = test_flow();
        let dst = flow.dst;
        let rechecks = Arc::new(AtomicUsize::new(0));
        let recheck = {
            let rechecks = rechecks.clone();
            move || -> ViaFuture {
                let rechecks = rechecks.clone();
                Box::pin(async move {
                    rechecks.fetch_add(1, Ordering::SeqCst);
                    Via::Vpn
                })
            }
        };
        let driver = async {
            app.write_all(b"one").await.unwrap();
            socket.sent_notify.notified().await;
            tokio::time::advance(Duration::from_secs(6)).await;
            app.write_all(b"two").await.unwrap();
            socket.sent_notify.notified().await;
            drop(app);
        };
        let run = async {
            tokio::join!(
                relay(in_r, in_w, &socket, dst, Via::Vpn, recheck, &lease, &flow),
                driver,
            );
        };
        tokio::time::timeout(Duration::from_secs(60), run)
            .await
            .expect("vpn relay did not finish");
        assert_eq!(socket.sent.lock().unwrap().len(), 2);
        assert_eq!(rechecks.load(Ordering::SeqCst), 0);
    }
}
