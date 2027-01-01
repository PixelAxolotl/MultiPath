//! The shared MultiPath adapter every VPN uses: it reads packets once, sorts
//! them to the packet stack or a running tunnel, and writes packets from all of
//! them back to the device.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tun::AbstractDevice;

use super::{tun_config, wintun_path};
use crate::net::wg::translate::{ipv4_source, Translator};

const STACK_CAPACITY: usize = 4096;
const TUNNEL_CAPACITY: usize = 1024;
const ADAPTER_BUFFER: usize = 65_535;
const BIND_TIMEOUT: Duration = Duration::from_secs(1);
const FIRST_INTERNAL_OCTET: u8 = 1;
const LAST_INTERNAL_OCTET: u8 = 254;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

trait DeviceReader: Send {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>>;
}

trait DeviceWriter: Send + Sync {
    fn write(&self, packet: &[u8]) -> io::Result<()>;
    fn close(&self);
}

trait Platform: Send + Sync {
    fn add_address(&self, ip: Ipv4Addr) -> io::Result<Box<dyn Send>>;
    fn wait_bindable(&self, ip: Ipv4Addr) -> BoxFuture<'static, io::Result<()>>;
}

#[derive(Debug, PartialEq, Eq)]
enum Destination {
    Tunnel(Ipv4Addr),
    Stack,
    Drop,
}

fn destination(
    source: Option<Ipv4Addr>,
    is_tunnel: impl FnOnce(Ipv4Addr) -> bool,
    stack_attached: bool,
) -> Destination {
    match source {
        Some(ip) if is_internal(ip) => {
            if is_tunnel(ip) {
                Destination::Tunnel(ip)
            } else {
                Destination::Drop
            }
        }
        _ if stack_attached => Destination::Stack,
        _ => Destination::Drop,
    }
}

fn is_internal(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 10 && octets[1] == 77 && octets[2] == 1
}

#[derive(Default)]
struct AddressPool {
    free: VecDeque<u8>,
    in_use: HashSet<u8>,
}

impl AddressPool {
    fn new() -> AddressPool {
        AddressPool {
            free: (FIRST_INTERNAL_OCTET..=LAST_INTERNAL_OCTET).collect(),
            in_use: HashSet::new(),
        }
    }

    fn allocate(&mut self) -> Option<Ipv4Addr> {
        let octet = self.free.pop_front()?;
        self.in_use.insert(octet);
        Some(Ipv4Addr::new(10, 77, 1, octet))
    }

    fn release(&mut self, ip: Ipv4Addr) {
        let octets = ip.octets();
        if is_internal(ip) && self.in_use.remove(&octets[3]) {
            self.free.push_back(octets[3]);
        }
    }
}

struct StackEntry {
    generation: u64,
    sender: mpsc::Sender<Vec<u8>>,
}

struct Hub {
    stack: Option<StackEntry>,
    tunnels: HashMap<Ipv4Addr, mpsc::Sender<Vec<u8>>>,
    addresses: AddressPool,
    next_stack_generation: u64,
    reader_done: bool,
}

impl Hub {
    fn new() -> Hub {
        Hub {
            stack: None,
            tunnels: HashMap::new(),
            addresses: AddressPool::new(),
            next_stack_generation: 0,
            reader_done: false,
        }
    }

    fn detach_stack(&mut self, generation: u64) {
        if self
            .stack
            .as_ref()
            .is_some_and(|entry| entry.generation == generation)
        {
            self.stack = None;
        }
    }
}

struct ReaderExit {
    hub: Arc<Mutex<Hub>>,
}

impl Drop for ReaderExit {
    fn drop(&mut self) {
        let mut hub = self
            .hub
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hub.reader_done = true;
        hub.stack = None;
        hub.tunnels.clear();
    }
}

struct DropCounter {
    count: u64,
    last_log: Option<Instant>,
}

impl DropCounter {
    fn new() -> DropCounter {
        DropCounter {
            count: 0,
            last_log: None,
        }
    }

    fn dropped(&mut self) {
        self.count += 1;
        let due = match self.last_log {
            None => true,
            Some(at) => at.elapsed() >= Duration::from_secs(1),
        };
        if due {
            log::debug!("shared adapter dropped {} packets", self.count);
            self.count = 0;
            self.last_log = Some(Instant::now());
        }
    }
}

pub struct SharedAdapter {
    if_index: u32,
    writer: Arc<dyn DeviceWriter>,
    platform: Arc<dyn Platform>,
    hub: Arc<Mutex<Hub>>,
    reader: JoinHandle<()>,
}

impl SharedAdapter {
    fn new(
        if_index: u32,
        mut reader: Box<dyn DeviceReader>,
        writer: Arc<dyn DeviceWriter>,
        platform: Arc<dyn Platform>,
    ) -> Arc<SharedAdapter> {
        let hub = Arc::new(Mutex::new(Hub::new()));
        let reader_hub = hub.clone();
        let reader_task = tokio::spawn(async move {
            let _exit = ReaderExit {
                hub: reader_hub.clone(),
            };
            let mut buf = vec![0u8; ADAPTER_BUFFER];
            let mut drops = DropCounter::new();
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(len) => route_packet(&reader_hub, &buf[..len], &mut drops),
                    Err(err) => {
                        log::debug!("shared adapter read failed: {err}");
                        break;
                    }
                }
            }
        });
        Arc::new(SharedAdapter {
            if_index,
            writer,
            platform,
            hub,
            reader: reader_task,
        })
    }

    pub async fn open() -> io::Result<Arc<SharedAdapter>> {
        let wintun = wintun_path();
        if !wintun.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is missing", wintun.display()),
            ));
        }
        // Stale routes from a crashed run are removed by the caller before this
        // opens, never here: while the engine runs they belong to the live adapter.
        // Dropping the future awaiting this does not cancel the blocking creation;
        // a discarded result drops the device halves, closing the adapter.
        let (reader, writer, if_index) = tokio::task::spawn_blocking(
            move || -> io::Result<(RealReader, tun::DeviceWriter, u32)> {
                // A restarting copy can still be closing the same-named adapter.
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    let attempt = || -> io::Result<(RealReader, tun::DeviceWriter, u32)> {
                        let mut config = tun_config();
                        config.metric(crate::sys::IDLE_METRIC as u16);
                        config.platform_config(|p| {
                            p.wintun_file(wintun.clone().into_os_string());
                        });
                        let device = tun::create(&config).map_err(io::Error::other)?;
                        let if_index = device.tun_index().map_err(io::Error::other)? as u32;
                        let device = tun::AsyncDevice::new(device)?;
                        let (writer, reader) = device.split()?;
                        Ok((RealReader { reader }, writer, if_index))
                    };
                    match attempt() {
                        Ok(created) => return Ok(created),
                        Err(err) => {
                            if Instant::now() >= deadline {
                                return Err(err);
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            },
        )
        .await
        .map_err(io::Error::other)??;
        log::info!("adapter up on interface {if_index}");
        Ok(SharedAdapter::new(
            if_index,
            Box::new(reader),
            Arc::new(RealWriter::new(writer)),
            Arc::new(WindowsPlatform { if_index }),
        ))
    }

    pub fn if_index(&self) -> u32 {
        self.if_index
    }

    pub fn is_running(&self) -> bool {
        !self.reader.is_finished()
    }

    pub fn attach_stack(self: &Arc<Self>) -> StackPort {
        let (sender, receiver) = mpsc::channel(STACK_CAPACITY);
        let generation = {
            let mut hub = self.hub.lock().unwrap();
            let generation = hub.next_stack_generation;
            hub.next_stack_generation = hub.next_stack_generation.wrapping_add(1);
            if !hub.reader_done {
                hub.stack = Some(StackEntry { generation, sender });
            }
            generation
        };
        StackPort {
            adapter: self.clone(),
            receiver,
            generation,
        }
    }

    pub async fn add_tunnel(
        self: &Arc<Self>,
        external: Ipv4Addr,
        mtu: u16,
    ) -> io::Result<TunnelPort> {
        let internal = {
            let mut hub = self.hub.lock().unwrap();
            if hub.reader_done {
                return Err(io::Error::other("the shared adapter stopped"));
            }
            hub.addresses
                .allocate()
                .ok_or_else(|| io::Error::other("all internal VPN addresses are in use"))?
        };
        let (from_tx, from_adapter) = mpsc::channel::<Vec<u8>>(TUNNEL_CAPACITY);
        let (to_adapter, mut from_port) = mpsc::channel::<Vec<u8>>(TUNNEL_CAPACITY);
        let mut guard = TunnelGuard {
            adapter: Arc::clone(self),
            internal,
            address: None,
            writer_stop: None,
            writer_task: None,
            registered: false,
            released: false,
        };
        self.hub.lock().unwrap().tunnels.insert(internal, from_tx);
        guard.registered = true;
        let address = self.platform.add_address(internal)?;
        guard.address = Some(address);
        self.platform.wait_bindable(internal).await?;
        let (writer_stop, mut stop_rx) = watch::channel(false);
        let writer = self.writer.clone();
        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    packet = from_port.recv() => match packet {
                        Some(packet) => {
                            if let Err(err) = writer.write(&packet) {
                                log::debug!("shared adapter write failed: {err}");
                            }
                        }
                        None => break,
                    },
                }
            }
        });
        guard.writer_stop = Some(writer_stop);
        guard.writer_task = Some(writer_task);
        Ok(TunnelPort {
            internal,
            from_adapter,
            to_adapter,
            guard,
            translator: Translator::new(internal, external, mtu),
        })
    }
}

impl Drop for SharedAdapter {
    fn drop(&mut self) {
        // Signal the blocked device read before cancelling the reader task.
        self.writer.close();
        self.reader.abort();
    }
}

fn route_packet(hub: &Mutex<Hub>, packet: &[u8], drops: &mut DropCounter) {
    let source = ipv4_source(packet);
    let mut state = hub.lock().unwrap();
    let destination = destination(
        source,
        |ip| state.tunnels.contains_key(&ip),
        state.stack.is_some(),
    );
    match destination {
        Destination::Tunnel(ip) => {
            let closed = match state.tunnels.get(&ip) {
                Some(sender) => match sender.try_send(packet.to_vec()) {
                    Ok(()) => false,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        drops.dropped();
                        false
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        drops.dropped();
                        true
                    }
                },
                None => {
                    drops.dropped();
                    false
                }
            };
            if closed {
                state.tunnels.remove(&ip);
            }
        }
        Destination::Stack => {
            let mut closed = false;
            match state.stack.as_ref() {
                Some(entry) => match entry.sender.try_send(packet.to_vec()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => drops.dropped(),
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        drops.dropped();
                        closed = true;
                    }
                },
                None => drops.dropped(),
            }
            if closed {
                state.stack = None;
            }
        }
        Destination::Drop => drops.dropped(),
    }
}

pub struct StackPort {
    adapter: Arc<SharedAdapter>,
    receiver: mpsc::Receiver<Vec<u8>>,
    generation: u64,
}

impl AsyncRead for StackPort {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.receiver.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                // ipstack retries an end of file at once, without pausing.
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Ready(Some(packet)) => {
                    if packet.is_empty() || packet.len() > buf.remaining() {
                        continue;
                    }
                    buf.put_slice(&packet);
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for StackPort {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // ipstack ends on a write error, so a full queue only loses this packet.
        if let Err(err) = self.get_mut().adapter.writer.write(buf) {
            log::debug!("shared adapter write failed: {err}");
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for StackPort {
    fn drop(&mut self) {
        self.adapter
            .hub
            .lock()
            .unwrap()
            .detach_stack(self.generation);
    }
}

pub struct TunnelPort {
    pub internal: Ipv4Addr,
    pub from_adapter: mpsc::Receiver<Vec<u8>>,
    pub to_adapter: mpsc::Sender<Vec<u8>>,
    guard: TunnelGuard,
    translator: Translator,
}

pub(crate) struct TunnelGuard {
    adapter: Arc<SharedAdapter>,
    internal: Ipv4Addr,
    address: Option<Box<dyn Send>>,
    writer_stop: Option<watch::Sender<bool>>,
    writer_task: Option<JoinHandle<()>>,
    registered: bool,
    released: bool,
}

impl TunnelGuard {
    pub(crate) fn unregister(&mut self) {
        if self.registered {
            self.registered = false;
            self.adapter
                .hub
                .lock()
                .unwrap()
                .tunnels
                .remove(&self.internal);
        }
        if let Some(stop) = self.writer_stop.take() {
            let _ = stop.send(true);
        }
        if let Some(task) = self.writer_task.take() {
            task.abort();
        }
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        self.unregister();
        self.address.take();
        if !self.released {
            self.released = true;
            self.adapter
                .hub
                .lock()
                .unwrap()
                .addresses
                .release(self.internal);
        }
    }
}

impl TunnelPort {
    pub(crate) fn into_parts(
        self,
    ) -> (
        TunnelGuard,
        Ipv4Addr,
        mpsc::Receiver<Vec<u8>>,
        mpsc::Sender<Vec<u8>>,
        Translator,
    ) {
        (
            self.guard,
            self.internal,
            self.from_adapter,
            self.to_adapter,
            self.translator,
        )
    }
}

struct RealReader {
    reader: tun::DeviceReader,
}

impl DeviceReader for RealReader {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.reader.read(buf).await })
    }
}

struct RealWriter {
    writer: tun::DeviceWriter,
}

impl RealWriter {
    fn new(writer: tun::DeviceWriter) -> RealWriter {
        RealWriter { writer }
    }
}

impl DeviceWriter for RealWriter {
    fn write(&self, packet: &[u8]) -> io::Result<()> {
        let mut writer = self.writer.clone();
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(&mut writer).poll_write(&mut cx, packet) {
            Poll::Ready(Ok(len)) if len == packet.len() => Ok(()),
            Poll::Ready(Ok(_)) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "adapter wrote a partial packet",
            )),
            Poll::Ready(Err(err)) => Err(err),
            Poll::Pending => Err(io::Error::other("adapter write parked")),
        }
    }

    fn close(&self) {
        let mut writer = self.writer.clone();
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::new(&mut writer).poll_shutdown(&mut cx);
    }
}

struct WindowsPlatform {
    if_index: u32,
}

impl Platform for WindowsPlatform {
    fn add_address(&self, ip: Ipv4Addr) -> io::Result<Box<dyn Send>> {
        let address = crate::sys::Address::add(self.if_index, IpAddr::V4(ip), 32, true)?;
        Ok(Box::new(address))
    }

    fn wait_bindable(&self, ip: Ipv4Addr) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + BIND_TIMEOUT;
            let err = loop {
                match tokio::net::UdpSocket::bind(SocketAddrV4::new(ip, 0)).await {
                    Ok(socket) => {
                        drop(socket);
                        return Ok(());
                    }
                    Err(err) => {
                        let now = tokio::time::Instant::now();
                        if now >= deadline {
                            break err;
                        }
                        let remaining = deadline - now;
                        let delay = if remaining < Duration::from_millis(20) {
                            remaining
                        } else {
                            Duration::from_millis(20)
                        };
                        tokio::time::sleep(delay).await;
                    }
                }
            };
            Err(err)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::wg::translate::ipv4_source;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    const IF_INDEX: u32 = 42;
    /// The fake device refuses this packet, as Wintun does when its queue is full.
    const FULL_QUEUE: &[u8] = b"full";
    const EXTERNAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    fn packet_from(source: Ipv4Addr) -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&[203, 0, 113, 9]);
        packet
    }

    fn large_packet_from(source: Ipv4Addr, payload_len: usize) -> Vec<u8> {
        let total = 20 + payload_len;
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&[203, 0, 113, 9]);
        packet
    }

    fn ipv6_packet() -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet
    }

    struct FakeReader {
        packets: mpsc::Receiver<Vec<u8>>,
        closed: Arc<AtomicBool>,
    }

    impl Drop for FakeReader {
        fn drop(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    impl DeviceReader for FakeReader {
        fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
            Box::pin(async move {
                match self.packets.recv().await {
                    Some(packet) => {
                        if packet.len() > buf.len() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "packet too large",
                            ));
                        }
                        buf[..packet.len()].copy_from_slice(&packet);
                        Ok(packet.len())
                    }
                    None => Ok(0),
                }
            })
        }
    }

    struct FakeWriter {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        closed: Arc<AtomicBool>,
    }

    impl DeviceWriter for FakeWriter {
        fn write(&self, packet: &[u8]) -> io::Result<()> {
            if packet == FULL_QUEUE {
                return Err(io::Error::other("the queue is full"));
            }
            self.sent.lock().unwrap().push(packet.to_vec());
            Ok(())
        }

        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct FakePlatformState {
        added: Mutex<Vec<Ipv4Addr>>,
        removed: Mutex<Vec<Ipv4Addr>>,
        fail_add: AtomicBool,
        fail_bind: AtomicBool,
    }

    struct FakePlatform {
        state: Arc<FakePlatformState>,
    }

    struct FakeAddress {
        ip: Ipv4Addr,
        state: Arc<FakePlatformState>,
    }

    impl Drop for FakeAddress {
        fn drop(&mut self) {
            self.state.removed.lock().unwrap().push(self.ip);
        }
    }

    impl Platform for FakePlatform {
        fn add_address(&self, ip: Ipv4Addr) -> io::Result<Box<dyn Send>> {
            if self.state.fail_add.load(Ordering::SeqCst) {
                return Err(io::Error::other("adding the address failed"));
            }
            self.state.added.lock().unwrap().push(ip);
            Ok(Box::new(FakeAddress {
                ip,
                state: self.state.clone(),
            }))
        }

        fn wait_bindable(&self, _ip: Ipv4Addr) -> BoxFuture<'static, io::Result<()>> {
            let fail = self.state.fail_bind.load(Ordering::SeqCst);
            Box::pin(async move {
                if fail {
                    Err(io::Error::other("binding to the address failed"))
                } else {
                    Ok(())
                }
            })
        }
    }

    struct Fake {
        adapter: Arc<SharedAdapter>,
        inject: mpsc::Sender<Vec<u8>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        platform: Arc<FakePlatformState>,
    }

    fn fake_adapter() -> Fake {
        let (inject, packets) = mpsc::channel(65_536);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let writer_closed = Arc::new(AtomicBool::new(false));
        let reader_closed = Arc::new(AtomicBool::new(false));
        let platform = Arc::new(FakePlatformState::default());
        let reader = Box::new(FakeReader {
            packets,
            closed: reader_closed.clone(),
        });
        let writer = Arc::new(FakeWriter {
            sent: sent.clone(),
            closed: writer_closed.clone(),
        });
        let adapter = SharedAdapter::new(
            IF_INDEX,
            reader,
            writer,
            Arc::new(FakePlatform {
                state: platform.clone(),
            }),
        );
        Fake {
            adapter,
            inject,
            sent,
            platform,
        }
    }

    async fn wait_until(mut cond: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("condition was not reached");
    }

    #[test]
    fn sorting_looks_only_at_the_source() {
        use Destination::*;
        let internal = Ipv4Addr::new(10, 77, 1, 2);
        assert_eq!(
            destination(Some(internal), |ip| ip == internal, true),
            Tunnel(internal)
        );
        assert_eq!(
            destination(Some(internal), |ip| ip == internal, false),
            Tunnel(internal)
        );
        assert_eq!(
            destination(Some(Ipv4Addr::new(10, 77, 1, 3)), |ip| ip == internal, true),
            Drop
        );
        assert_eq!(
            destination(Some(Ipv4Addr::new(10, 77, 0, 1)), |ip| ip == internal, true),
            Stack
        );
        assert_eq!(
            destination(Some(Ipv4Addr::new(8, 8, 8, 8)), |_| false, true),
            Stack
        );
        assert_eq!(destination(None, |_| false, true), Stack);
        assert_eq!(
            destination(Some(Ipv4Addr::new(8, 8, 8, 8)), |_| false, false),
            Drop
        );
        assert_eq!(destination(None, |_| false, false), Drop);
    }

    #[tokio::test]
    async fn the_same_vpn_address_twice_stays_apart() {
        let fake = fake_adapter();
        let mut first = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        let mut second = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        assert_ne!(first.internal, second.internal);

        let packet = packet_from(first.internal);
        fake.inject.send(packet.clone()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_millis(100), first.from_adapter.recv())
            .await
            .expect("first tunnel did not get its packet")
            .unwrap();
        assert_eq!(got, packet);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), second.from_adapter.recv())
                .await
                .is_err(),
            "packet went to the wrong tunnel"
        );

        let packet = packet_from(second.internal);
        fake.inject.send(packet.clone()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_millis(100), second.from_adapter.recv())
            .await
            .expect("second tunnel did not get its packet")
            .unwrap();
        assert_eq!(got, packet);
    }

    #[tokio::test]
    async fn packets_from_a_stopped_tunnel_are_dropped() {
        let fake = fake_adapter();
        let mut stack = fake.adapter.attach_stack();
        let port = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        let internal = port.internal;
        let to_adapter = port.to_adapter.clone();
        let before_stop = packet_from(Ipv4Addr::new(8, 8, 8, 8));
        port.to_adapter.try_send(before_stop.clone()).unwrap();
        wait_until(|| !fake.sent.lock().unwrap().is_empty()).await;
        assert_eq!(fake.sent.lock().unwrap()[0], before_stop);
        drop(port);

        // A stopped tunnel's adapter->tunnel and tunnel->adapter packets are
        // dropped, never routed to the stack or written to the adapter.
        fake.inject.send(packet_from(internal)).await.unwrap();
        let other = packet_from(Ipv4Addr::new(1, 1, 1, 1));
        fake.inject.send(other.clone()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_millis(100), stack.read(&mut buf))
            .await
            .expect("stack did not get the non-internal packet")
            .unwrap();
        assert_eq!(&buf[..n], &other[..]);

        let _ = to_adapter.try_send(packet_from(Ipv4Addr::new(8, 8, 8, 8)));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            fake.sent.lock().unwrap().len(),
            1,
            "stopped tunnel wrote to the adapter"
        );
    }

    #[tokio::test]
    async fn internal_addresses_arent_reused_at_once() {
        let fake = fake_adapter();
        let first = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        assert_eq!(first.internal, Ipv4Addr::new(10, 77, 1, 1));
        drop(first);
        assert_eq!(
            fake.platform.removed.lock().unwrap().as_slice(),
            &[Ipv4Addr::new(10, 77, 1, 1)]
        );
        let second = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        assert_eq!(second.internal, Ipv4Addr::new(10, 77, 1, 2));
    }

    #[tokio::test]
    async fn a_dropped_tunnel_port_frees_its_address_last() {
        let fake = fake_adapter();
        let first = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        let second = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        assert_eq!(first.internal, Ipv4Addr::new(10, 77, 1, 1));
        assert_eq!(second.internal, Ipv4Addr::new(10, 77, 1, 2));
        drop(first);

        let mut ports = Vec::new();
        for octet in 3..=254u8 {
            let port = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
            assert_eq!(port.internal, Ipv4Addr::new(10, 77, 1, octet));
            ports.push(port);
        }
        let last = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        assert_eq!(
            last.internal,
            Ipv4Addr::new(10, 77, 1, 1),
            "the just-freed address was reused before the others"
        );
        ports.push(last);
        ports.push(second);
    }

    #[tokio::test]
    async fn all_addresses_in_use_is_an_error() {
        let fake = fake_adapter();
        let mut ports = Vec::new();
        for _ in 0..254 {
            ports.push(fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap());
        }
        let unique: HashSet<_> = ports.iter().map(|port| port.internal).collect();
        assert_eq!(unique.len(), 254);
        match fake.adapter.add_tunnel(EXTERNAL, 1280).await {
            Ok(_) => panic!("expected all addresses to be in use"),
            Err(err) => assert!(err.to_string().contains("in use"), "{err}"),
        }
        let freed = ports.remove(0).internal;
        let after = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        assert_eq!(after.internal, freed);
        drop(ports);
    }

    #[tokio::test]
    async fn a_full_stack_channel_doesnt_hold_up_tunnels() {
        let fake = fake_adapter();
        let _stack = fake.adapter.attach_stack();
        let mut tunnel = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        let stack_packet = packet_from(Ipv4Addr::new(8, 8, 8, 8));
        for _ in 0..=STACK_CAPACITY {
            fake.inject.send(stack_packet.clone()).await.unwrap();
        }
        let tunnel_packet = packet_from(tunnel.internal);
        fake.inject.send(tunnel_packet.clone()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(1), tunnel.from_adapter.recv())
            .await
            .expect("a full stack channel held up a tunnel")
            .unwrap();
        assert_eq!(got, tunnel_packet);
    }

    #[tokio::test]
    async fn a_stack_port_returns_one_packet_per_read_and_ends_when_the_reader_does() {
        let fake = fake_adapter();
        let mut stack = fake.adapter.attach_stack();

        let first = packet_from(Ipv4Addr::new(8, 8, 8, 8));
        let second = packet_from(Ipv4Addr::new(1, 1, 1, 1));
        fake.inject.send(first.clone()).await.unwrap();
        fake.inject.send(second.clone()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = stack.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &first[..]);
        let n = stack.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &second[..]);

        let too_big = large_packet_from(Ipv4Addr::new(9, 9, 9, 9), 40);
        let next = packet_from(Ipv4Addr::new(5, 6, 7, 8));
        fake.inject.send(too_big).await.unwrap();
        fake.inject.send(next.clone()).await.unwrap();
        let mut small = [0u8; 20];
        let n = stack.read(&mut small).await.unwrap();
        assert_eq!(
            &small[..n],
            &next[..],
            "a packet was cut instead of dropped"
        );

        let write_packet = packet_from(Ipv4Addr::new(4, 4, 4, 4));
        let written = stack.write(&write_packet).await.unwrap();
        assert_eq!(written, write_packet.len());
        assert_eq!(&fake.sent.lock().unwrap()[..], &[write_packet]);

        drop(fake);
        // The packet stack spins on an end of file, but ignores an error.
        tokio::time::timeout(Duration::from_millis(100), stack.read(&mut buf))
            .await
            .expect("stack port did not end")
            .unwrap_err();
    }

    #[tokio::test]
    async fn a_refused_packet_doesnt_end_the_stack() {
        let fake = fake_adapter();
        let mut stack = fake.adapter.attach_stack();
        stack.write_all(FULL_QUEUE).await.unwrap();
        let packet = packet_from(Ipv4Addr::new(4, 4, 4, 4));
        stack.write_all(&packet).await.unwrap();
        assert_eq!(&fake.sent.lock().unwrap()[..], &[packet]);
    }

    #[tokio::test]
    async fn an_old_stack_port_doesnt_detach_a_new_one() {
        let fake = fake_adapter();
        let old = fake.adapter.attach_stack();
        let mut new = fake.adapter.attach_stack();
        drop(old);
        let packet = packet_from(Ipv4Addr::new(8, 8, 8, 8));
        fake.inject.send(packet.clone()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_millis(100), new.read(&mut buf))
            .await
            .expect("new stack port was detached")
            .unwrap();
        assert_eq!(&buf[..n], &packet[..]);
    }

    #[tokio::test]
    async fn an_ipv6_packet_goes_to_the_stack() {
        let fake = fake_adapter();
        let mut stack = fake.adapter.attach_stack();
        let packet = ipv6_packet();
        fake.inject.send(packet.clone()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_millis(100), stack.read(&mut buf))
            .await
            .expect("IPv6 packet was not routed to the stack")
            .unwrap();
        assert_eq!(&buf[..n], &packet[..]);
        assert!(ipv4_source(&packet).is_none());
    }

    #[tokio::test]
    async fn a_failed_tunnel_leaves_nothing_behind() {
        let fake = fake_adapter();
        let mut stack = fake.adapter.attach_stack();
        fake.platform.fail_add.store(true, Ordering::SeqCst);
        assert!(fake.adapter.add_tunnel(EXTERNAL, 1280).await.is_err());
        assert!(fake.platform.added.lock().unwrap().is_empty());
        assert!(fake.platform.removed.lock().unwrap().is_empty());

        fake.platform.fail_add.store(false, Ordering::SeqCst);
        fake.platform.fail_bind.store(true, Ordering::SeqCst);
        assert!(fake.adapter.add_tunnel(EXTERNAL, 1280).await.is_err());
        assert_eq!(fake.platform.added.lock().unwrap().len(), 1);
        assert_eq!(fake.platform.removed.lock().unwrap().len(), 1);
        fake.inject
            .send(packet_from(Ipv4Addr::new(10, 77, 1, 2)))
            .await
            .unwrap();
        let marker = packet_from(Ipv4Addr::new(9, 9, 9, 9));
        fake.inject.send(marker.clone()).await.unwrap();
        let mut buf = [0u8; 64];
        let n = stack.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &marker[..]);

        fake.platform.fail_bind.store(false, Ordering::SeqCst);
        let port = fake.adapter.add_tunnel(EXTERNAL, 1280).await.unwrap();
        assert_eq!(port.internal, Ipv4Addr::new(10, 77, 1, 3));
    }

    #[tokio::test]
    async fn the_adapter_is_not_running_once_the_reader_ends() {
        let fake = fake_adapter();
        assert!(fake.adapter.is_running());
        let Fake {
            adapter, inject, ..
        } = fake;
        drop(inject);
        wait_until(|| !adapter.is_running()).await;
        assert!(!adapter.is_running());
    }

    #[tokio::test]
    async fn dropping_the_last_owner_stops_the_reader_and_closes_the_device() {
        let (inject, packets) = mpsc::channel(4);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let writer_closed = Arc::new(AtomicBool::new(false));
        let reader_closed = Arc::new(AtomicBool::new(false));
        let platform = Arc::new(FakePlatformState::default());
        let adapter = SharedAdapter::new(
            IF_INDEX,
            Box::new(FakeReader {
                packets,
                closed: reader_closed.clone(),
            }),
            Arc::new(FakeWriter {
                sent,
                closed: writer_closed.clone(),
            }),
            Arc::new(FakePlatform { state: platform }),
        );
        assert!(adapter.is_running());
        let _keep_inject = inject;
        drop(adapter);
        wait_until(|| writer_closed.load(Ordering::SeqCst) && reader_closed.load(Ordering::SeqCst))
            .await;
    }
}
