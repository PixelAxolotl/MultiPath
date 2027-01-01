//! Every flow the engine is relaying, for the connections list and for
//! closing flows whose network has gone.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use tokio::sync::Notify;
use tokio::task::AbortHandle;

use crate::net::router::{Lease, Proto, Via};

pub struct Flow {
    pub id: u64,
    pub proto: Proto,
    /// The app's end, on the virtual adapter.
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub started: Instant,
    pub host: OnceLock<String>,
    /// Id of the network carrying the flow, once it's connected.
    pub link: OnceLock<String>,
    epoch: OnceLock<u64>,
    via: OnceLock<Via>,
    pub rx: AtomicU64,
    pub tx: AtomicU64,
    /// Told when a TCP flow's network has gone, so its relay can close the
    /// app's end properly.
    pub lost: Notify,
    losing: AtomicBool,
    abort: Mutex<Option<AbortHandle>>,
}

impl Flow {
    pub fn add_rx(&self, n: u64) {
        self.rx.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_tx(&self, n: u64) {
        self.tx.fetch_add(n, Ordering::Relaxed);
    }

    /// Sets link, epoch and via together; everything a sweep reads is
    /// published before the link.
    pub fn carried_by(&self, lease: &Lease) {
        let _ = self.epoch.set(lease.epoch());
        let _ = self.via.set(lease.via());
        let _ = self.link.set(lease.link.id.clone());
    }

    pub fn via(&self) -> Via {
        self.via.get().copied().unwrap_or(Via::Vpn)
    }

    fn abort(&self) {
        if let Some(handle) = self.abort.lock().unwrap().as_ref() {
            handle.abort();
        }
    }

    /// Ends a flow whose network has gone. Dropping a TCP connection would
    /// leave the app waiting for data that never comes; closing it makes the
    /// app reconnect, through another network. UDP has nothing to close.
    /// False if it was already told, as it stays listed while it closes.
    fn lose(&self) -> bool {
        if self.losing.swap(true, Ordering::Relaxed) {
            return false;
        }
        match self.proto {
            Proto::Tcp => self.lost.notify_one(),
            Proto::Udp => self.abort(),
        }
        true
    }
}

#[derive(Default)]
pub struct Flows {
    next_id: AtomicU64,
    map: Mutex<HashMap<u64, Arc<Flow>>>,
}

impl Flows {
    pub fn open(&self, proto: Proto, src: SocketAddr, dst: SocketAddr) -> Arc<Flow> {
        let flow = Arc::new(Flow {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            proto,
            src,
            dst,
            started: Instant::now(),
            host: OnceLock::new(),
            link: OnceLock::new(),
            epoch: OnceLock::new(),
            via: OnceLock::new(),
            rx: AtomicU64::new(0),
            tx: AtomicU64::new(0),
            lost: Notify::new(),
            losing: AtomicBool::new(false),
            abort: Mutex::new(None),
        });
        self.map.lock().unwrap().insert(flow.id, flow.clone());
        flow
    }

    /// Lets the flow be closed from outside. A flow that has already ended
    /// is left alone.
    pub fn set_abort(&self, id: u64, handle: AbortHandle) {
        if let Some(flow) = self.map.lock().unwrap().get(&id) {
            *flow.abort.lock().unwrap() = Some(handle);
            // The network may have gone before there was a handle to abort.
            if flow.proto == Proto::Udp && flow.losing.load(Ordering::Relaxed) {
                flow.abort();
            }
        }
    }

    pub fn close(&self, id: u64) {
        self.map.lock().unwrap().remove(&id);
    }

    pub fn snapshot(&self) -> Vec<Arc<Flow>> {
        self.map.lock().unwrap().values().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap().len()
    }

    /// Closes flows on `link_id`: all of them for `None`, or only those whose
    /// epoch differs from `Some(current)`. Returns how many were closed.
    pub fn abort_lost(&self, link_id: &str, current: Option<u64>) -> usize {
        self.abort_lost_paths(link_id, current, current)
    }

    /// Like `abort_lost`, judging VPN and direct flows by their own epochs.
    pub fn abort_lost_paths(&self, link_id: &str, vpn: Option<u64>, direct: Option<u64>) -> usize {
        let flows: Vec<Arc<Flow>> = self
            .snapshot()
            .into_iter()
            .filter(|f| f.link.get().map(String::as_str) == Some(link_id))
            .filter(|f| {
                let current = match f.via() {
                    Via::Vpn => vpn,
                    Via::Direct => direct,
                };
                current.is_none_or(|epoch| f.epoch.get().copied() != Some(epoch))
            })
            .collect();
        flows.iter().filter(|f| f.lose()).count()
    }

    pub fn abort_all(&self) {
        self.snapshot().iter().for_each(|f| f.abort());
    }
}

/// Removes its flow from the table when the task relaying it ends, however
/// it ends.
pub struct FlowGuard {
    pub flows: Arc<Flows>,
    pub flow: Arc<Flow>,
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        self.flows.close(self.flow.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([10, 77, 0, 1], port))
    }

    #[tokio::test]
    async fn flows_on_an_old_path_are_closed() {
        let flows = Arc::new(Flows::default());
        let mut tasks = Vec::new();
        for (port, epoch) in [(1, 1), (2, 2)] {
            let flow = flows.open(Proto::Tcp, addr(port), addr(443));
            flow.epoch.set(epoch).unwrap();
            flow.link.set("wifi".into()).unwrap();
            let guard = FlowGuard {
                flows: flows.clone(),
                flow: flow.clone(),
            };
            let task = tokio::spawn(async move {
                guard.flow.lost.notified().await;
            });
            flows.set_abort(flow.id, task.abort_handle());
            tasks.push(task);
        }

        assert_eq!(flows.abort_lost("wifi", Some(2)), 1);
        assert_eq!(flows.abort_lost("wifi", Some(2)), 0);
        for task in tasks {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(50), task).await;
        }
        let left: Vec<_> = flows.snapshot().iter().map(|f| f.src.port()).collect();
        assert_eq!(left, vec![2]);
    }

    #[tokio::test]
    async fn a_udp_flow_lost_before_its_handle_is_set_still_ends() {
        let flows = Flows::default();
        let flow = flows.open(Proto::Udp, addr(1), addr(443));
        flow.link.set("wifi".into()).unwrap();
        let task = tokio::spawn(std::future::pending::<()>());
        assert_eq!(flows.abort_lost("wifi", None), 1);
        flows.set_abort(flow.id, task.abort_handle());
        let ended = tokio::time::timeout(std::time::Duration::from_secs(1), task).await;
        assert!(ended.expect("the relay kept running").is_err());
    }

    #[tokio::test]
    async fn aborting_a_link_closes_only_its_flows() {
        let flows = Arc::new(Flows::default());
        let mut tasks = Vec::new();
        let open = [
            (1, Proto::Tcp, "wifi"),
            (2, Proto::Tcp, "phone"),
            (3, Proto::Udp, "wifi"),
        ];
        for (port, proto, link) in open {
            let flow = flows.open(proto, addr(port), addr(443));
            flow.link.set(link.into()).unwrap();
            let guard = FlowGuard {
                flows: flows.clone(),
                flow: flow.clone(),
            };
            // A TCP relay ends itself when told; a UDP one is stopped.
            let task = tokio::spawn(async move {
                match guard.flow.proto {
                    Proto::Tcp => guard.flow.lost.notified().await,
                    Proto::Udp => std::future::pending::<()>().await,
                }
            });
            flows.set_abort(flow.id, task.abort_handle());
            tasks.push(task);
        }
        assert_eq!(flows.abort_lost("wifi", None), 2);
        // Still closing: not counted again.
        assert_eq!(flows.abort_lost("wifi", None), 0);
        for task in tasks {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(50), task).await;
        }
        let left: Vec<_> = flows.snapshot().iter().map(|f| f.src.port()).collect();
        assert_eq!(left, vec![2]);
    }

    #[tokio::test]
    async fn flows_on_a_shared_link_are_judged_by_their_own_path() {
        let flows = Arc::new(Flows::default());
        let direct = flows.open(Proto::Tcp, addr(1), addr(443));
        direct.epoch.set(5).unwrap();
        direct.via.set(Via::Direct).unwrap();
        direct.link.set("wifi".into()).unwrap();
        let vpn = flows.open(Proto::Tcp, addr(2), addr(443));
        vpn.epoch.set(7).unwrap();
        vpn.via.set(Via::Vpn).unwrap();
        vpn.link.set("wifi".into()).unwrap();

        // A VPN path change (epoch 8) closes only the VPN flow.
        assert_eq!(flows.abort_lost_paths("wifi", Some(8), Some(5)), 1);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), vpn.lost.notified())
                .await
                .is_ok()
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), direct.lost.notified())
                .await
                .is_err()
        );

        // Losing the direct path closes the direct flow too.
        assert_eq!(flows.abort_lost_paths("wifi", Some(8), None), 1);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), direct.lost.notified())
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn carried_by_publishes_via_before_link() {
        let flows = Flows::default();
        let link = Arc::new(crate::net::links::Link::new(
            "wifi".into(),
            crate::net::links::LinkInfo {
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
        ));
        let flow = flows.open(Proto::Tcp, addr(1), addr(443));
        let lease = Lease::new(link.clone(), Proto::Tcp, 3, Via::Direct);
        flow.carried_by(&lease);
        assert_eq!(flow.epoch.get(), Some(&3));
        assert_eq!(flow.via.get(), Some(&Via::Direct));
        assert_eq!(flow.via(), Via::Direct);
        assert_eq!(flow.link.get().map(String::as_str), Some("wifi"));
    }
}
