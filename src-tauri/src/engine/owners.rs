//! Shared socket-table reads and the UDP negative cache for skip-VPN lookups.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tokio::time::Instant;

use crate::sys::SocketRow;

const NEGATIVE_TTL: Duration = Duration::from_secs(5);

type ReadResult = Option<Arc<Vec<SocketRow>>>;
type Reader = Arc<dyn Fn(bool) -> Option<Vec<SocketRow>> + Send + Sync>;
type NameFn = Arc<dyn Fn(u32) -> Option<String> + Send + Sync>;

struct Table {
    tcp: bool,
    started: AtomicU64,
    slot: Arc<AsyncMutex<(u64, ReadResult)>>,
    reader: Reader,
}

impl Table {
    fn new(tcp: bool, reader: Reader) -> Table {
        Table {
            tcp,
            started: AtomicU64::new(0),
            slot: Arc::new(AsyncMutex::new((0, None))),
            reader,
        }
    }

    async fn rows(&self) -> ReadResult {
        let remembered = self.started.load(Ordering::Acquire);
        let mut slot = Arc::clone(&self.slot).lock_owned().await;
        if slot.0 > remembered {
            return slot.1.clone();
        }
        let read_no = self.started.fetch_add(1, Ordering::AcqRel) + 1;
        let reader = self.reader.clone();
        let tcp = self.tcp;
        let (tx, rx) = oneshot::channel();
        // The guard moves into the blocking task, so a cancelled caller can't
        // abort the read or let another read start beside it.
        tokio::task::spawn_blocking(move || {
            let rows = reader(tcp).map(Arc::new);
            *slot = (read_no, rows.clone());
            drop(slot);
            let _ = tx.send(rows);
        });
        rx.await.ok().flatten()
    }
}

struct Negative {
    epoch: u64,
    entries: HashMap<SocketAddr, Instant>,
}

impl Negative {
    fn reset_if_changed(&mut self, epoch: u64) {
        if self.epoch != epoch {
            self.epoch = epoch;
            self.entries.clear();
        }
    }

    fn hit(&mut self, local: SocketAddr, epoch: u64) -> bool {
        self.reset_if_changed(epoch);
        let live = self
            .entries
            .get(&local)
            .is_some_and(|at| at.elapsed() < NEGATIVE_TTL);
        if !live {
            self.entries.remove(&local);
        }
        live
    }

    fn insert(&mut self, local: SocketAddr, epoch: u64) {
        self.reset_if_changed(epoch);
        let now = Instant::now();
        self.entries
            .retain(|_, at| now.duration_since(*at) < NEGATIVE_TTL);
        self.entries.insert(local, now);
    }
}

pub(crate) struct Owners {
    tcp: Table,
    udp: Table,
    names: NameFn,
    negative: Mutex<Negative>,
}

impl Owners {
    pub(crate) fn new() -> Owners {
        let reader: Reader = Arc::new(crate::sys::socket_table);
        let names: NameFn = Arc::new(crate::sys::process_name);
        Owners::with(reader, names)
    }

    fn with(reader: Reader, names: NameFn) -> Owners {
        Owners {
            tcp: Table::new(true, reader.clone()),
            udp: Table::new(false, reader),
            names,
            negative: Mutex::new(Negative {
                epoch: 0,
                entries: HashMap::new(),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_reader(
        reader: impl Fn(bool) -> Option<Vec<SocketRow>> + Send + Sync + 'static,
    ) -> Owners {
        let names: NameFn = Arc::new(crate::sys::process_name);
        Owners::with(Arc::new(reader), names)
    }

    #[cfg(test)]
    pub(crate) fn with_reader_and_names(
        reader: impl Fn(bool) -> Option<Vec<SocketRow>> + Send + Sync + 'static,
        names: impl Fn(u32) -> Option<String> + Send + Sync + 'static,
    ) -> Owners {
        Owners::with(Arc::new(reader), Arc::new(names))
    }

    pub(crate) async fn rows(&self, tcp: bool) -> ReadResult {
        if tcp {
            self.tcp.rows().await
        } else {
            self.udp.rows().await
        }
    }

    pub(crate) async fn process_name(&self, pid: u32) -> Option<String> {
        let names = self.names.clone();
        tokio::task::spawn_blocking(move || names(pid))
            .await
            .ok()
            .flatten()
    }

    pub(crate) fn negative_hit(&self, local: SocketAddr, epoch: u64) -> bool {
        self.negative.lock().unwrap().hit(local, epoch)
    }

    pub(crate) fn cache_negative(&self, local: SocketAddr, epoch: u64) {
        self.negative.lock().unwrap().insert(local, epoch);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{flow_via, Flow, Flows};
    use crate::net::balancer::Policy;
    use crate::net::links::{Egress, EgressPolicy, Links};
    use crate::net::router::{Proto, Router, Via};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use tokio::sync::Notify;

    const LOCAL: &str = "10.77.0.1:5000";
    const DST: &str = "1.1.1.1:443";

    fn udp_row(pid: u32) -> SocketRow {
        SocketRow {
            local: LOCAL.parse().unwrap(),
            remote: None,
            pid,
        }
    }

    fn vpn_router(bypass: &[&str]) -> Router {
        let links = Arc::new(Links::from_list(Vec::new()));
        links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            dns_needs_tunnel: true,
        });
        Router::new(
            links,
            Policy {
                bypass: bypass.iter().map(|s| (*s).to_owned()).collect(),
                ..Policy::default()
            },
        )
    }

    fn flow(tcp: bool) -> Arc<Flow> {
        let proto = if tcp { Proto::Tcp } else { Proto::Udp };
        Flows::default().open(proto, LOCAL.parse().unwrap(), DST.parse().unwrap())
    }

    fn names(pid: u32) -> Option<String> {
        match pid {
            7 => Some("Discord.exe".into()),
            8 => Some("chrome.exe".into()),
            _ => None,
        }
    }

    #[tokio::test]
    async fn many_flows_share_one_read() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = calls.clone();
        let entered = Arc::new(Notify::new());
        let entered_c = entered.clone();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let owners = Arc::new(Owners::with_reader(move |_| {
            let n = calls_c.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                entered_c.notify_one();
                release_rx.lock().unwrap().recv().unwrap();
            }
            Some(vec![udp_row(7)])
        }));
        let mut tasks = Vec::new();
        for _ in 0..500 {
            let owners = owners.clone();
            tasks.push(tokio::spawn(async move { owners.rows(false).await }));
        }
        tokio::time::timeout(Duration::from_millis(500), entered.notified())
            .await
            .expect("reader was not called");
        for _ in 0..2000 {
            tokio::task::yield_now().await;
        }
        release_tx.send(()).unwrap();
        for task in tasks {
            assert!(task.await.unwrap().is_some());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2, "at most one read per wave");
    }

    #[tokio::test]
    async fn a_flow_arriving_during_a_read_waits_for_the_next_one() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = calls.clone();
        let entered = Arc::new(Notify::new());
        let entered_c = entered.clone();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let owners = Arc::new(Owners::with_reader(move |_| {
            let n = calls_c.fetch_add(1, Ordering::SeqCst) as u32 + 1;
            if n == 1 {
                entered_c.notify_one();
                release_rx.lock().unwrap().recv().unwrap();
            }
            Some(vec![udp_row(n)])
        }));
        let first = {
            let owners = owners.clone();
            tokio::spawn(async move { owners.rows(false).await })
        };
        tokio::time::timeout(Duration::from_millis(500), entered.notified())
            .await
            .expect("reader was not called");
        let second = {
            let owners = owners.clone();
            tokio::spawn(async move { owners.rows(false).await })
        };
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        release_tx.send(()).unwrap();
        let first_rows = first.await.unwrap().unwrap();
        let second_rows = second.await.unwrap().unwrap();
        assert_eq!(first_rows[0].pid, 1);
        assert_eq!(second_rows[0].pid, 2, "newer table after the read started");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_cancelled_reader_does_not_block_or_mislead_others() {
        let calls = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let calls_c = calls.clone();
        let active_c = active.clone();
        let max_c = max_active.clone();
        let entered = Arc::new(Notify::new());
        let entered_c = entered.clone();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let owners = Arc::new(Owners::with_reader(move |_| {
            let n = calls_c.fetch_add(1, Ordering::SeqCst) as u32 + 1;
            let now = active_c.fetch_add(1, Ordering::SeqCst) + 1;
            max_c.fetch_max(now, Ordering::SeqCst);
            if n == 1 {
                entered_c.notify_one();
                release_rx.lock().unwrap().recv().unwrap();
            }
            active_c.fetch_sub(1, Ordering::SeqCst);
            Some(vec![udp_row(n)])
        }));
        let first = {
            let owners = owners.clone();
            tokio::spawn(async move { owners.rows(false).await })
        };
        tokio::time::timeout(Duration::from_millis(500), entered.notified())
            .await
            .expect("reader was not called");
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let second = {
            let owners = owners.clone();
            tokio::spawn(async move { owners.rows(false).await })
        };
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert!(
            !second.is_finished(),
            "second read started before the first ended"
        );
        release_tx.send(()).unwrap();
        let rows = second.await.unwrap().unwrap();
        assert_eq!(
            rows[0].pid, 2,
            "the cancelled read's old table was not used"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn negative_cache_expires_after_five_seconds() {
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_c = reads.clone();
        let owners = Owners::with_reader_and_names(
            move |tcp| {
                reads_c.fetch_add(1, Ordering::SeqCst);
                Some(vec![SocketRow {
                    local: LOCAL.parse().unwrap(),
                    remote: tcp.then(|| DST.parse().unwrap()),
                    pid: 8,
                }])
            },
            names,
        );
        let router = vpn_router(&["Discord.exe"]);
        assert_eq!(flow_via(&router, &flow(false), &owners).await, Via::Vpn);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(flow_via(&router, &flow(false), &owners).await, Via::Vpn);
        assert_eq!(reads.load(Ordering::SeqCst), 1, "negative cache hit");
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(flow_via(&router, &flow(false), &owners).await, Via::Vpn);
        assert_eq!(reads.load(Ordering::SeqCst), 2, "negative cache expired");
    }

    #[tokio::test(start_paused = true)]
    async fn negative_cache_clears_when_the_skip_list_changes() {
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_c = reads.clone();
        let owners = Owners::with_reader_and_names(
            move |_| {
                reads_c.fetch_add(1, Ordering::SeqCst);
                Some(vec![udp_row(8)])
            },
            names,
        );
        let router = vpn_router(&["Discord.exe"]);
        assert_eq!(flow_via(&router, &flow(false), &owners).await, Via::Vpn);
        assert_eq!(flow_via(&router, &flow(false), &owners).await, Via::Vpn);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        router.set_policy(Policy {
            bypass: vec!["Discord.exe".into(), "Zoom.exe".into()],
            ..Policy::default()
        });
        assert_eq!(flow_via(&router, &flow(false), &owners).await, Via::Vpn);
        assert_eq!(
            reads.load(Ordering::SeqCst),
            2,
            "list change cleared the cache"
        );
        assert_eq!(flow_via(&router, &flow(false), &owners).await, Via::Vpn);
        assert_eq!(
            reads.load(Ordering::SeqCst),
            2,
            "cached again under new list"
        );
    }

    #[tokio::test]
    async fn direct_unknown_and_tcp_results_are_never_negative_cached() {
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_c = reads.clone();
        let owners = Owners::with_reader_and_names(
            move |tcp| {
                reads_c.fetch_add(1, Ordering::SeqCst);
                Some(vec![SocketRow {
                    local: LOCAL.parse().unwrap(),
                    remote: tcp.then(|| DST.parse().unwrap()),
                    pid: 7,
                }])
            },
            names,
        );
        let router = vpn_router(&["Discord.exe"]);
        assert_eq!(flow_via(&router, &flow(false), &owners).await, Via::Direct);
        assert_eq!(flow_via(&router, &flow(false), &owners).await, Via::Direct);
        assert_eq!(reads.load(Ordering::SeqCst), 2, "Direct was cached");

        let unknown_reads = Arc::new(AtomicUsize::new(0));
        let unknown_c = unknown_reads.clone();
        let unknown = Owners::with_reader_and_names(
            move |_| {
                unknown_c.fetch_add(1, Ordering::SeqCst);
                Some(vec![udp_row(9)])
            },
            names,
        );
        assert_eq!(flow_via(&router, &flow(false), &unknown).await, Via::Vpn);
        assert_eq!(flow_via(&router, &flow(false), &unknown).await, Via::Vpn);
        assert_eq!(
            unknown_reads.load(Ordering::SeqCst),
            2,
            "unknown was cached"
        );

        let tcp_reads = Arc::new(AtomicUsize::new(0));
        let tcp_c = tcp_reads.clone();
        let tcp = Owners::with_reader_and_names(
            move |_| {
                tcp_c.fetch_add(1, Ordering::SeqCst);
                Some(vec![SocketRow {
                    local: LOCAL.parse().unwrap(),
                    remote: Some(DST.parse().unwrap()),
                    pid: 8,
                }])
            },
            names,
        );
        assert_eq!(flow_via(&router, &flow(true), &tcp).await, Via::Vpn);
        assert_eq!(flow_via(&router, &flow(true), &tcp).await, Via::Vpn);
        assert_eq!(tcp_reads.load(Ordering::SeqCst), 2, "TCP was cached");
    }
}
