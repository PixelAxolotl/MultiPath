//! Keeps checking that every network can actually reach the internet, so a
//! Wi-Fi with no backhaul or an unplugged phone drops out of rotation.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant as TokioInstant;

use super::dial;
use super::links::{Egress, HealthState, Link, LinkInfo, Links};

pub const PROBE_INTERVAL: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// How often links are checked for a new epoch or a health reset.
const WATCH_INTERVAL: Duration = Duration::from_millis(100);

/// Anycast HTTPS endpoints. A TCP handshake is enough: it proves the path
/// works without sending anything.
const TARGETS_V4: [&str; 2] = ["1.1.1.1:443", "8.8.8.8:443"];
const TARGETS_V6: [&str; 2] = ["[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"];

/// Round-trip time of a TCP handshake through `link`, or `None` if no target
/// answered. Uses IPv4 when the link has it, as almost every flow does.
pub async fn probe(link: &Link) -> Option<u32> {
    let info = link.egress_info();
    if info.ipv4.is_some() {
        reach(&info, TARGETS_V4).await
    } else {
        reach(&info, TARGETS_V6).await
    }
}

/// Round-trip time of a TCP handshake straight out of the real card, for
/// links whose VPN path is blocked or tunneled.
async fn probe_direct(link: &Link) -> Option<u32> {
    let info = link.info();
    reach(&info, TARGETS_V4).await
}

/// Whether IPv6 works through `link`, probed on its own because it can
/// fail while IPv4 is fine. `None` for an IPv6-only link, which `probe`
/// already answers for.
async fn probe_ipv6(link: &Link) -> Option<bool> {
    let info = link.egress_info();
    match (info.ipv4, info.ipv6) {
        (_, None) => Some(false),
        (None, Some(_)) => None,
        (Some(_), Some(_)) => Some(reach(&info, TARGETS_V6).await.is_some()),
    }
}

/// Probes `link` and records the result.
async fn check<F, Fut>(link: Arc<Link>, probe: Arc<F>)
where
    F: Fn(Arc<Link>) -> Fut,
    Fut: Future<Output = Option<u32>>,
{
    let epoch = link.epoch();
    let (rtt, ipv6_ok) = tokio::join!(probe.as_ref()(link.clone()), probe_ipv6(link.as_ref()));
    // A path change resets health; a result for the old one is stale.
    if link.epoch() != epoch {
        return;
    }
    link.set_ipv6_ok(ipv6_ok.unwrap_or(rtt.is_some()));
    match rtt {
        Some(ms) => link.record_success(Some(ms)),
        None => {
            link.record_failure();
            // One miss can be a lost packet. Asking again at once, rather
            // than after the interval, takes a dead link out in seconds.
            if link.usable() {
                let retry = probe.as_ref()(link.clone()).await;
                if link.epoch() == epoch {
                    match retry {
                        Some(ms) => link.record_success(Some(ms)),
                        None => link.record_failure(),
                    }
                }
            }
        }
    }
}

/// Probes the real card and records the result in direct health only.
async fn check_direct<F, Fut>(link: Arc<Link>, epoch: u64, probe: Arc<F>)
where
    F: Fn(Arc<Link>) -> Fut,
    Fut: Future<Output = Option<u32>>,
{
    let rtt = probe.as_ref()(link.clone()).await;
    if link.direct_epoch() != epoch {
        return;
    }
    match rtt {
        Some(_) => link.record_direct_success(),
        None => {
            link.record_direct_failure();
            if link.direct_usable() {
                let retry = probe.as_ref()(link.clone()).await;
                if link.direct_epoch() != epoch {
                    return;
                }
                match retry {
                    Some(_) => link.record_direct_success(),
                    None => link.record_direct_failure(),
                }
            }
        }
    }
}

async fn reach(info: &LinkInfo, targets: [&str; 2]) -> Option<u32> {
    for target in targets {
        let dest: SocketAddr = target.parse().expect("valid probe target");
        let start = Instant::now();
        if dial::tcp(info, dest, PROBE_TIMEOUT).await.is_ok() {
            return Some(start.elapsed().as_millis().min(u32::MAX as u128) as u32);
        }
    }
    None
}

struct Tracked {
    link: Arc<Link>,
    epoch: u64,
    health: HealthState,
    next_due: TokioInstant,
    inflight: HashMap<u64, AbortHandle>,
    /// Health was reset while the current epoch's probe was in flight.
    reprobe: bool,
    direct_epoch: u64,
    direct_next_due: TokioInstant,
    direct_inflight: HashMap<u64, AbortHandle>,
}

/// Probes every present link on its own schedule, and at once when its path
/// changes, until `stop` turns true.
pub async fn run(links: Arc<Links>, stop: watch::Receiver<bool>) {
    run_with(
        links,
        stop,
        |link| async move { probe(&link).await },
        |link| async move { probe_direct(&link).await },
    )
    .await;
}

async fn run_with<F, Fut, D, FutD>(
    links: Arc<Links>,
    mut stop: watch::Receiver<bool>,
    probe: F,
    direct_probe: D,
) where
    F: Fn(Arc<Link>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Option<u32>> + Send + 'static,
    D: Fn(Arc<Link>) -> FutD + Send + Sync + 'static,
    FutD: Future<Output = Option<u32>> + Send + 'static,
{
    if *stop.borrow() {
        return;
    }
    let probe = Arc::new(probe);
    let direct_probe = Arc::new(direct_probe);
    let mut probes = JoinSet::new();
    let mut direct_probes = JoinSet::new();
    let mut tracked: HashMap<String, Tracked> = HashMap::new();

    loop {
        let now = TokioInstant::now();
        let present = links.present();
        tracked.retain(|id, t| {
            if present.iter().any(|link| link.id == *id) {
                return true;
            }
            for (_, handle) in t.inflight.drain() {
                handle.abort();
            }
            for (_, handle) in t.direct_inflight.drain() {
                handle.abort();
            }
            false
        });
        for link in present {
            let epoch = link.epoch();
            let direct_epoch = link.direct_epoch();
            let health = link.health.lock().unwrap().state;
            let tracked_link = tracked.entry(link.id.clone()).or_insert_with(|| Tracked {
                epoch,
                health,
                next_due: now,
                inflight: HashMap::new(),
                reprobe: false,
                direct_epoch,
                direct_next_due: now,
                direct_inflight: HashMap::new(),
                link: link.clone(),
            });
            tracked_link.link = link;
            if tracked_link.epoch != epoch {
                tracked_link.epoch = epoch;
                tracked_link.next_due = now;
                tracked_link.reprobe = false;
            } else if health == HealthState::Unknown && tracked_link.health != HealthState::Unknown
            {
                // An address change outside VPN mode resets health without
                // moving the epoch.
                if tracked_link.inflight.contains_key(&epoch) {
                    tracked_link.reprobe = true;
                } else {
                    tracked_link.next_due = now;
                }
            }
            tracked_link.health = health;
            if tracked_link.direct_epoch != direct_epoch {
                tracked_link.direct_epoch = direct_epoch;
                tracked_link.direct_next_due = now;
            }
        }

        for t in tracked.values_mut() {
            if t.next_due > now {
                continue;
            }
            if t.link.egress() == Egress::Blocked {
                t.next_due = now + PROBE_INTERVAL;
                continue;
            }
            if t.inflight.contains_key(&t.epoch) {
                continue;
            }
            let link = t.link.clone();
            let id = link.id.clone();
            let epoch = t.epoch;
            let probe = probe.clone();
            let handle = probes.spawn(async move {
                check(link, probe).await;
                (id, epoch)
            });
            t.inflight.insert(epoch, handle);
        }

        let direct_needed = links.dns_needs_tunnel() && links.bypass_listed();
        for t in tracked.values_mut() {
            if !direct_needed || t.link.egress() == Egress::Direct {
                if !t.direct_inflight.is_empty() {
                    for (_, handle) in t.direct_inflight.drain() {
                        handle.abort();
                    }
                }
                if t.link.direct_health_dirty() {
                    t.link.clear_direct_health();
                }
                t.direct_next_due = now;
                continue;
            }
            if t.direct_next_due > now {
                continue;
            }
            if t.link.info().ipv4.is_none() {
                t.direct_next_due = now + PROBE_INTERVAL;
                continue;
            }
            if t.direct_inflight.contains_key(&t.direct_epoch) {
                continue;
            }
            let link = t.link.clone();
            let id = link.id.clone();
            let epoch = t.direct_epoch;
            let probe = direct_probe.clone();
            let handle = direct_probes.spawn(async move {
                check_direct(link, epoch, probe).await;
                (id, epoch)
            });
            t.direct_inflight.insert(epoch, handle);
        }

        let mut wake = now + WATCH_INTERVAL;
        for t in tracked.values() {
            if !t.inflight.contains_key(&t.epoch) && t.next_due < wake {
                wake = t.next_due;
            }
            if direct_needed
                && t.link.egress() != Egress::Direct
                && !t.direct_inflight.contains_key(&t.direct_epoch)
                && t.direct_next_due < wake
            {
                wake = t.direct_next_due;
            }
        }

        tokio::select! {
            biased;
            changed = stop.changed() => {
                // A dropped sender means the engine is gone.
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
            done = probes.join_next(), if !probes.is_empty() => {
                let Some(result) = done else { continue };
                match result {
                    Ok((id, epoch)) => {
                        if let Some(t) = tracked.get_mut(&id) {
                            t.inflight.remove(&epoch);
                            if t.epoch == epoch {
                                finish(t);
                            }
                        }
                    }
                    Err(err) => {
                        let owner = tracked.iter().find_map(|(id, t)| {
                            t.inflight
                                .iter()
                                .find(|(_, handle)| handle.id() == err.id())
                                .map(|(epoch, _)| (id.clone(), *epoch))
                        });
                        if let Some((id, epoch)) = owner {
                            if let Some(t) = tracked.get_mut(&id) {
                                t.inflight.remove(&epoch);
                                if t.epoch == epoch {
                                    finish(t);
                                }
                            }
                        }
                    }
                }
            }
            done = direct_probes.join_next(), if !direct_probes.is_empty() => {
                let Some(result) = done else { continue };
                match result {
                    Ok((id, epoch)) => {
                        if let Some(t) = tracked.get_mut(&id) {
                            t.direct_inflight.remove(&epoch);
                            if t.direct_epoch == epoch {
                                t.direct_next_due = TokioInstant::now() + PROBE_INTERVAL;
                            }
                        }
                    }
                    Err(err) => {
                        let owner = tracked.iter().find_map(|(id, t)| {
                            t.direct_inflight
                                .iter()
                                .find(|(_, handle)| handle.id() == err.id())
                                .map(|(epoch, _)| (id.clone(), *epoch))
                        });
                        if let Some((id, epoch)) = owner {
                            if let Some(t) = tracked.get_mut(&id) {
                                t.direct_inflight.remove(&epoch);
                                if t.direct_epoch == epoch {
                                    t.direct_next_due = TokioInstant::now() + PROBE_INTERVAL;
                                }
                            }
                        }
                    }
                }
            }
            _ = tokio::time::sleep_until(wake) => {}
        }
    }
}

fn finish(t: &mut Tracked) {
    if t.reprobe {
        t.reprobe = false;
        t.next_due = TokioInstant::now();
    } else {
        t.next_due = TokioInstant::now() + PROBE_INTERVAL;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::balancer::Policy;
    use crate::net::links::{Egress, EgressPolicy, HealthState};
    use crate::net::router::Router;
    use std::collections::{HashMap, VecDeque};
    use std::future::Future;
    use std::net::Ipv4Addr;
    use std::pin::Pin;
    use std::sync::Mutex;
    use tokio::sync::watch;
    use tokio::task::JoinHandle;
    use tokio::time::Instant as TokioInstant;

    fn test_info(id: &str) -> LinkInfo {
        LinkInfo {
            if_index: id.bytes().next().unwrap_or(1) as u32,
            name: id.into(),
            description: String::new(),
            kind: "wifi",
            ipv4: Some(Ipv4Addr::new(192, 168, 1, 2)),
            ipv6: None,
            gateway: None,
            speed_bps: None,
            present: true,
        }
    }

    fn test_link(id: &str) -> Arc<Link> {
        Arc::new(Link::new(id.into(), test_info(id)))
    }

    #[derive(Clone, Default)]
    struct Fake {
        state: Arc<Mutex<FakeState>>,
    }

    #[derive(Default)]
    struct FakeState {
        calls: Vec<(String, TokioInstant)>,
        defaults: HashMap<String, (Duration, Option<u32>)>,
        plans: HashMap<String, VecDeque<(Duration, Option<u32>)>>,
    }

    impl FakeState {
        fn next(&mut self, id: &str) -> (Duration, Option<u32>) {
            if let Some(step) = self.plans.get_mut(id).and_then(VecDeque::pop_front) {
                return step;
            }
            self.defaults
                .get(id)
                .copied()
                .unwrap_or((Duration::ZERO, Some(20)))
        }
    }

    impl Fake {
        fn always(&self, id: &str, delay: Duration, result: Option<u32>) {
            self.state
                .lock()
                .unwrap()
                .defaults
                .insert(id.into(), (delay, result));
        }

        fn plan(&self, id: &str, delay: Duration, result: Option<u32>) {
            self.state
                .lock()
                .unwrap()
                .plans
                .entry(id.into())
                .or_default()
                .push_back((delay, result));
        }

        fn runnable(
            &self,
        ) -> impl Fn(Arc<Link>) -> Pin<Box<dyn Future<Output = Option<u32>> + Send>>
               + Send
               + Sync
               + 'static {
            let state = self.state.clone();
            move |link| -> Pin<Box<dyn Future<Output = Option<u32>> + Send>> {
                let state = state.clone();
                Box::pin(async move {
                    let (delay, result) = {
                        let mut state = state.lock().unwrap();
                        state.calls.push((link.id.clone(), TokioInstant::now()));
                        state.next(&link.id)
                    };
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    result
                })
            }
        }

        fn calls_for(&self, id: &str) -> Vec<TokioInstant> {
            self.state
                .lock()
                .unwrap()
                .calls
                .iter()
                .filter(|(name, _)| name == id)
                .map(|(_, at)| *at)
                .collect()
        }
    }

    fn start(links: &Arc<Links>, fake: &Fake) -> (watch::Sender<bool>, JoinHandle<()>) {
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(run_with(
            links.clone(),
            rx,
            fake.runnable(),
            |_link: Arc<Link>| async { None::<u32> },
        ));
        (tx, handle)
    }

    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    async fn stop(tx: watch::Sender<bool>, handle: JoinHandle<()>) {
        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_millis(100), handle)
            .await
            .expect("health loop did not stop")
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_link_doesnt_delay_another() {
        let links = Arc::new(Links::from_list(vec![test_link("A"), test_link("B")]));
        let fake = Fake::default();
        fake.plan("A", Duration::from_secs(30), Some(20));
        let (tx, handle) = start(&links, &fake);
        settle().await;
        assert_eq!(fake.calls_for("A").len(), 1);
        assert_eq!(fake.calls_for("B").len(), 1);

        tokio::time::sleep(Duration::from_secs(6)).await;

        assert_eq!(
            fake.calls_for("A").len(),
            1,
            "the slow link was probed twice while its first probe was in flight"
        );
        let b = fake.calls_for("B");
        assert_eq!(b.len(), 2, "the slow link delayed another");
        assert_eq!(b[1] - b[0], PROBE_INTERVAL);
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn epoch_change_is_probed_promptly() {
        let a = test_link("A");
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let fake = Fake::default();
        let (tx, handle) = start(&links, &fake);
        settle().await;
        assert_eq!(fake.calls_for("A").len(), 1);
        tokio::time::sleep(Duration::from_secs(1)).await;

        let changed = TokioInstant::now();
        a.set_egress(Egress::Tunnel {
            if_index: 42,
            ipv4: Ipv4Addr::new(10, 9, 0, 2),
        });
        tokio::time::sleep(Duration::from_millis(250)).await;

        let calls = fake.calls_for("A");
        assert_eq!(calls.len(), 2, "new epoch was not probed");
        assert!(calls[1] - changed <= Duration::from_millis(250));
        assert!(calls[1] - calls[0] < PROBE_INTERVAL);
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn epoch_change_while_a_probe_is_in_flight_probes_the_new_epoch() {
        let a = test_link("A");
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let fake = Fake::default();
        fake.plan("A", Duration::from_secs(1), Some(10));
        fake.plan("A", Duration::ZERO, None);
        fake.plan("A", Duration::ZERO, None);
        let (tx, handle) = start(&links, &fake);
        settle().await;
        assert_eq!(fake.calls_for("A").len(), 1);

        let changed = TokioInstant::now();
        a.set_egress(Egress::Tunnel {
            if_index: 42,
            ipv4: Ipv4Addr::new(10, 9, 0, 2),
        });
        tokio::time::sleep(Duration::from_millis(250)).await;

        let calls = fake.calls_for("A");
        assert_eq!(calls.len(), 3, "new epoch and its retry did not run");
        assert!(calls[1] - changed <= Duration::from_millis(250));
        assert_eq!(a.health.lock().unwrap().state, HealthState::Down);

        tokio::time::sleep(Duration::from_millis(850)).await;
        assert_eq!(
            a.health.lock().unwrap().state,
            HealthState::Down,
            "the old epoch's result was recorded"
        );
        assert_eq!(fake.calls_for("A").len(), 3);
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_unknown_health_reset_is_probed_promptly_without_an_epoch_change() {
        let a = test_link("A");
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let fake = Fake::default();
        let (tx, handle) = start(&links, &fake);
        settle().await;
        assert_eq!(a.health.lock().unwrap().state, HealthState::Up);
        let epoch = a.epoch();
        tokio::time::sleep(Duration::from_secs(1)).await;

        let reset_at = TokioInstant::now();
        a.health.lock().unwrap().state = HealthState::Unknown;
        tokio::time::sleep(Duration::from_millis(250)).await;

        let calls = fake.calls_for("A");
        assert_eq!(a.epoch(), epoch);
        assert_eq!(calls.len(), 2, "health reset was not probed");
        assert!(calls[1] - reset_at <= Duration::from_millis(250));
        assert!(calls[1] - calls[0] < PROBE_INTERVAL);
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_unchanged_link_keeps_the_five_second_interval() {
        let links = Arc::new(Links::from_list(vec![test_link("A")]));
        let fake = Fake::default();
        let (tx, handle) = start(&links, &fake);
        settle().await;
        let first = fake.calls_for("A")[0];

        tokio::time::sleep(Duration::from_millis(4900)).await;
        assert_eq!(fake.calls_for("A").len(), 1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let calls = fake.calls_for("A");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1] - first, PROBE_INTERVAL);

        tokio::time::sleep(Duration::from_millis(4800)).await;
        assert_eq!(fake.calls_for("A").len(), 2);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let calls = fake.calls_for("A");
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[2] - calls[1], PROBE_INTERVAL);
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_single_miss_is_retried_before_the_interval() {
        let a = test_link("A");
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let fake = Fake::default();
        fake.plan("A", Duration::ZERO, None);
        fake.plan("A", Duration::ZERO, Some(25));
        let (tx, handle) = start(&links, &fake);
        settle().await;

        let calls = fake.calls_for("A");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1], calls[0]);
        {
            let health = a.health.lock().unwrap();
            assert_eq!(health.state, HealthState::Up);
            assert_eq!(health.latency_ms, Some(25));
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(fake.calls_for("A").len(), 2);
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_link_is_not_looped_before_the_interval() {
        let a = test_link("A");
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let fake = Fake::default();
        fake.always("A", Duration::ZERO, None);
        let (tx, handle) = start(&links, &fake);
        settle().await;

        assert_eq!(fake.calls_for("A").len(), 2, "first probe and its retry");
        assert_eq!(a.health.lock().unwrap().state, HealthState::Down);
        assert!(!a.usable());

        tokio::time::sleep(Duration::from_millis(4900)).await;
        assert_eq!(
            fake.calls_for("A").len(),
            2,
            "the failing link was probed before the interval"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            fake.calls_for("A").len(),
            3,
            "the next check should start at 5 s"
        );
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_blocked_link_is_not_probed() {
        let a = test_link("A");
        a.set_egress(Egress::Blocked);
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let fake = Fake::default();
        let (tx, handle) = start(&links, &fake);
        settle().await;

        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(fake.calls_for("A").is_empty(), "blocked link was probed");

        let changed = TokioInstant::now();
        a.set_egress(Egress::Direct);
        tokio::time::sleep(Duration::from_millis(250)).await;
        let calls = fake.calls_for("A");
        assert_eq!(calls.len(), 1, "unblocking was not probed promptly");
        assert!(calls[0] - changed <= Duration::from_millis(250));
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_gone_link_stops_being_tracked() {
        let links = Arc::new(Links::from_list(vec![test_link("A")]));
        let fake = Fake::default();
        fake.plan("A", Duration::from_secs(60), Some(20));
        let (tx, handle) = start(&links, &fake);
        settle().await;
        assert_eq!(fake.calls_for("A").len(), 1);

        links.refresh_with(Vec::new());
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(
            fake.calls_for("A").len(),
            1,
            "the gone link kept being probed"
        );

        links.refresh_with(vec![("A".into(), test_info("A"))]);
        let back = TokioInstant::now();
        tokio::time::sleep(Duration::from_millis(250)).await;
        let calls = fake.calls_for("A");
        assert_eq!(calls.len(), 2, "the link that came back was not probed");
        assert!(calls[1] - back <= Duration::from_millis(250));
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn stop_and_dropped_sender_end_the_loop() {
        let links = Arc::new(Links::from_list(vec![test_link("A")]));
        let fake = Fake::default();

        let (tx, handle) = start(&links, &fake);
        settle().await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_millis(100), handle)
            .await
            .expect("stop did not end the loop")
            .unwrap();

        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(run_with(
            links.clone(),
            rx,
            fake.runnable(),
            |_link: Arc<Link>| async { None::<u32> },
        ));
        settle().await;
        drop(tx);
        tokio::time::timeout(Duration::from_millis(100), handle)
            .await
            .expect("a dropped sender did not end the loop")
            .unwrap();
    }

    fn tunnel_egress() -> Egress {
        Egress::Tunnel {
            if_index: 42,
            ipv4: Ipv4Addr::new(10, 9, 0, 2),
        }
    }

    fn vpn_with_bypass(links: &Arc<Links>, bypass: &[&str]) -> Router {
        links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            dns_needs_tunnel: true,
        });
        Router::new(
            links.clone(),
            Policy {
                bypass: bypass.iter().map(|s| (*s).to_owned()).collect(),
                ..Policy::default()
            },
        )
    }

    #[tokio::test(start_paused = true)]
    async fn direct_flows_avoid_a_dead_network() {
        let a = test_link("A");
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let _router = vpn_with_bypass(&links, &["Discord.exe"]);
        a.set_egress(tunnel_egress());

        let normal = Fake::default();
        normal.always("A", Duration::ZERO, Some(20));
        let direct = Fake::default();
        direct.always("A", Duration::ZERO, None);
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(run_with(
            links.clone(),
            rx,
            normal.runnable(),
            direct.runnable(),
        ));
        settle().await;

        assert_eq!(direct.calls_for("A").len(), 2, "first probe and its retry");
        assert!(!a.direct_usable(), "a dead direct path stayed usable");
        assert_eq!(a.health.lock().unwrap().state, HealthState::Up);
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn direct_probe_does_not_change_the_normal_path() {
        let a = test_link("A");
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let _router = vpn_with_bypass(&links, &["Discord.exe"]);
        a.set_egress(tunnel_egress());

        let normal = Fake::default();
        normal.always("A", Duration::ZERO, Some(20));
        let direct = Fake::default();
        direct.always("A", Duration::ZERO, None);
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(run_with(
            links.clone(),
            rx,
            normal.runnable(),
            direct.runnable(),
        ));
        settle().await;

        assert_eq!(direct.calls_for("A").len(), 2);
        assert!(!a.direct_usable());
        {
            let health = a.health.lock().unwrap();
            assert_eq!(health.state, HealthState::Up);
            assert_eq!(health.latency_ms, Some(20));
            assert!(!health.ipv6_ok);
        }
        assert!(a.usable());
        stop(tx, handle).await;
    }

    async fn direct_calls_when(links: Arc<Links>, bypass: bool, vpn: bool) -> usize {
        if vpn {
            links.set_egress_policy(EgressPolicy {
                default: Egress::Blocked,
                dns_needs_tunnel: true,
            });
        }
        let policy = if bypass {
            Policy {
                bypass: vec!["Discord.exe".into()],
                ..Policy::default()
            }
        } else {
            Policy::default()
        };
        let _router = Router::new(links.clone(), policy);
        let link = links.all()[0].clone();
        link.set_egress(tunnel_egress());
        let normal = Fake::default();
        normal.always(&link.id, Duration::ZERO, Some(20));
        let direct = Fake::default();
        direct.always(&link.id, Duration::ZERO, None);
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(run_with(
            links.clone(),
            rx,
            normal.runnable(),
            direct.runnable(),
        ));
        settle().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let calls = direct.calls_for(&link.id).len();
        stop(tx, handle).await;
        calls
    }

    #[tokio::test(start_paused = true)]
    async fn direct_probe_needs_vpn_mode_and_a_list() {
        let off = Arc::new(Links::from_list(vec![test_link("A")]));
        assert_eq!(direct_calls_when(off, true, false).await, 0);
        let empty = Arc::new(Links::from_list(vec![test_link("B")]));
        assert_eq!(direct_calls_when(empty, false, true).await, 0);
        let listed = Arc::new(Links::from_list(vec![test_link("C")]));
        assert!(direct_calls_when(listed, true, true).await > 0);
    }

    #[tokio::test(start_paused = true)]
    async fn old_direct_health_is_forgotten_when_checks_stop() {
        let a = test_link("A");
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let _router = vpn_with_bypass(&links, &["Discord.exe"]);
        a.set_egress(tunnel_egress());
        let normal = Fake::default();
        normal.always("A", Duration::ZERO, Some(20));
        let direct = Fake::default();
        direct.always("A", Duration::ZERO, None);
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(run_with(
            links.clone(),
            rx,
            normal.runnable(),
            direct.runnable(),
        ));
        settle().await;
        assert!(!a.direct_usable(), "direct health should be down first");

        direct.always("A", Duration::from_secs(30), Some(20));
        links.set_egress_policy(EgressPolicy::default());
        tokio::time::sleep(Duration::from_millis(250)).await;
        links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            dns_needs_tunnel: true,
        });
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            a.direct_usable(),
            "old direct Down reappeared after checks resumed"
        );
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_direct_check_in_flight_is_aborted_when_checks_stop() {
        let a = test_link("A");
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let _router = vpn_with_bypass(&links, &["Discord.exe"]);
        a.set_egress(tunnel_egress());
        let normal = Fake::default();
        normal.always("A", Duration::ZERO, Some(20));
        let direct = Fake::default();
        direct.always("A", Duration::from_secs(30), None);
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(run_with(
            links.clone(),
            rx,
            normal.runnable(),
            direct.runnable(),
        ));
        settle().await;
        assert_eq!(direct.calls_for("A").len(), 1);
        links.set_egress_policy(EgressPolicy::default());
        tokio::time::sleep(Duration::from_millis(250)).await;
        tokio::time::sleep(Duration::from_secs(31)).await;
        settle().await;
        assert_eq!(
            direct.calls_for("A").len(),
            1,
            "the old direct probe finished or retried after checks stopped"
        );
        stop(tx, handle).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_link_already_direct_skips_the_second_probe() {
        let a = test_link("A");
        let links = Arc::new(Links::from_list(vec![a.clone()]));
        let _router = Router::new(
            links.clone(),
            Policy {
                bypass: vec!["Discord.exe".into()],
                ..Policy::default()
            },
        );
        links.set_egress_policy(EgressPolicy {
            default: Egress::Direct,
            dns_needs_tunnel: true,
        });
        assert_eq!(a.egress(), Egress::Direct);
        let normal = Fake::default();
        normal.always("A", Duration::ZERO, Some(15));
        let direct = Fake::default();
        direct.always("A", Duration::ZERO, None);
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(run_with(
            links.clone(),
            rx,
            normal.runnable(),
            direct.runnable(),
        ));
        settle().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            direct.calls_for("A").is_empty(),
            "direct path was probed twice"
        );
        assert_eq!(a.health.lock().unwrap().state, HealthState::Up);
        assert!(a.direct_usable(), "a Direct link ignored its normal health");
        a.record_failure();
        a.record_failure();
        assert!(!a.direct_usable());
        stop(tx, handle).await;
    }

    /// Probes every network on this machine through a pinned socket. Run
    /// with `cargo test live_probe -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn live_probe() {
        let links = Links::default();
        links.refresh();
        for link in links.present() {
            let rtt = probe(&link).await;
            let info = link.info();
            println!(
                "{} (if {}, {:?}): {rtt:?} ms",
                info.name, info.if_index, info.ipv4
            );
            assert!(rtt.is_some(), "{} could not reach the internet", link.id);
        }
    }
}
