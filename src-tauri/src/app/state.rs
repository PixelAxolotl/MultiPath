//! What the commands, the tray and the ticker share: the networks, the
//! settings, and the engine while it runs.

use std::collections::HashMap;
#[cfg(windows)]
use std::future::Future;
#[cfg(windows)]
use std::io;
use std::path::PathBuf;
#[cfg(windows)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::Weak;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use super::settings::Settings;
#[cfg(windows)]
use super::settings::VpnMode;
use super::usage::Usage;
#[cfg(windows)]
use crate::engine::{ordered, pool_configs, PoolConfig, SharedAdapter, VpnConfig};
use crate::engine::{Engine, EngineConfig, Flows};
use crate::net::links::Links;
use crate::net::router::Router;

/// Long enough for the relays to wind down; the routes go first regardless.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Byte counts of each flow when the connections list was last read, to
/// turn them into rates.
#[derive(Clone, Copy)]
pub struct FlowCount {
    pub rx: u64,
    pub tx: u64,
    /// Smoothed speeds in bytes/s, as last shown.
    pub rx_rate: u64,
    pub tx_rate: u64,
}

#[derive(Default)]
pub struct FlowCounts {
    pub at: Option<Instant>,
    pub flows: HashMap<u64, FlowCount>,
}

pub struct AppState {
    pub links: Arc<Links>,
    pub router: Arc<Router>,
    pub settings: Mutex<Settings>,
    settings_path: PathBuf,
    #[cfg(windows)]
    vpn_dir: PathBuf,
    #[cfg(windows)]
    pub vpn_picking: AtomicBool,
    #[cfg(windows)]
    vpn_reorders: AtomicU64,
    pub usage: Mutex<Usage>,
    usage_path: PathBuf,
    engine: tokio::sync::Mutex<Option<Engine>>,
    /// The shared adapter, opened at start and kept until the app quits.
    #[cfg(windows)]
    adapter: tokio::sync::Mutex<Option<Arc<SharedAdapter>>>,
    /// Serialises starting, stopping and restarting the engine.
    lifecycle: tokio::sync::Mutex<()>,
    /// The running engine's flows, readable without waiting on the engine lock.
    pub flows: RwLock<Option<Arc<Flows>>>,
    /// Turning on or off is under way.
    pub busy: AtomicBool,
    /// Why MultiPath last failed to turn on, or stopped by itself.
    pub error: Mutex<Option<String>>,
    pub start_on_login: AtomicBool,
    pub flow_counts: Mutex<FlowCounts>,
    /// Keeps the health probes running for as long as the app does.
    health_stop: watch::Sender<bool>,
    /// Set when the app is quitting; remembered for later checks.
    quitting: watch::Sender<bool>,
    #[cfg(all(test, windows))]
    pub(crate) adapter_opener: Mutex<Option<AdapterOpener>>,
}

#[cfg(all(test, windows))]
type AdapterOpener = Box<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = io::Result<Arc<SharedAdapter>>> + Send>,
        > + Send,
>;

impl AppState {
    pub fn new(config_dir: PathBuf, start_on_login: bool) -> AppState {
        let settings_path = config_dir.join("settings.json");
        let usage_path = config_dir.join("usage.json");
        #[cfg(windows)]
        let vpn_dir = config_dir.join("wireguard");
        let settings = Settings::load(&settings_path);
        let links = Arc::new(Links::default());
        links.refresh();
        let router = Arc::new(Router::new(links.clone(), settings.policy()));
        AppState {
            links,
            router,
            settings: Mutex::new(settings),
            settings_path,
            #[cfg(windows)]
            vpn_dir,
            #[cfg(windows)]
            vpn_picking: AtomicBool::new(false),
            #[cfg(windows)]
            vpn_reorders: AtomicU64::new(0),
            usage: Mutex::new(Usage::load(&usage_path)),
            usage_path,
            engine: tokio::sync::Mutex::new(None),
            #[cfg(windows)]
            adapter: tokio::sync::Mutex::new(None),
            lifecycle: tokio::sync::Mutex::new(()),
            flows: RwLock::new(None),
            busy: AtomicBool::new(false),
            error: Mutex::new(None),
            start_on_login: AtomicBool::new(start_on_login),
            flow_counts: Mutex::new(FlowCounts::default()),
            health_stop: watch::channel(false).0,
            quitting: watch::channel(false).0,
            #[cfg(all(test, windows))]
            adapter_opener: Mutex::new(None),
        }
    }

    pub fn health_stop(&self) -> watch::Receiver<bool> {
        self.health_stop.subscribe()
    }

    pub fn begin_quitting(&self) {
        let _ = self.quitting.send_replace(true);
    }

    pub fn is_quitting(&self) -> bool {
        *self.quitting.borrow()
    }

    #[cfg(windows)]
    fn quitting(&self) -> watch::Receiver<bool> {
        self.quitting.subscribe()
    }

    pub fn is_on(&self) -> bool {
        self.flows.read().unwrap().is_some()
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    /// Changes the settings, saves them, and hands the balancer its new policy.
    pub fn update_settings(&self, change: impl FnOnce(&mut Settings)) {
        let mut settings = self.settings.lock().unwrap();
        change(&mut settings);
        settings.save(&self.settings_path);
        self.router.set_policy(settings.policy());
    }

    /// Changes the settings only if `change` says something changed.
    #[cfg(windows)]
    pub fn update_settings_if(&self, change: impl FnOnce(&mut Settings) -> bool) -> bool {
        let mut settings = self.settings.lock().unwrap();
        if !change(&mut settings) {
            return false;
        }
        settings.save(&self.settings_path);
        self.router.set_policy(settings.policy());
        true
    }

    pub fn save_usage(&self) {
        self.usage.lock().unwrap().save(&self.usage_path);
    }

    #[cfg(windows)]
    pub fn vpn_dir(&self) -> &std::path::Path {
        &self.vpn_dir
    }

    /// Call it inside `update_settings_if`, with the new order.
    #[cfg(windows)]
    pub fn note_vpn_reorder(&self) {
        self.vpn_reorders.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(windows)]
    async fn read_vpn_configs(&self) -> io::Result<Vec<PoolConfig>> {
        let dir = self.vpn_dir.clone();
        tokio::task::spawn_blocking(move || pool_configs(&dir))
            .await
            .map_err(|err| io::Error::other(err.to_string()))?
    }

    #[cfg(windows)]
    async fn wanted_vpn_config(&self) -> Result<VpnConfig, String> {
        let folder = self.read_vpn_configs().await;
        self.make_vpn_config(folder)
    }

    #[cfg(windows)]
    fn make_vpn_config(&self, folder: io::Result<Vec<PoolConfig>>) -> Result<VpnConfig, String> {
        // Read together, after the folder read: a new count with the old order
        // would hide the reorder from the VPN manager.
        let (settings, reorders) = {
            let settings = self.settings.lock().unwrap();
            (settings.clone(), self.vpn_reorders.load(Ordering::Relaxed))
        };
        let configs = wanted_vpn_configs(settings.vpn_enabled, folder)?;
        let folder_names: Vec<String> = configs.iter().map(|config| config.name.clone()).collect();
        let order = ordered(&settings.vpn_configs, &folder_names);
        let mut by_name: HashMap<String, PoolConfig> = configs
            .into_iter()
            .map(|config| (config.name.clone(), config))
            .collect();
        let ordered_configs = order
            .into_iter()
            .filter_map(|name| by_name.remove(&name))
            .collect();
        let all_ids: Vec<String> = self
            .links
            .all()
            .iter()
            .map(|link| link.id.clone())
            .collect();
        Ok(VpnConfig {
            configs: ordered_configs,
            networks: ordered(&settings.vpn_networks, &all_ids),
            relaxed: settings.vpn_mode == VpnMode::Relaxed,
            reorders,
        })
    }

    /// Applies VPN list or mode changes to a running engine.
    pub async fn apply_vpn(&self) -> Result<(), String> {
        #[cfg(windows)]
        {
            self.apply_vpn_windows().await
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    }

    #[cfg(windows)]
    async fn apply_vpn_windows(&self) -> Result<(), String> {
        let _lifecycle = self.lifecycle.lock().await;
        if !self.is_on() {
            return Ok(());
        }
        let config = self
            .wanted_vpn_config()
            .await
            .map_err(|err| format!("Couldn't read VPN configs: {err}"))?;
        let want_vpn = !config.configs.is_empty();
        let have_vpn = self.links.dns_needs_tunnel();
        if want_vpn != have_vpn {
            self.turn_off_locked(false).await;
            return self.turn_on_locked().await;
        }
        let engine = self.engine.lock().await;
        if let Some(engine) = engine.as_ref() {
            engine.set_vpn(config);
        }
        Ok(())
    }

    /// Starts capturing. Needs administrator rights.
    pub async fn turn_on(&self) -> Result<(), String> {
        let _lifecycle = self.lifecycle.lock().await;
        self.turn_on_locked().await
    }

    /// Opens the shared adapter in the background, so turning on reuses it.
    #[cfg(windows)]
    pub async fn warm_adapter(&self) {
        // A failed warm-up is only logged; turning on tries again.
        if let Err(err) = self.ensure_shared_adapter().await {
            log::warn!("could not warm up the adapter: {err}");
        }
    }

    #[cfg(windows)]
    async fn ensure_shared_adapter(&self) -> io::Result<Arc<SharedAdapter>> {
        #[cfg(all(test, windows))]
        let injected = self.adapter_opener.lock().unwrap().take();
        #[cfg(all(test, windows))]
        if let Some(opener) = injected {
            let future = opener();
            return ensure_adapter(&self.adapter, SharedAdapter::is_running, move || future).await;
        }
        ensure_adapter(
            &self.adapter,
            SharedAdapter::is_running,
            SharedAdapter::open,
        )
        .await
    }

    /// Drops the shared adapter. Bounded, so quitting during a warm-up cannot hang.
    #[cfg(windows)]
    pub async fn release_adapter(&self) {
        release_adapter_from(&self.adapter, Duration::from_millis(500)).await;
    }

    async fn turn_on_locked(&self) -> Result<(), String> {
        let started_at = Instant::now();
        let mut engine = self.engine.lock().await;
        if engine.is_some() || self.is_quitting() {
            return Ok(());
        }
        self.busy.store(true, Ordering::Relaxed);
        let settings = self.settings();
        #[cfg(windows)]
        let vpn = {
            let wanted = self.wanted_vpn_config().await;
            if self.is_quitting() {
                self.busy.store(false, Ordering::Relaxed);
                return Ok(());
            }
            match wanted {
                Ok(config) => Some(config),
                Err(err) => {
                    self.busy.store(false, Ordering::Relaxed);
                    log::error!("could not read VPN configs: {err}");
                    let message = format!("Couldn't turn on: {err}");
                    *self.error.lock().unwrap() = Some(message.clone());
                    return Err(message);
                }
            }
        };
        #[cfg(windows)]
        let adapter = {
            let mut quit = self.quitting();
            let opened = tokio::select! {
                biased;
                _ = wait_quitting(&mut quit) => {
                    self.busy.store(false, Ordering::Relaxed);
                    return Ok(());
                }
                opened = self.ensure_shared_adapter() => opened,
            };
            if self.is_quitting() {
                self.busy.store(false, Ordering::Relaxed);
                return Ok(());
            }
            match opened {
                Ok(adapter) => adapter,
                Err(err) => {
                    self.busy.store(false, Ordering::Relaxed);
                    log::error!("could not open the adapter: {err}");
                    let message = format!("Couldn't turn on: {err}");
                    *self.error.lock().unwrap() = Some(message.clone());
                    return Err(message);
                }
            }
        };
        if self.is_quitting() {
            self.busy.store(false, Ordering::Relaxed);
            return Ok(());
        }
        let config = EngineConfig {
            dns: settings.dns.clone(),
            #[cfg(windows)]
            vpn,
            #[cfg(windows)]
            adapter,
        };
        let started = Engine::start(config, self.links.clone(), self.router.clone()).await;
        self.busy.store(false, Ordering::Relaxed);
        match started {
            Ok(started) => {
                log::info!("turned on in {} ms", started_at.elapsed().as_millis());
                *self.flows.write().unwrap() = Some(started.flows.clone());
                *self.error.lock().unwrap() = None;
                *engine = Some(started);
                drop(engine);
                self.update_settings(|s| s.on = true);
                Ok(())
            }
            Err(err) => {
                log::error!("could not start the engine: {err}");
                let message = format!("Couldn't turn on: {err}");
                *self.error.lock().unwrap() = Some(message.clone());
                Err(message)
            }
        }
    }

    /// Stops capturing. `remember` records that the user turned it off, so
    /// it stays off at the next start.
    pub async fn turn_off(&self, remember: bool) {
        let _lifecycle = self.lifecycle.lock().await;
        self.turn_off_locked(remember).await;
    }

    async fn turn_off_locked(&self, remember: bool) {
        let mut engine = self.engine.lock().await;
        if let Some(running) = engine.take() {
            self.busy.store(true, Ordering::Relaxed);
            *self.flows.write().unwrap() = None;
            if tokio::time::timeout(STOP_TIMEOUT, running.stop())
                .await
                .is_err()
            {
                log::warn!("the engine took too long to stop");
            }
            self.busy.store(false, Ordering::Relaxed);
        }
        drop(engine);
        if remember {
            self.update_settings(|s| s.on = false);
        }
        *self.flow_counts.lock().unwrap() = FlowCounts::default();
    }

    /// Applies settings the engine only reads at start (DNS, VPN).
    pub async fn restart(&self) -> Result<(), String> {
        let _lifecycle = self.lifecycle.lock().await;
        if !self.is_on() {
            return Ok(());
        }
        self.turn_off_locked(false).await;
        self.turn_on_locked().await
    }

    /// Cleans up after the packet stack stopped by itself, which would
    /// otherwise leave the PC without internet. Returns true if it had.
    pub async fn check_engine(&self) -> bool {
        let stalled = match self.engine.try_lock() {
            Ok(engine) => engine.as_ref().is_some_and(|e| !e.is_running()),
            // Turning on or off right now.
            Err(_) => false,
        };
        if stalled {
            self.turn_off(false).await;
            *self.error.lock().unwrap() = Some("MultiPath stopped unexpectedly".into());
        }
        stalled
    }
}

#[cfg(windows)]
const OLD_ADAPTER_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Takes the stored adapter if it is running, otherwise opens a new one. The
/// slot lock is held across the open, so a second caller waits for a warm-up
/// under way instead of starting another; if that caller is dropped, the real
/// opener's blocking creation still finishes and its device is closed rather
/// than leaked (see `SharedAdapter::open`).
#[cfg(windows)]
async fn ensure_adapter<A, F, Fut>(
    slot: &tokio::sync::Mutex<Option<Arc<A>>>,
    is_running: impl Fn(&A) -> bool,
    open: F,
) -> io::Result<Arc<A>>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = io::Result<Arc<A>>>,
{
    let mut guard = slot.lock().await;
    if let Some(existing) = guard.as_ref() {
        if is_running(existing) {
            return Ok(existing.clone());
        }
    }
    if let Some(dead) = guard.take() {
        let weak = Arc::downgrade(&dead);
        drop(dead);
        // Windows cannot have two adapters with the same name, so a port from
        // the old run must let go before a replacement can be created.
        wait_until_closed(weak).await;
    }
    let started = Instant::now();
    let adapter = open().await?;
    log::info!("adapter ready in {} ms", started.elapsed().as_millis());
    *guard = Some(adapter.clone());
    Ok(adapter)
}

#[cfg(windows)]
async fn wait_until_closed<A>(weak: Weak<A>) {
    let deadline = tokio::time::Instant::now() + OLD_ADAPTER_CLOSE_TIMEOUT;
    loop {
        if weak.upgrade().is_none() || tokio::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(test)]
mod bypass_tests {
    use super::*;
    use crate::net::links::{Egress, EgressPolicy};
    use crate::net::router::Via;

    #[test]
    fn changing_the_bypass_list_reaches_the_router_at_once() {
        let dir = std::env::temp_dir().join(format!("multipath-bypass-{}", std::process::id()));
        let state = AppState::new(dir.clone(), false);
        state.links.set_egress_policy(EgressPolicy {
            default: Egress::Blocked,
            dns_needs_tunnel: true,
        });
        let dest = "1.1.1.1:443".parse().unwrap();
        assert_eq!(
            state.router.via_for(dest, || Some("Discord.exe".into())),
            Via::Vpn
        );
        state.update_settings(|s| s.add_vpn_bypass("Discord.exe").unwrap());
        assert_eq!(
            state.router.via_for(dest, || Some("Discord.exe".into())),
            Via::Direct
        );
        assert!(state.links.bypass_listed());
        state.update_settings(|s| s.remove_vpn_bypass("discord.exe"));
        assert_eq!(
            state.router.via_for(dest, || Some("Discord.exe".into())),
            Via::Vpn
        );
        assert!(!state.links.bypass_listed());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(windows)]
async fn wait_quitting(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// Drops the stored adapter if the slot can be taken within `timeout`.
#[cfg(windows)]
async fn release_adapter_from<A>(slot: &tokio::sync::Mutex<Option<Arc<A>>>, timeout: Duration) {
    let taken = tokio::time::timeout(timeout, async { slot.lock().await.take() })
        .await
        .ok()
        .flatten();
    drop(taken);
}

/// VPN mode wants configs only when the switch is on, and an unreadable folder
/// is then an error rather than a silent start without VPN.
#[cfg(windows)]
fn wanted_vpn_configs(
    enabled: bool,
    folder: io::Result<Vec<PoolConfig>>,
) -> Result<Vec<PoolConfig>, String> {
    if !enabled {
        return Ok(Vec::new());
    }
    folder.map_err(|err| err.to_string())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::io;
    use std::path::PathBuf;

    fn config(name: &str) -> PoolConfig {
        PoolConfig {
            name: name.into(),
            path: PathBuf::from(format!("{name}.conf")),
            modified: None,
        }
    }

    #[test]
    fn vpn_is_wanted_only_when_enabled_and_configs_exist() {
        assert!(wanted_vpn_configs(true, Ok(Vec::new())).unwrap().is_empty());
        assert_eq!(
            wanted_vpn_configs(true, Ok(vec![config("home")])).unwrap(),
            [config("home")]
        );
        assert!(wanted_vpn_configs(false, Ok(vec![config("home")]))
            .unwrap()
            .is_empty());
        assert!(wanted_vpn_configs(false, Ok(Vec::new()))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn unreadable_folder_is_an_error_only_when_the_switch_is_on() {
        let denied = || io::Error::new(io::ErrorKind::PermissionDenied, "no access");
        assert!(wanted_vpn_configs(true, Err(denied())).is_err());
        assert!(wanted_vpn_configs(false, Err(denied())).unwrap().is_empty());
    }

    use std::sync::atomic::AtomicUsize;

    struct FakeAdapter {
        id: u64,
        running: AtomicBool,
    }

    impl FakeAdapter {
        fn new(id: u64) -> FakeAdapter {
            FakeAdapter {
                id,
                running: AtomicBool::new(true),
            }
        }
    }

    fn fake_running(adapter: &FakeAdapter) -> bool {
        adapter.running.load(Ordering::SeqCst)
    }

    async fn yields(n: usize) {
        for _ in 0..n {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn turning_on_waits_for_the_warm_up() {
        let slot = Arc::new(tokio::sync::Mutex::new(None::<Arc<FakeAdapter>>));
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(tokio::sync::Notify::new());
        let opener = {
            let (calls, entered, gate) = (calls.clone(), entered.clone(), gate.clone());
            move || {
                let (calls, entered, gate) = (calls.clone(), entered.clone(), gate.clone());
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    entered.notify_one();
                    gate.notified().await;
                    Ok(Arc::new(FakeAdapter::new(1)))
                }
            }
        };
        let warm = {
            let slot = slot.clone();
            tokio::spawn(async move { ensure_adapter(&slot, fake_running, opener).await })
        };
        entered.notified().await;

        let turning_on_calls = calls.clone();
        let turning_on = {
            let slot = slot.clone();
            tokio::spawn(async move {
                ensure_adapter(&slot, fake_running, move || {
                    turning_on_calls.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Ok(Arc::new(FakeAdapter::new(2))))
                })
                .await
            })
        };
        yields(10).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "turning on opened a second adapter"
        );
        assert!(
            !turning_on.is_finished(),
            "turning on finished before the warm-up"
        );

        gate.notify_one();
        let warmed = warm.await.unwrap().unwrap();
        let turned_on = turning_on.await.unwrap().unwrap();
        assert!(Arc::ptr_eq(&warmed, &turned_on));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_adapter_is_replaced() {
        let dead = Arc::new(FakeAdapter {
            id: 0,
            running: AtomicBool::new(false),
        });
        let slot = tokio::sync::Mutex::new(Some(dead));
        let calls = Arc::new(AtomicUsize::new(0));
        let opener_calls = calls.clone();
        let adapter = ensure_adapter(&slot, fake_running, move || {
            opener_calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(Arc::new(FakeAdapter::new(1))))
        })
        .await
        .unwrap();
        assert_eq!(adapter.id, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let stored = slot.lock().await.clone().unwrap();
        assert!(Arc::ptr_eq(&stored, &adapter));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_warm_up_is_tried_again() {
        let slot = tokio::sync::Mutex::new(None::<Arc<FakeAdapter>>);
        let calls = Arc::new(AtomicUsize::new(0));
        let first_calls = calls.clone();
        let failed = ensure_adapter(&slot, fake_running, move || {
            first_calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Err(io::Error::other("opening failed")))
        })
        .await;
        assert!(failed.is_err());
        assert!(slot.lock().await.is_none());

        let second_calls = calls.clone();
        let adapter = ensure_adapter(&slot, fake_running, move || {
            second_calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(Arc::new(FakeAdapter::new(1))))
        })
        .await
        .unwrap();
        assert_eq!(adapter.id, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn off_and_on_keeps_the_adapter() {
        let slot = tokio::sync::Mutex::new(None::<Arc<FakeAdapter>>);
        let calls = Arc::new(AtomicUsize::new(0));
        let first_calls = calls.clone();
        let first = ensure_adapter(&slot, fake_running, move || {
            first_calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(Arc::new(FakeAdapter::new(1))))
        })
        .await
        .unwrap();
        // Turning off drops the engine's clone; the slot keeps its own.
        drop(first);
        let second_calls = calls.clone();
        let second = ensure_adapter(&slot, fake_running, move || {
            second_calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(Arc::new(FakeAdapter::new(2))))
        })
        .await
        .unwrap();
        assert_eq!(second.id, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn quitting_during_a_warm_up_doesnt_hang() {
        let slot = Arc::new(tokio::sync::Mutex::new(None::<Arc<FakeAdapter>>));
        let entered = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(tokio::sync::Notify::new());
        let warm = {
            let slot = slot.clone();
            let (entered, gate) = (entered.clone(), gate.clone());
            tokio::spawn(async move {
                ensure_adapter(&slot, fake_running, move || {
                    let (entered, gate) = (entered.clone(), gate.clone());
                    async move {
                        entered.notify_one();
                        gate.notified().await;
                        Ok(Arc::new(FakeAdapter::new(1)))
                    }
                })
                .await
            })
        };
        entered.notified().await;

        let releasing = {
            let slot = slot.clone();
            tokio::spawn(
                async move { release_adapter_from(&slot, Duration::from_millis(200)).await },
            )
        };
        releasing.await.unwrap();
        assert!(!warm.is_finished(), "quit waited for the warm-up");

        gate.notify_one();
        let _ = warm.await.unwrap();
        release_adapter_from(&slot, Duration::from_secs(1)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_replacement_waits_for_the_old_adapter_to_close() {
        let dead = Arc::new(FakeAdapter {
            id: 0,
            running: AtomicBool::new(false),
        });
        let slot = Arc::new(tokio::sync::Mutex::new(Some(dead.clone())));
        let calls = Arc::new(AtomicUsize::new(0));
        let replacing = {
            let slot = slot.clone();
            let calls = calls.clone();
            tokio::spawn(async move {
                ensure_adapter(&slot, fake_running, move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Ok(Arc::new(FakeAdapter::new(1))))
                })
                .await
            })
        };
        yields(10).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "a second adapter opened while the old one was still alive"
        );
        drop(dead);
        let adapter = replacing.await.unwrap().unwrap();
        assert_eq!(adapter.id, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// Turning off must leave the idle adapter without capture routes. Needs
    /// administrator rights, MultiPath closed, and briefly interrupts traffic.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs administrator rights"]
    async fn turning_off_removes_the_capture_routes() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        crate::app::headless::log_to_stderr();
        let dir = std::env::temp_dir().join(format!("multipath-routes-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("wireguard")).unwrap();
        let state = Arc::new(AppState::new(dir.clone(), false));
        tokio::spawn(crate::net::health::run(
            state.links.clone(),
            state.health_stop(),
        ));
        state.warm_adapter().await;
        let index = state
            .adapter
            .lock()
            .await
            .as_ref()
            .expect("needs administrator rights")
            .if_index();
        let mut wrong_metrics = Vec::new();
        let mut check_metric = |want: u32, when: &str| {
            let (v4, v6) = crate::sys::metrics(index);
            if v4 != Some(want) {
                wrong_metrics.push(format!("{when}: IPv4 metric {v4:?}"));
            }
            if let Some(metric) = v6 {
                if metric != want {
                    wrong_metrics.push(format!("{when}: IPv6 metric {metric:?}"));
                }
            }
        };
        check_metric(9000, "idle after warm-up");
        let mut stayed = Vec::new();
        for (name, vpn) in [("no VPN", false), ("VPN", true), ("VPN again", true)] {
            if vpn {
                // Made-up keys and a documentation address: nothing answers.
                let key = |byte| STANDARD.encode([byte; 32]);
                let text = format!(
                    "[Interface]\nPrivateKey = {}\nAddress = 10.99.0.2/32\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n",
                    key(7),
                    key(9)
                );
                std::fs::write(dir.join("wireguard/test.conf"), text).unwrap();
            }
            state.turn_on().await.unwrap();
            check_metric(5, name);
            eprintln!("{name}, on: {:?}", crate::engine::capture_routes_on(index));
            // Traffic in flight while turning off, as on a real PC.
            let traffic: Vec<_> = (0..40)
                .map(|n| {
                    tokio::spawn(async move {
                        for _ in 0..20 {
                            let dest = (std::net::Ipv4Addr::new(1, 1, 1, 1), 443);
                            let _ = tokio::time::timeout(
                                Duration::from_millis(300 + n * 5),
                                tokio::net::TcpStream::connect(dest),
                            )
                            .await;
                        }
                    })
                })
                .collect();
            tokio::time::sleep(Duration::from_secs(6)).await;
            state.turn_off(false).await;
            check_metric(9000, &format!("{name} off"));
            for wait in [0, 1, 4] {
                tokio::time::sleep(Duration::from_secs(wait)).await;
                let left = crate::engine::capture_routes_on(index);
                eprintln!("{name}, off, {wait} s later: {left:?}");
                if !left.is_empty() {
                    stayed.push(format!("{name}: {left:?}"));
                }
            }
            for task in traffic {
                task.abort();
            }
        }
        state.release_adapter().await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(stayed.is_empty(), "routes stayed: {stayed:?}");
        assert!(wrong_metrics.is_empty(), "wrong metrics: {wrong_metrics:?}");
    }

    #[tokio::test]
    async fn quitting_during_start_does_not_wait_for_the_adapter() {
        let dir = std::env::temp_dir().join(format!("multipath-quit-start-{}", std::process::id()));
        let state = Arc::new(AppState::new(dir.clone(), false));
        state.settings.lock().unwrap().on = true;
        let entered = Arc::new(tokio::sync::Notify::new());
        let entered_c = entered.clone();
        *state.adapter_opener.lock().unwrap() = Some(Box::new(move || {
            let entered = entered_c.clone();
            Box::pin(async move {
                entered.notify_one();
                std::future::pending::<io::Result<Arc<SharedAdapter>>>().await
            })
        }));
        let turning_on = {
            let state = state.clone();
            tokio::spawn(async move { state.turn_on().await })
        };
        tokio::time::timeout(Duration::from_secs(1), entered.notified())
            .await
            .expect("adapter opener was not called");
        state.begin_quitting();
        let turning_off = {
            let state = state.clone();
            tokio::spawn(async move { state.turn_off(false).await })
        };
        tokio::time::timeout(Duration::from_secs(1), turning_off)
            .await
            .expect("turn_off waited for a quitting start")
            .unwrap();
        let turned_on = tokio::time::timeout(Duration::from_secs(1), turning_on)
            .await
            .expect("turn_on did not stop waiting for the adapter")
            .unwrap();
        assert!(
            turned_on.is_ok(),
            "abandoned start returned an error: {turned_on:?}"
        );
        assert!(state.engine.lock().await.is_none());
        assert!(!state.is_on());
        assert!(state.settings.lock().unwrap().on);
        assert!(!state.busy.load(Ordering::Relaxed));
        assert!(state.error.lock().unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
