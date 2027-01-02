//! Once a second: turn byte counters into rates, count today's data, keep
//! the network list fresh, and tell the popup and the tray.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tauri::{AppHandle, Emitter, Manager};
use tokio::time::{Interval, MissedTickBehavior};

use super::state::AppState;
use super::{popup, status, tray};
use crate::net::{health, links::Links};
use crate::sys;

/// Adapters are re-read this often; reading them takes a few milliseconds.
const REFRESH_EVERY: u64 = 3;
const SAVE_USAGE_EVERY: u64 = 30;

/// Ticks once a second. Ticks missed while the computer slept are dropped:
/// by default every one is replayed at once on waking, which races the popup
/// through the whole sleep and decays the networks' measured speeds to nothing.
pub fn every_second() -> Interval {
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval
}

/// Sends the current status to the popup, if it's open, and to the tray.
pub fn publish(app: &AppHandle) {
    let status = status::build(&app.state::<AppState>());
    if let Err(err) = tray::set_active(app, status.on, &status::tooltip(&status)) {
        log::warn!("could not update the tray icon: {err}");
    }
    if popup::is_visible(app) {
        let _ = app.emit_to(popup::LABEL, "status", &status);
    }
}

fn total_bytes(links: &Links) -> u64 {
    links
        .all()
        .iter()
        .map(|l| l.stats.rx.load(Ordering::Relaxed) + l.stats.tx.load(Ordering::Relaxed))
        .sum()
}

/// One second of bookkeeping, shared with the headless runner.
pub struct Ticks {
    n: u64,
    last_total: u64,
}

impl Ticks {
    pub fn new(state: &AppState) -> Ticks {
        Ticks {
            n: 0,
            last_total: total_bytes(&state.links),
        }
    }

    /// Rates, today's data, a fresh network list now and then, and cleaning
    /// up after an engine that stopped by itself.
    pub async fn tick(&mut self, state: &AppState) {
        self.n += 1;
        state.links.tick(Instant::now());

        let total = total_bytes(&state.links);
        state
            .usage
            .lock()
            .unwrap()
            .add(sys::local_date(), total.saturating_sub(self.last_total));
        self.last_total = total;
        if self.n.is_multiple_of(SAVE_USAGE_EVERY) {
            state.save_usage();
        }

        if self.n.is_multiple_of(REFRESH_EVERY) {
            let links = state.links.clone();
            let _ = tokio::task::spawn_blocking(move || links.refresh()).await;
        }
        state.check_engine().await;
    }
}

pub fn spawn(app: AppHandle) {
    let state = app.state::<AppState>();
    tauri::async_runtime::spawn(health::run(state.links.clone(), state.health_stop()));

    tauri::async_runtime::spawn(async move {
        let mut interval = every_second();
        let mut ticks = Ticks::new(&app.state::<AppState>());
        loop {
            interval.tick().await;
            ticks.tick(&app.state::<AppState>()).await;
            publish(&app);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_sleep_is_not_replayed() {
        let mut interval = every_second();
        interval.tick().await;
        tokio::time::advance(Duration::from_secs(8 * 3600)).await;
        let woke = tokio::time::Instant::now();
        interval.tick().await;
        assert!(woke.elapsed() < Duration::from_millis(10));
        // The next one is a full second later, not at once.
        interval.tick().await;
        assert!(woke.elapsed() >= Duration::from_secs(1));
    }
}
