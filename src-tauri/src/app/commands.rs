//! Commands the popup can invoke. Each change returns the new status, so
//! the popup updates without waiting for the next tick.

use std::net::IpAddr;
use std::sync::atomic::Ordering;

use serde::Deserialize;
use tauri::{AppHandle, Manager, State};

use super::autostart;
use super::settings::{LinkPrefs, VpnMode};
use super::state::AppState;
use super::status::{self, Connection, Status};
use super::ticker;
use crate::sys;

/// Passed to the elevated copy so it knows to wait for this one to exit.
pub const ELEVATED_ARG: &str = "--elevated";
/// Passed along with `ELEVATED_ARG` when the user asked to turn on.
pub const TURN_ON_ARG: &str = "--turn-on";

/// Turns MultiPath on or off. Turning on without administrator rights
/// restarts MultiPath elevated, through the UAC (or pkexec) prompt, and this
/// copy exits. macOS asks for the password as it turns on instead.
pub async fn switch(app: &AppHandle, on: bool) -> Result<(), String> {
    let state = app.state::<AppState>();
    let result = if !on {
        state.turn_off(true).await;
        Ok(())
    } else if sys::is_elevated() || sys::elevates_in_place() {
        state.turn_on().await
    } else {
        sys::relaunch_elevated(&format!("{ELEVATED_ARG} {TURN_ON_ARG}"))
            .map_err(|e| e.to_string())?;
        #[cfg(windows)]
        state.release_adapter().await;
        app.exit(0);
        Ok(())
    };
    ticker::publish(app);
    result
}

fn current(app: &AppHandle) -> Status {
    ticker::publish(app);
    status::build(&app.state::<AppState>())
}

#[tauri::command]
pub fn get_status(state: State<AppState>) -> Status {
    status::build(&state)
}

#[tauri::command]
pub async fn set_enabled(app: AppHandle, enabled: bool) -> Result<Status, String> {
    switch(&app, enabled).await?;
    Ok(current(&app))
}

/// Changes the preferences of one network the popup listed.
fn update_link(
    app: &AppHandle,
    id: String,
    change: impl FnOnce(&mut LinkPrefs),
) -> Result<Status, String> {
    let state = app.state::<AppState>();
    if state.links.get(&id).is_none() {
        return Err(format!("no network {id}"));
    }
    state.update_settings(|s| change(s.links.entry(id).or_default()));
    Ok(current(app))
}

#[tauri::command]
pub fn set_link_enabled(app: AppHandle, id: String, enabled: bool) -> Result<Status, String> {
    let status = update_link(&app, id.clone(), |p| p.enabled = enabled)?;
    if !enabled {
        // Switching a network off moves its traffic too: apps reconnect,
        // and their new connections go elsewhere.
        if let Some(flows) = app.state::<AppState>().flows.read().unwrap().as_ref() {
            flows.abort_lost(&id, None);
        }
    }
    Ok(status)
}

#[tauri::command]
pub fn set_link_weight(app: AppHandle, id: String, weight: u32) -> Result<Status, String> {
    update_link(&app, id, |p| p.weight = weight.clamp(1, 10))
}

/// The settings a change can carry; fields left out stay as they are.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OptionChange {
    pub adaptive: Option<bool>,
    pub sticky: Option<bool>,
    pub capture_ipv6: Option<bool>,
    pub dns: Option<Vec<String>>,
    pub start_on_login: Option<bool>,
    pub check_updates: Option<bool>,
    pub hide_unavailable: Option<bool>,
    pub vpn_enabled: Option<bool>,
    pub vpn_mode: Option<VpnMode>,
}

/// Parses DNS servers typed by the user; empty entries are skipped.
fn parse_dns(servers: &[String]) -> Result<Vec<IpAddr>, String> {
    servers
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().map_err(|_| format!("{s} is not an IP address")))
        .collect()
}

#[tauri::command]
pub async fn set_option(app: AppHandle, change: OptionChange) -> Result<Status, String> {
    let state = app.state::<AppState>();
    let dns = change.dns.as_deref().map(parse_dns).transpose()?;
    if let Some(enabled) = change.start_on_login {
        tauri::async_runtime::spawn_blocking(move || autostart::set_enabled(enabled))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("Couldn't change starting at sign-in: {e}"))?;
        state.start_on_login.store(enabled, Ordering::Relaxed);
    }

    let before = state.settings();
    state.update_settings(|s| {
        if let Some(adaptive) = change.adaptive {
            s.adaptive = adaptive;
        }
        if let Some(sticky) = change.sticky {
            s.sticky = sticky;
        }
        if let Some(capture_ipv6) = change.capture_ipv6 {
            s.capture_ipv6 = capture_ipv6;
        }
        if let Some(dns) = dns {
            s.dns = dns;
        }
        if let Some(check_updates) = change.check_updates {
            s.check_updates = check_updates;
        }
        if let Some(hide_unavailable) = change.hide_unavailable {
            s.hide_unavailable = hide_unavailable;
        }
        if let Some(vpn_enabled) = change.vpn_enabled {
            s.vpn_enabled = vpn_enabled;
        }
        if let Some(vpn_mode) = change.vpn_mode {
            s.vpn_mode = vpn_mode;
        }
    });
    let after = state.settings();
    // The adapter's DNS servers and the VPN setting are read when the engine starts.
    let vpn_changed = before.vpn_enabled != after.vpn_enabled || before.vpn_mode != after.vpn_mode;
    if before.dns != after.dns {
        if let Err(err) = state.restart().await {
            ticker::publish(&app);
            return Err(err);
        }
    } else if vpn_changed {
        if let Err(err) = state.apply_vpn().await {
            // Still running without a VPN, so the switch must not claim otherwise.
            let switched_on = !before.vpn_enabled && after.vpn_enabled;
            if switched_on && state.is_on() && !state.links.dns_needs_tunnel() {
                state.update_settings(|s| s.vpn_enabled = false);
            }
            ticker::publish(&app);
            return Err(err);
        }
    }
    Ok(current(&app))
}

#[cfg(windows)]
async fn apply_vpn(app: &AppHandle, state: &AppState) -> Result<(), String> {
    match state.apply_vpn().await {
        Ok(()) => Ok(()),
        Err(err) => {
            ticker::publish(app);
            Err(err)
        }
    }
}

#[cfg(windows)]
fn failed_text(failed: &[(String, String)]) -> String {
    let mut lines: Vec<String> = failed
        .iter()
        .take(3)
        .map(|(file, reason)| format!("{file}: {reason}"))
        .collect();
    if failed.len() > 3 {
        lines.push(format!("and {} more", failed.len() - 3));
    }
    lines.join("\n")
}

#[cfg(windows)]
fn picked_name(path: &std::path::Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

#[cfg(windows)]
async fn pick_configs(app: &AppHandle) -> Result<Option<Vec<std::path::PathBuf>>, String> {
    use tauri_plugin_dialog::DialogExt;

    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = app
            .dialog()
            .file()
            .add_filter("WireGuard configs", &["conf"]);
        if let Some(window) = app.get_webview_window(super::popup::LABEL) {
            dialog = dialog.set_parent(&window);
        }
        match dialog.blocking_pick_files() {
            None => Ok(None),
            Some(files) => {
                let mut paths = Vec::with_capacity(files.len());
                for file in files {
                    paths.push(
                        file.into_path()
                            .map_err(|err| format!("Couldn't use a picked file: {err}"))?,
                    );
                }
                Ok(Some(paths))
            }
        }
    })
    .await
    .map_err(|err| format!("Couldn't open the file picker: {err}"))?
}

#[cfg(windows)]
async fn add_vpn_configs_impl(app: &AppHandle) -> Result<Status, String> {
    let state = app.state::<AppState>();
    let dir = state.vpn_dir().to_path_buf();
    if state.vpn_picking.swap(true, Ordering::AcqRel) {
        return Err("A VPN config picker is already open".into());
    }
    let picked = pick_configs(app).await;
    state.vpn_picking.store(false, Ordering::Release);
    let Some(mut paths) = picked? else {
        return Ok(current(app));
    };
    paths.sort_by(|a, b| {
        let an = picked_name(a).to_lowercase();
        let bn = picked_name(b).to_lowercase();
        an.cmp(&bn)
            .then_with(|| picked_name(a).cmp(&picked_name(b)))
            .then_with(|| a.cmp(b))
    });
    let import_dir = dir.clone();
    let (added, failed, folder) = tauri::async_runtime::spawn_blocking(move || {
        let mut added = Vec::new();
        let mut failed: Vec<(String, String)> = Vec::new();
        for path in paths {
            let file = picked_name(&path);
            match super::vpn::import(&import_dir, &path) {
                Ok(name) => added.push(name),
                Err(reason) => failed.push((file, reason)),
            }
        }
        let folder = crate::engine::pool_configs(&import_dir)
            .ok()
            .map(|configs| {
                configs
                    .into_iter()
                    .map(|config| config.name)
                    .collect::<Vec<_>>()
            });
        (added, failed, folder)
    })
    .await
    .map_err(|err| format!("Couldn't add VPN configs: {err}"))?;

    if added.is_empty() {
        if failed.is_empty() {
            return Ok(current(app));
        }
        return Err(failed_text(&failed));
    }
    let added_for_settings = added.clone();
    state.update_settings(|s| {
        let mut order = match &folder {
            Some(folder) => crate::engine::ordered(&s.vpn_configs, folder),
            None => s.vpn_configs.clone(),
        };
        order.retain(|name| !added_for_settings.contains(name));
        order.extend(added_for_settings.iter().cloned());
        s.vpn_configs = order;
    });
    let applied = apply_vpn(app, &state).await;
    let status = current(app);
    if let Err(err) = applied {
        return Err(if failed.is_empty() {
            err
        } else {
            format!("{err}\n{}", failed_text(&failed))
        });
    }
    if failed.is_empty() {
        Ok(status)
    } else {
        Err(failed_text(&failed))
    }
}

#[cfg(windows)]
async fn remove_vpn_config_impl(app: &AppHandle, name: String) -> Result<Status, String> {
    let state = app.state::<AppState>();
    let dir = state.vpn_dir().to_path_buf();
    let target = name.clone();
    tauri::async_runtime::spawn_blocking(move || super::vpn::remove(&dir, &target))
        .await
        .map_err(|err| err.to_string())??;
    state.update_settings(|s| s.vpn_configs.retain(|saved| saved != &name));
    apply_vpn(app, &state).await?;
    Ok(current(app))
}

#[cfg(windows)]
async fn order_vpn_configs_impl(app: &AppHandle, names: Vec<String>) -> Result<Status, String> {
    let state = app.state::<AppState>();
    let dir = state.vpn_dir().to_path_buf();
    let folder = tauri::async_runtime::spawn_blocking(move || crate::engine::pool_configs(&dir))
        .await
        .map_err(|err| err.to_string())?
        .map_err(|err| format!("Couldn't read VPN configs: {err}"))?
        .into_iter()
        .map(|config| config.name)
        .collect::<Vec<_>>();
    let requested = names;
    let changed = state.update_settings_if(|s| {
        let existing = crate::engine::ordered(&s.vpn_configs, &folder);
        let next = crate::engine::ordered(&requested, &existing);
        if next == existing {
            return false;
        }
        s.vpn_configs = next;
        state.note_vpn_reorder();
        true
    });
    if !changed {
        return Ok(current(app));
    }
    apply_vpn(app, &state).await?;
    Ok(current(app))
}

#[cfg(windows)]
async fn order_vpn_networks_impl(app: &AppHandle, ids: Vec<String>) -> Result<Status, String> {
    let state = app.state::<AppState>();
    let links: Vec<(String, bool)> = state
        .links
        .all()
        .iter()
        .map(|link| (link.id.clone(), link.info().present))
        .collect();
    let all_ids: Vec<String> = links.iter().map(|(id, _)| id.clone()).collect();
    let requested = ids;
    let changed = state.update_settings_if(|s| {
        let existing = crate::engine::ordered(&s.vpn_networks, &all_ids);
        // The popup sends only the visible ids; hidden ones stay behind them.
        let next = s.vpn_networks_reordered(&requested, &links);
        if next == existing {
            return false;
        }
        s.vpn_networks = next;
        state.note_vpn_reorder();
        true
    });
    if !changed {
        return Ok(current(app));
    }
    apply_vpn(app, &state).await?;
    Ok(current(app))
}

#[cfg(windows)]
async fn hide_vpn_network_impl(app: &AppHandle, id: String) -> Result<Status, String> {
    let state = app.state::<AppState>();
    let links: Vec<(String, bool)> = state
        .links
        .all()
        .iter()
        .map(|link| (link.id.clone(), link.info().present))
        .collect();
    state.settings().hide_vpn_network(&id, &links)?;
    state.update_settings_if(|s| s.hide_vpn_network(&id, &links).is_ok());
    // A running VPN must use the new order when this network returns.
    apply_vpn(app, &state).await?;
    Ok(current(app))
}

#[tauri::command]
pub async fn add_vpn_configs(app: AppHandle) -> Result<Status, String> {
    #[cfg(windows)]
    {
        add_vpn_configs_impl(&app).await
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("VPN configs work only on Windows".into())
    }
}

#[tauri::command]
pub async fn remove_vpn_config(app: AppHandle, name: String) -> Result<Status, String> {
    #[cfg(windows)]
    {
        remove_vpn_config_impl(&app, name).await
    }
    #[cfg(not(windows))]
    {
        let _ = (app, name);
        Err("VPN configs work only on Windows".into())
    }
}

#[tauri::command]
pub async fn order_vpn_configs(app: AppHandle, names: Vec<String>) -> Result<Status, String> {
    #[cfg(windows)]
    {
        order_vpn_configs_impl(&app, names).await
    }
    #[cfg(not(windows))]
    {
        let _ = (app, names);
        Err("VPN configs work only on Windows".into())
    }
}

#[tauri::command]
pub async fn order_vpn_networks(app: AppHandle, ids: Vec<String>) -> Result<Status, String> {
    #[cfg(windows)]
    {
        order_vpn_networks_impl(&app, ids).await
    }
    #[cfg(not(windows))]
    {
        let _ = (app, ids);
        Err("VPN configs work only on Windows".into())
    }
}

#[tauri::command]
pub async fn hide_vpn_network(app: AppHandle, id: String) -> Result<Status, String> {
    #[cfg(windows)]
    {
        hide_vpn_network_impl(&app, id).await
    }
    #[cfg(not(windows))]
    {
        let _ = (app, id);
        Err("VPN configs work only on Windows".into())
    }
}

#[cfg(windows)]
async fn list_network_apps_impl(app: &AppHandle) -> Result<Vec<String>, String> {
    let listed = app.state::<AppState>().settings().vpn_bypass;
    tauri::async_runtime::spawn_blocking(move || {
        let pids = sys::socket_processes();
        filter_network_apps(pids, &listed, sys::process_name)
    })
    .await
    .map_err(|err| format!("Couldn't list apps: {err}"))
}

#[cfg(windows)]
fn add_bypass_impl(app: &AppHandle, name: &str) -> Result<Status, String> {
    let state = app.state::<AppState>();
    let mut result = Ok(());
    state.update_settings(|s| result = s.add_vpn_bypass(name));
    result?;
    Ok(current(app))
}

#[cfg(windows)]
fn remove_bypass_impl(app: &AppHandle, name: &str) -> Result<Status, String> {
    let state = app.state::<AppState>();
    state.update_settings(|s| s.remove_vpn_bypass(name));
    Ok(current(app))
}

#[cfg(windows)]
fn program_files() -> std::path::PathBuf {
    std::env::var_os("ProgramFiles")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files"))
}

#[cfg(windows)]
async fn pick_exe(app: &AppHandle) -> Result<Option<std::path::PathBuf>, String> {
    use tauri_plugin_dialog::DialogExt;

    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = app
            .dialog()
            .file()
            .add_filter("Programs", &["exe"])
            .set_directory(program_files());
        if let Some(window) = app.get_webview_window(super::popup::LABEL) {
            dialog = dialog.set_parent(&window);
        }
        match dialog.blocking_pick_file() {
            None => Ok(None),
            Some(file) => file
                .into_path()
                .map(Some)
                .map_err(|err| format!("Couldn't use a picked file: {err}")),
        }
    })
    .await
    .map_err(|err| format!("Couldn't open the file picker: {err}"))?
}

#[cfg(windows)]
async fn pick_bypass_app_impl(app: &AppHandle) -> Result<Status, String> {
    let state = app.state::<AppState>();
    if state.vpn_picking.swap(true, Ordering::AcqRel) {
        return Err("A VPN config picker is already open".into());
    }
    let picked = pick_exe(app).await;
    state.vpn_picking.store(false, Ordering::Release);
    let Some(path) = picked? else {
        return Ok(current(app));
    };
    let name = picked_name(&path);
    add_bypass_impl(app, &name)
}

#[tauri::command]
pub async fn list_network_apps(app: AppHandle) -> Result<Vec<String>, String> {
    #[cfg(windows)]
    {
        list_network_apps_impl(&app).await
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        // The non-Windows listing is an empty stub.
        let _ = sys::socket_processes();
        Err("VPN apps work only on Windows".into())
    }
}

#[tauri::command]
pub async fn add_bypass_app(app: AppHandle, name: String) -> Result<Status, String> {
    #[cfg(windows)]
    {
        add_bypass_impl(&app, &name)
    }
    #[cfg(not(windows))]
    {
        let _ = (app, name);
        Err("VPN apps work only on Windows".into())
    }
}

#[tauri::command]
pub async fn pick_bypass_app(app: AppHandle) -> Result<Status, String> {
    #[cfg(windows)]
    {
        pick_bypass_app_impl(&app).await
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("VPN apps work only on Windows".into())
    }
}

#[tauri::command]
pub async fn remove_bypass_app(app: AppHandle, name: String) -> Result<Status, String> {
    #[cfg(windows)]
    {
        remove_bypass_impl(&app, &name)
    }
    #[cfg(not(windows))]
    {
        let _ = (app, name);
        Err("VPN apps work only on Windows".into())
    }
}

#[tauri::command]
pub fn list_connections(state: State<AppState>) -> Vec<Connection> {
    status::connections(&state)
}

/// Called between a verified download and its install. On Windows the
/// updater starts the installer and exits the process at once, without
/// `RunEvent::Exit`, so the routes must be given back here; the saved "on"
/// stays, so the new version turns on again. Elsewhere the restart that
/// follows the install does this through `RunEvent::Exit`.
#[tauri::command]
pub async fn prepare_update_install(app: AppHandle) {
    if cfg!(windows) {
        let state = app.state::<AppState>();
        state.turn_off(false).await;
        // The installer exits this process without `RunEvent::Exit`.
        #[cfg(windows)]
        state.release_adapter().await;
        state.save_usage();
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn filter_network_apps(
    pids: impl IntoIterator<Item = u32>,
    listed: &[String],
    mut name_of: impl FnMut(u32) -> Option<String>,
) -> Vec<String> {
    let mut seen_pids = std::collections::HashSet::new();
    let mut apps: Vec<String> = Vec::new();
    for pid in pids {
        if !seen_pids.insert(pid) {
            continue;
        }
        let Some(raw) = name_of(pid) else {
            continue;
        };
        let Ok(name) = super::settings::normalize_bypass_name(&raw) else {
            continue;
        };
        if listed.iter().any(|saved| saved.eq_ignore_ascii_case(&name)) {
            continue;
        }
        if apps.iter().any(|saved| saved.eq_ignore_ascii_case(&name)) {
            continue;
        }
        apps.push(name);
    }
    apps.sort_by(|a, b| {
        a.to_ascii_lowercase()
            .cmp(&b.to_ascii_lowercase())
            .then_with(|| a.cmp(b))
    });
    apps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_servers_are_checked() {
        let typed = vec!["1.1.1.1".into(), " 2606:4700::1111 ".into(), "".into()];
        assert_eq!(parse_dns(&typed).unwrap().len(), 2);
        assert!(parse_dns(&["dns.google".into()]).is_err());
    }

    #[test]
    fn option_changes_are_partial() {
        let change: OptionChange = serde_json::from_str(r#"{"captureIpv6":false}"#).unwrap();
        assert_eq!(change.capture_ipv6, Some(false));
        assert!(change.adaptive.is_none() && change.dns.is_none());
        let change: OptionChange = serde_json::from_str(r#"{"checkUpdates":true}"#).unwrap();
        assert_eq!(change.check_updates, Some(true));
        let change: OptionChange = serde_json::from_str(r#"{"hideUnavailable":true}"#).unwrap();
        assert_eq!(change.hide_unavailable, Some(true));
        let change: OptionChange = serde_json::from_str(r#"{"vpnMode":"relaxed"}"#).unwrap();
        assert_eq!(change.vpn_mode, Some(VpnMode::Relaxed));
        let change: OptionChange = serde_json::from_str(r#"{"vpnEnabled":false}"#).unwrap();
        assert_eq!(change.vpn_enabled, Some(false));
    }

    #[test]
    fn running_apps_are_unique_sorted_and_filtered() {
        use std::collections::HashMap;
        let names: HashMap<u32, &str> = [
            (7, "Zoom.exe"),
            (9, "chrome.exe"),
            (10, "svchost.exe"),
            (11, "notes.txt"),
            (12, "DISCORD.EXE"),
            (14, "CHROME.EXE"),
            (15, "MultiPath.exe"),
        ]
        .into_iter()
        .collect();
        let listed = vec!["Discord.exe".to_owned()];
        let mut asked = Vec::new();
        let apps = filter_network_apps([7, 9, 7, 10, 11, 12, 13, 14, 15], &listed, |pid| {
            asked.push(pid);
            names.get(&pid).map(|s| (*s).to_owned())
        });
        assert_eq!(
            asked,
            [7, 9, 10, 11, 12, 13, 14, 15],
            "each process opened once"
        );
        assert_eq!(apps, ["chrome.exe", "Zoom.exe"]);
    }

    #[cfg(windows)]
    #[test]
    fn failed_files_fit_the_popup() {
        let failed: Vec<(String, String)> = (0..4)
            .map(|i| (format!("f{i}.conf"), "bad".to_owned()))
            .collect();
        assert_eq!(
            failed_text(&failed),
            "f0.conf: bad\nf1.conf: bad\nf2.conf: bad\nand 1 more"
        );
        assert_eq!(failed_text(&failed[..2]), "f0.conf: bad\nf1.conf: bad");
    }
}
