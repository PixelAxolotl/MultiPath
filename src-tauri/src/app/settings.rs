use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::net::balancer::{LinkPolicy, Policy};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LinkPrefs {
    pub enabled: bool,
    /// Relative share of new connections, 1 to 10.
    pub weight: u32,
    pub label: Option<String>,
}

impl Default for LinkPrefs {
    fn default() -> Self {
        LinkPrefs {
            enabled: true,
            weight: 5,
            label: None,
        }
    }
}

/// What a network without a VPN config does while VPN mode is on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum VpnMode {
    #[default]
    Lockdown,
    Relaxed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    /// MultiPath was on when it last ran, so it turns back on at start.
    pub on: bool,
    /// Keyed by the adapter's GUID, which survives renames and reboots.
    pub links: HashMap<String, LinkPrefs>,
    /// Keep every connection to a site on the network it first used.
    pub sticky: bool,
    /// Scale each network's share by the throughput it has actually delivered.
    pub adaptive: bool,
    pub capture_ipv6: bool,
    pub dns: Vec<IpAddr>,
    /// Look for a new version when MultiPath starts. Off by default: it's the
    /// only thing MultiPath would contact on its own, and it never installs
    /// anything without the user's say-so.
    pub check_updates: bool,
    /// Leave networks that aren't there (unplugged, not connected) out of the
    /// popup's list.
    pub hide_unavailable: bool,
    /// Turn the VPN feature on or off without removing configs.
    pub vpn_enabled: bool,
    /// What networks without a VPN config do while VPN mode is on.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub vpn_mode: VpnMode,
    /// Ordered VPN config names; unlisted configs come after these.
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub vpn_configs: Vec<String>,
    /// Ordered network link ids; unlisted networks come after these.
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub vpn_networks: Vec<String>,
    /// Networks taken out of the priority list; left out while they aren't present.
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub vpn_hidden_networks: Vec<String>,
    /// Program file names whose IPv4 flows skip the VPN.
    #[serde(default, deserialize_with = "deserialize_bypass")]
    pub vpn_bypass: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            on: false,
            links: HashMap::new(),
            sticky: false,
            adaptive: true,
            capture_ipv6: true,
            // Some ISPs (Jio among them) drop DNS queries to 1.1.1.1.
            dns: vec!["8.8.8.8".parse().unwrap(), "1.1.1.1".parse().unwrap()],
            check_updates: false,
            hide_unavailable: false,
            vpn_enabled: true,
            vpn_mode: VpnMode::default(),
            vpn_configs: Vec::new(),
            vpn_networks: Vec::new(),
            vpn_hidden_networks: Vec::new(),
            vpn_bypass: Vec::new(),
        }
    }
}

pub(crate) fn normalize_bypass_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    let valid = !name.is_empty()
        && name.chars().count() <= 255
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | '/' | ':'));
    if !valid {
        return Err("Use an app's .exe file name without a path.".into());
    }
    if crate::net::router::is_refused(name) {
        return Err(format!(
            "{name} can't skip the VPN: Windows or MultiPath itself needs it."
        ));
    }
    if !name.to_ascii_lowercase().ends_with(".exe") {
        return Err("Use an app's .exe file name without a path.".into());
    }
    Ok(name.to_owned())
}

fn sort_bypass(names: &mut [String]) {
    names.sort_by(|a, b| {
        a.to_ascii_lowercase()
            .cmp(&b.to_ascii_lowercase())
            .then_with(|| a.cmp(b))
    });
}

fn normalize_bypass_list(raw: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for raw in raw {
        let Ok(name) = normalize_bypass_name(&raw) else {
            continue;
        };
        if names.iter().any(|saved| saved.eq_ignore_ascii_case(&name)) {
            continue;
        }
        names.push(name);
    }
    sort_bypass(&mut names);
    names
}

fn deserialize_string_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(match value {
        serde_json::Value::Array(items) => items
            .into_iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    })
}

fn deserialize_bypass<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(normalize_bypass_list(deserialize_string_list(
        deserializer,
    )?))
}

impl Settings {
    pub fn link(&self, id: &str) -> LinkPrefs {
        self.links.get(id).cloned().unwrap_or_default()
    }

    /// The saved VPN order as the popup shows it: hidden networks left out while absent.
    pub fn vpn_networks_visible(&self, links: &[(String, bool)]) -> Vec<String> {
        let all: Vec<String> = links.iter().map(|(id, _)| id.clone()).collect();
        let present: HashSet<&str> = links
            .iter()
            .filter(|(_, here)| *here)
            .map(|(id, _)| id.as_str())
            .collect();
        crate::engine::ordered(&self.vpn_networks, &all)
            .into_iter()
            .filter(|id| !(self.vpn_hidden_networks.contains(id) && !present.contains(id.as_str())))
            .collect()
    }

    /// The saved order after the popup reorders the visible networks: what it sent first,
    /// then hidden absent ones, so a hidden network never jumps ahead of a visible one.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn vpn_networks_reordered(
        &self,
        requested: &[String],
        links: &[(String, bool)],
    ) -> Vec<String> {
        let visible = self.vpn_networks_visible(links);
        let mut next = crate::engine::ordered(requested, &visible);
        let hidden_absent: Vec<String> = links
            .iter()
            .filter(|(id, here)| !here && self.vpn_hidden_networks.contains(id))
            .map(|(id, _)| id.clone())
            .collect();
        next.extend(crate::engine::ordered(&self.vpn_networks, &hidden_absent));
        next
    }

    /// Takes a network out of the VPN order and hides it while it isn't present.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn hide_vpn_network(&mut self, id: &str, links: &[(String, bool)]) -> Result<(), String> {
        match links.iter().find(|(known, _)| known == id) {
            None => Err(format!("Unknown network: {id}")),
            Some((_, true)) => Err("That network is connected".into()),
            Some((_, false)) => {
                if !self.vpn_hidden_networks.iter().any(|saved| saved == id) {
                    self.vpn_hidden_networks.push(id.to_owned());
                }
                // Every other network gets a saved place, so this one returns last.
                self.vpn_networks = self.vpn_networks_visible(links);
                Ok(())
            }
        }
    }

    /// What the balancer needs to know.
    pub fn policy(&self) -> Policy {
        Policy {
            links: self
                .links
                .iter()
                .map(|(id, p)| {
                    let policy = LinkPolicy {
                        enabled: p.enabled,
                        weight: p.weight.clamp(1, 10),
                    };
                    (id.clone(), policy)
                })
                .collect(),
            sticky: self.sticky,
            adaptive: self.adaptive,
            block_ipv6: !self.capture_ipv6,
            bypass: self.vpn_bypass.clone(),
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn add_vpn_bypass(&mut self, raw: &str) -> Result<(), String> {
        let name = normalize_bypass_name(raw)?;
        if !self
            .vpn_bypass
            .iter()
            .any(|saved| saved.eq_ignore_ascii_case(&name))
        {
            self.vpn_bypass.push(name);
            sort_bypass(&mut self.vpn_bypass);
        }
        Ok(())
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn remove_vpn_bypass(&mut self, name: &str) {
        let name = name.trim();
        self.vpn_bypass
            .retain(|saved| !saved.eq_ignore_ascii_case(name));
    }

    pub fn load(path: &PathBuf) -> Settings {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &PathBuf) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(json) = serde_json::to_vec_pretty(self) {
            // Write then rename so a crash never leaves half a file.
            let tmp = path.with_extension("json.tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_checks_stay_off_unless_chosen() {
        assert!(!Settings::default().check_updates);
        // A settings file from 1.1.0 has no such field.
        let old: Settings = serde_json::from_str(r#"{"on":false,"sticky":true}"#).unwrap();
        assert!(!old.check_updates && old.sticky && !old.on);
        let chosen: Settings = serde_json::from_str(r#"{"checkUpdates":true}"#).unwrap();
        assert!(chosen.check_updates);
    }

    #[test]
    fn unavailable_networks_show_unless_hidden() {
        let old: Settings = serde_json::from_str(r#"{"on":false}"#).unwrap();
        assert!(!old.hide_unavailable);
        let chosen: Settings = serde_json::from_str(r#"{"hideUnavailable":true}"#).unwrap();
        assert!(chosen.hide_unavailable);
    }

    #[test]
    fn old_settings_with_a_vpn_file_still_load() {
        let settings: Settings = serde_json::from_str(
            r#"{"on":false,"links":{"wifi":{"enabled":true,"weight":5,"vpnFile":"home.conf"}}}"#,
        )
        .unwrap();
        assert!(settings.link("wifi").enabled);
        assert!(!serde_json::to_string(&settings)
            .unwrap()
            .contains("vpnFile"));
    }

    #[test]
    fn vpn_lists_default_to_empty() {
        let old: Settings = serde_json::from_str(r#"{"on":false}"#).unwrap();
        assert!(old.vpn_configs.is_empty());
        assert!(old.vpn_networks.is_empty());
        let default = Settings::default();
        assert!(default.vpn_configs.is_empty() && default.vpn_networks.is_empty());
    }

    #[test]
    fn hidden_networks_load_and_default_empty() {
        let old: Settings = serde_json::from_str(r#"{"on":false}"#).unwrap();
        assert!(old.vpn_hidden_networks.is_empty());
        let chosen: Settings = serde_json::from_str(r#"{"vpnHiddenNetworks":["a"]}"#).unwrap();
        assert_eq!(chosen.vpn_hidden_networks, ["a"]);
    }

    #[test]
    fn hiding_takes_a_network_out_of_the_order_once() {
        let mut settings = Settings {
            vpn_networks: vec!["a".into(), "b".into()],
            ..Default::default()
        };
        let links = vec![("a".to_owned(), false), ("b".to_owned(), true)];
        assert!(settings.hide_vpn_network("a", &links).is_ok());
        assert_eq!(settings.vpn_networks, ["b"]);
        assert_eq!(settings.vpn_hidden_networks, ["a"]);
        assert!(settings.hide_vpn_network("a", &links).is_ok());
        assert_eq!(settings.vpn_hidden_networks, ["a"]);
        assert_eq!(
            settings.hide_vpn_network("b", &links),
            Err("That network is connected".into())
        );
        assert_eq!(
            settings.hide_vpn_network("ghost", &links),
            Err("Unknown network: ghost".into())
        );
        assert_eq!(settings.vpn_networks, ["b"]);
        assert_eq!(settings.vpn_hidden_networks, ["a"]);
    }

    #[test]
    fn a_hidden_network_comes_back_last_without_a_saved_order() {
        let mut settings = Settings::default();
        let links = |here| vec![("x".to_owned(), here), ("a".to_owned(), true)];
        settings.hide_vpn_network("x", &links(false)).unwrap();
        assert_eq!(settings.vpn_networks_visible(&links(true)), ["a", "x"]);
    }

    #[test]
    fn hidden_networks_show_only_while_present() {
        let settings = Settings {
            vpn_networks: vec!["a".into(), "b".into()],
            vpn_hidden_networks: vec!["x".into()],
            ..Default::default()
        };
        let absent = vec![
            ("a".to_owned(), true),
            ("b".to_owned(), true),
            ("x".to_owned(), false),
        ];
        assert_eq!(settings.vpn_networks_visible(&absent), ["a", "b"]);
        let present = vec![
            ("a".to_owned(), true),
            ("b".to_owned(), true),
            ("x".to_owned(), true),
        ];
        assert_eq!(settings.vpn_networks_visible(&present), ["a", "b", "x"]);
    }

    #[test]
    fn reordering_keeps_hidden_networks_last() {
        let mut settings = Settings {
            vpn_networks: vec!["a".into(), "x".into(), "b".into()],
            vpn_hidden_networks: vec!["x".into()],
            ..Default::default()
        };
        let links = vec![
            ("a".to_owned(), true),
            ("b".to_owned(), true),
            ("x".to_owned(), false),
        ];
        let next = settings.vpn_networks_reordered(&["b".into(), "a".into()], &links);
        assert_eq!(next, ["b", "a", "x"]);
        settings.vpn_networks = next;
        let back = vec![
            ("a".to_owned(), true),
            ("b".to_owned(), true),
            ("x".to_owned(), true),
        ];
        assert_eq!(settings.vpn_networks_visible(&back), ["b", "a", "x"]);
    }

    #[test]
    fn vpn_is_enabled_unless_switched_off() {
        let old: Settings = serde_json::from_str(r#"{"on":false}"#).unwrap();
        assert!(old.vpn_enabled);
        assert!(Settings::default().vpn_enabled);
        let off: Settings = serde_json::from_str(r#"{"vpnEnabled":false}"#).unwrap();
        assert!(!off.vpn_enabled);
    }

    #[test]
    fn lockdown_unless_chosen() {
        let old: Settings = serde_json::from_str(r#"{"on":false}"#).unwrap();
        assert_eq!(old.vpn_mode, VpnMode::Lockdown);
        let chosen: Settings = serde_json::from_str(r#"{"vpnMode":"relaxed"}"#).unwrap();
        assert_eq!(chosen.vpn_mode, VpnMode::Relaxed);
        assert_eq!(
            serde_json::to_string(&VpnMode::Lockdown).unwrap(),
            "\"lockdown\""
        );
        assert_eq!(
            serde_json::to_string(&VpnMode::Relaxed).unwrap(),
            "\"relaxed\""
        );
    }

    #[test]
    fn old_settings_load_with_an_empty_bypass_list() {
        let old: Settings = serde_json::from_str(r#"{"on":false}"#).unwrap();
        assert!(old.vpn_bypass.is_empty());
        assert!(Settings::default().vpn_bypass.is_empty());
    }

    #[test]
    fn hand_edited_bypass_entries_are_filtered_without_resetting_settings() {
        let settings: Settings = serde_json::from_str(
            r#"{"on":true,"sticky":true,"vpnBypass":["  Discord.exe  ","C:\\Program Files\\Zoom.exe","notes.txt","svchost.exe","System","MultiPath.exe","zoom.exe","DISCORD.EXE",42,7,"bad\u0000.exe"]}"#,
        )
        .unwrap();
        assert_eq!(settings.vpn_bypass, ["Discord.exe", "zoom.exe"]);
        assert!(settings.on && settings.sticky);
    }

    #[test]
    fn bypass_names_are_normalised_deduplicated_and_refused() {
        assert_eq!(
            normalize_bypass_name("  Discord.EXE  "),
            Ok("Discord.EXE".into())
        );
        for bad in [
            "".to_owned(),
            "   ".to_owned(),
            "Discord".to_owned(),
            "Discord.exe.bak".to_owned(),
            r"C:\Tools\Discord.exe".to_owned(),
            "sub/Discord.exe".to_owned(),
            "C:Discord.exe".to_owned(),
            "bad\u{7}name.exe".to_owned(),
            format!("{}.exe", "a".repeat(252)),
        ] {
            assert!(normalize_bypass_name(&bad).is_err(), "{bad:?}");
        }
        assert!(normalize_bypass_name(&format!("{}.exe", "a".repeat(251))).is_ok());

        for refused in ["svchost.exe", "System", "MultiPath.exe"] {
            assert_eq!(
                normalize_bypass_name(refused).unwrap_err(),
                format!("{refused} can't skip the VPN: Windows or MultiPath itself needs it.")
            );
        }
        assert_eq!(
            normalize_bypass_name("SVCHOST.EXE").unwrap_err(),
            "SVCHOST.EXE can't skip the VPN: Windows or MultiPath itself needs it."
        );
        let own = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .expect("test executable has a name");
        assert!(normalize_bypass_name(&own).is_err());

        let mut settings = Settings::default();
        settings.add_vpn_bypass("  Zoom.exe ").unwrap();
        settings.add_vpn_bypass("discord.exe").unwrap();
        settings.add_vpn_bypass("ALARM.EXE").unwrap();
        settings.add_vpn_bypass("DISCORD.EXE").unwrap();
        assert_eq!(
            settings.vpn_bypass,
            ["ALARM.EXE", "discord.exe", "Zoom.exe"]
        );
        settings.remove_vpn_bypass("zoom.EXE");
        assert_eq!(settings.vpn_bypass, ["ALARM.EXE", "discord.exe"]);
        assert!(settings.add_vpn_bypass("svchost.exe").is_err());
        assert_eq!(settings.vpn_bypass, ["ALARM.EXE", "discord.exe"]);
    }

    #[test]
    fn hand_edited_vpn_lists_load_leniently() {
        let settings: Settings = serde_json::from_str(
            r#"{"on":true,"vpnConfigs":"home","vpnNetworks":["wifi",4,null,"eth"],"vpnHiddenNetworks":["x",false],"vpnBypass":["Discord.exe"]}"#,
        )
        .unwrap();
        assert!(settings.vpn_configs.is_empty());
        assert_eq!(settings.vpn_networks, ["wifi", "eth"]);
        assert_eq!(settings.vpn_hidden_networks, ["x"]);
        assert_eq!(settings.vpn_bypass, ["Discord.exe"]);
        assert!(settings.on);
    }

    #[test]
    fn wrong_vpn_list_types_become_empty_lists() {
        let settings: Settings = serde_json::from_str(
            r#"{"on":true,"vpnConfigs":"home","vpnNetworks":5,"vpnHiddenNetworks":{},"vpnBypass":"x"}"#,
        )
        .unwrap();
        assert!(settings.vpn_configs.is_empty());
        assert!(settings.vpn_networks.is_empty());
        assert!(settings.vpn_hidden_networks.is_empty());
        assert!(settings.vpn_bypass.is_empty());
        assert!(settings.on);
    }

    #[test]
    fn policy_carries_the_bypass_list() {
        let settings = Settings {
            vpn_bypass: vec!["discord.exe".into(), "Zoom.exe".into()],
            ..Default::default()
        };
        assert_eq!(settings.policy().bypass, ["discord.exe", "Zoom.exe"]);
    }
}
