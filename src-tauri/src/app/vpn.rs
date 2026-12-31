//! Validating and storing per-network WireGuard configs.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::net::wg::config::{parse, WgConfig};

/// Larger files can't be a usable WireGuard config.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn check_adapter(adapter: &str) -> Result<(), String> {
    let invalid = adapter.is_empty()
        || adapter.chars().any(|c| {
            c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        || adapter.ends_with('.')
        || adapter.ends_with(' ');
    if invalid {
        return Err("The network name can't be a file name. Rename the network in Windows.".into());
    }
    Ok(())
}

fn is_conf(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
}

fn list_configs(dir: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !is_conf(&path) || !entry.file_type()?.is_file() {
            continue;
        }
        if let Some(stem) = path.file_stem() {
            found.push((stem.to_string_lossy().into_owned(), path));
        }
    }
    Ok(found)
}

/// The stem of every `.conf` file in `dir`; a missing folder has none.
pub fn config_names(dir: &Path) -> io::Result<Vec<String>> {
    Ok(list_configs(dir)?
        .into_iter()
        .map(|(stem, _)| stem)
        .collect())
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|err| format!("Couldn't read the config file: {err}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("Couldn't read the config file: {err}"))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err("The config file is too large.".into());
    }
    Ok(bytes)
}

fn parse_config(bytes: &[u8]) -> Result<WgConfig, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "The config file isn't text.".to_owned())?;
    parse(text).map_err(|reason| format!("Config error: {reason}"))
}

/// Copies `source` into `dir` as `<adapter>.conf` after checking it parses
/// and its private key isn't used by another network.
pub fn attach(dir: &Path, adapter: &str, source: &Path) -> Result<(), String> {
    check_adapter(adapter)?;
    let bytes = read_bounded(source)?;
    let config = parse_config(&bytes)?;
    let existing =
        list_configs(dir).map_err(|err| format!("Couldn't read the VPN config folder: {err}"))?;

    for (stem, path) in &existing {
        if stem.eq_ignore_ascii_case(adapter) {
            continue;
        }
        let Ok(other_bytes) = read_bounded(path) else {
            continue;
        };
        let Ok(other) = parse_config(&other_bytes) else {
            continue;
        };
        if other.private_key == config.private_key {
            return Err(format!("This VPN config is already used by {stem}."));
        }
    }

    fs::create_dir_all(dir)
        .map_err(|err| format!("Couldn't create the VPN config folder: {err}"))?;
    let own: Vec<PathBuf> = existing
        .iter()
        .filter(|(stem, _)| stem.eq_ignore_ascii_case(adapter))
        .map(|(_, path)| path.clone())
        .collect();
    let target = own
        .first()
        .cloned()
        .unwrap_or_else(|| dir.join(format!("{adapter}.conf")));
    let tmp = dir.join(format!(
        ".multipath-{}-{}.tmp",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if let Err(err) = fs::write(&tmp, &bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Couldn't save the VPN config: {err}"));
    }
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Couldn't save the VPN config: {err}"));
    }
    for extra in own.into_iter().filter(|path| path != &target) {
        if let Err(err) = fs::remove_file(&extra) {
            if err.kind() != io::ErrorKind::NotFound {
                return Err(format!("Couldn't remove an old VPN config: {err}"));
            }
        }
    }
    Ok(())
}

/// Removes the config file belonging to `adapter`, if there is one.
pub fn detach(dir: &Path, adapter: &str) -> io::Result<()> {
    check_adapter(adapter).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    for (stem, path) in list_configs(dir)? {
        if stem.eq_ignore_ascii_case(adapter) {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(io::Error::new(
                        err.kind(),
                        format!("Couldn't remove the VPN config: {err}"),
                    ))
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{attach, config_names, detach};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("multipath-app-vpn-{}-{name}", std::process::id()))
    }

    fn fresh_key() -> String {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            + u128::from(NEXT.fetch_add(1, Ordering::Relaxed));
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = ((n >> ((i % 16) * 8)) ^ u128::from(i as u32 * 53 + 19)) as u8;
        }
        STANDARD.encode(key)
    }

    fn valid_config(private: &str, public: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {private}\nAddress = 10.64.0.2/32\n[Peer]\nPublicKey = {public}\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n"
        )
    }

    fn write_source(name: &str, text: &str) -> PathBuf {
        let dir = temp_dir(&format!("src-{name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{name}.conf"));
        fs::write(&path, text).unwrap();
        path
    }

    fn entries(dir: &PathBuf) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn attach_copies_a_valid_config() {
        let dir = temp_dir("copy");
        let _ = fs::remove_dir_all(&dir);
        let text = valid_config(&fresh_key(), &fresh_key());
        let source = write_source("copy", &text);

        attach(&dir, "Wi-Fi", &source).unwrap();
        assert_eq!(fs::read_to_string(dir.join("Wi-Fi.conf")).unwrap(), text);
        assert_eq!(entries(&dir), ["Wi-Fi.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attach_refuses_a_broken_file_and_keeps_the_old_one() {
        let dir = temp_dir("broken");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let old = valid_config(&fresh_key(), &fresh_key());
        fs::write(dir.join("Wi-Fi.conf"), &old).unwrap();
        let source = write_source("broken", "not a wireguard config SECRET-MARKER");

        let err = attach(&dir, "Wi-Fi", &source).unwrap_err();
        assert!(!err.contains("SECRET-MARKER"));
        assert_eq!(fs::read_to_string(dir.join("Wi-Fi.conf")).unwrap(), old);
        assert_eq!(entries(&dir), ["Wi-Fi.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attach_refuses_a_key_used_by_another_network() {
        let dir = temp_dir("duplicate");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let private = fresh_key();
        let wifi = write_source("dup-wifi", &valid_config(&private, &fresh_key()));
        attach(&dir, "Wi-Fi", &wifi).unwrap();
        let ethernet = write_source("dup-eth", &valid_config(&private, &fresh_key()));

        let err = attach(&dir, "Ethernet", &ethernet).unwrap_err();
        assert!(err.contains("Wi-Fi"), "{err}");
        assert!(!err.contains(&private), "{err}");
        assert_eq!(entries(&dir), ["Wi-Fi.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attaching_the_same_file_again_to_the_same_network_is_fine() {
        let dir = temp_dir("same");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let text = valid_config(&fresh_key(), &fresh_key());
        let source = write_source("same", &text);
        attach(&dir, "Wi-Fi", &source).unwrap();
        attach(&dir, "Wi-Fi", &source).unwrap();
        assert_eq!(fs::read_to_string(dir.join("Wi-Fi.conf")).unwrap(), text);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attach_refuses_files_over_64_kib() {
        let dir = temp_dir("large");
        let _ = fs::remove_dir_all(&dir);
        let mut text = valid_config(&fresh_key(), &fresh_key());
        while text.len() <= 64 * 1024 {
            text.push_str("# padding line to grow the file\n");
        }
        let source = write_source("large", &text);
        assert!(attach(&dir, "Wi-Fi", &source).is_err());
        assert!(!dir.join("Wi-Fi.conf").exists());
    }

    #[test]
    fn detach_removes_only_that_config() {
        let dir = temp_dir("detach");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Wi-Fi.conf"), "a").unwrap();
        fs::write(dir.join("Ethernet.conf"), "b").unwrap();
        detach(&dir, "Wi-Fi").unwrap();
        assert_eq!(entries(&dir), ["Ethernet.conf"]);
        detach(&dir, "Wi-Fi").unwrap();
        detach(&dir, "Phone").unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attach_and_detach_keep_the_existing_files_case() {
        let dir = temp_dir("case");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("wi-fi.CONF"),
            valid_config(&fresh_key(), &fresh_key()),
        )
        .unwrap();
        let text = valid_config(&fresh_key(), &fresh_key());
        let source = write_source("case", &text);

        attach(&dir, "Wi-Fi", &source).unwrap();
        assert_eq!(entries(&dir), ["wi-fi.CONF"]);
        assert_eq!(fs::read_to_string(dir.join("wi-fi.CONF")).unwrap(), text);
        detach(&dir, "Wi-Fi").unwrap();
        assert!(entries(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsafe_adapter_names_are_refused() {
        let dir = temp_dir("unsafe");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let source = write_source("unsafe", &valid_config(&fresh_key(), &fresh_key()));
        for bad in [
            "", "Wi:Fi", "Wi/Fi", "Wi\\Fi", "Wi*Fi", "Wi?Fi", "Wi\"Fi", "Wi<Fi", "Wi>Fi", "Wi|Fi",
            "Wi\nFi", "Wi-Fi.", "Wi-Fi ",
        ] {
            let err = attach(&dir, bad, &source).unwrap_err();
            assert!(
                err.contains("Rename the network in Windows"),
                "{bad:?}: {err}"
            );
            let err = detach(&dir, bad).unwrap_err();
            assert!(
                err.to_string().contains("Rename the network in Windows"),
                "{bad:?}: {err}"
            );
        }
        assert!(entries(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_check_skips_files_that_dont_parse() {
        let dir = temp_dir("skip-broken");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Broken.conf"), "not a wireguard config").unwrap();
        let source = write_source("skip-ok", &valid_config(&fresh_key(), &fresh_key()));
        attach(&dir, "Wi-Fi", &source).unwrap();
        assert_eq!(entries(&dir), ["Broken.conf", "Wi-Fi.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attach_refuses_when_the_config_folder_cant_be_read() {
        let dir = temp_dir("folder-file");
        let _ = fs::remove_dir_all(&dir);
        fs::write(&dir, "not a folder").unwrap();
        let source = write_source("folder-file", &valid_config(&fresh_key(), &fresh_key()));
        assert!(attach(&dir, "Wi-Fi", &source).is_err());
        let _ = fs::remove_file(&dir);
    }

    #[test]
    fn a_failed_save_removes_the_temporary_file() {
        let dir = temp_dir("temp-cleanup");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("Wi-Fi.conf")).unwrap();
        let source = write_source("temp-cleanup", &valid_config(&fresh_key(), &fresh_key()));
        assert!(attach(&dir, "Wi-Fi", &source).is_err());
        assert_eq!(entries(&dir), ["Wi-Fi.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_names_lists_conf_stems() {
        let dir = temp_dir("names");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Wi-Fi.CONF"), "x").unwrap();
        fs::write(dir.join("notes.txt"), "x").unwrap();
        assert_eq!(config_names(&dir).unwrap(), ["Wi-Fi"]);
        let missing = temp_dir("names-missing");
        let _ = fs::remove_dir_all(&missing);
        assert!(config_names(&missing).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
