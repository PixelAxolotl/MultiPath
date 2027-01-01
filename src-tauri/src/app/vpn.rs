//! Importing and removing WireGuard config files in the VPN folder.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::engine::pool_configs;
use crate::net::wg::config::{parse, WgConfig};

/// Larger files can't be a usable WireGuard config.
const MAX_CONFIG_BYTES: u64 = 64 * 1024;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn reserved_name(base: &str) -> bool {
    let upper = base.trim_end_matches([' ', '.']).to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(upper.as_bytes()[3], b'1'..=b'9'))
}

fn check_name(name: &str) -> Result<(), String> {
    let invalid = name.is_empty()
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        || name.ends_with('.')
        || name.ends_with(' ')
        || name.split('.').next().is_some_and(reserved_name);
    if invalid {
        return Err("The config name can't be a file name. Rename the file.".into());
    }
    Ok(())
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

/// Copies `source` into `dir` as `<name>.conf`, giving it a free name and
/// refusing a private key already used by another config.
pub fn import(dir: &Path, source: &Path) -> Result<String, String> {
    let stem = source
        .file_stem()
        .map(|s| s.to_string_lossy().trim().to_owned())
        .unwrap_or_default();
    check_name(&stem)?;
    let bytes = read_bounded(source)?;
    let config = parse_config(&bytes)?;
    let existing = pool_configs(dir).map_err(|err| format!("Couldn't read VPN configs: {err}"))?;
    let source_file = source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("{stem}.conf"));
    for other in &existing {
        let Ok(other_bytes) = read_bounded(&other.path) else {
            continue;
        };
        let Ok(other_config) = parse_config(&other_bytes) else {
            continue;
        };
        if other_config.private_key == config.private_key {
            return Err(format!(
                "{source_file} has the same key as {}. Each config needs its own key.",
                other.name
            ));
        }
    }

    let mut candidate = stem.clone();
    let mut number = 2u32;
    loop {
        check_name(&candidate)?;
        let taken = existing
            .iter()
            .any(|config| config.name.eq_ignore_ascii_case(&candidate))
            || fs::symlink_metadata(dir.join(format!("{candidate}.conf"))).is_ok();
        if !taken {
            break;
        }
        candidate = format!("{stem} ({number})");
        number += 1;
    }

    fs::create_dir_all(dir)
        .map_err(|err| format!("Couldn't create the VPN config folder: {err}"))?;
    let tmp = dir.join(format!(
        ".multipath-{}-{}.tmp",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if let Err(err) = fs::write(&tmp, &bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Couldn't save the VPN config: {err}"));
    }
    let target = dir.join(format!("{candidate}.conf"));
    if fs::symlink_metadata(&target).is_ok() {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{candidate}.conf already exists."));
    }
    if let Err(err) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Couldn't save the VPN config: {err}"));
    }
    Ok(candidate)
}

/// Removes the config called exactly `name` from the folder listing.
pub fn remove(dir: &Path, name: &str) -> Result<(), String> {
    let configs = pool_configs(dir).map_err(|err| format!("Couldn't read VPN configs: {err}"))?;
    let Some(config) = configs.into_iter().find(|config| config.name == name) else {
        return Err(format!("There is no VPN config named {name}."));
    };
    fs::remove_file(&config.path).map_err(|err| format!("Couldn't remove the VPN config: {err}"))
}

#[cfg(test)]
mod tests {
    use super::{check_name, import, remove};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::fs;
    use std::path::{Path, PathBuf};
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

    fn write_named(dir_name: &str, file_name: &str, text: &str) -> PathBuf {
        let dir = temp_dir(&format!("src-{dir_name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(file_name);
        fs::write(&path, text).unwrap();
        path
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn import_names_a_config_after_its_file() {
        let dir = temp_dir("copy");
        let _ = fs::remove_dir_all(&dir);
        let text = valid_config(&fresh_key(), &fresh_key());
        let source = write_named("copy", "home.conf", &text);

        assert_eq!(import(&dir, &source).unwrap(), "home");
        assert_eq!(fs::read_to_string(dir.join("home.conf")).unwrap(), text);
        assert_eq!(entries(&dir), ["home.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsafe_config_file_names_are_refused() {
        for bad in [
            "", " ", "Wi:Fi", "Wi/Fi", "Wi\\Fi", "Wi*Fi", "Wi?Fi", "Wi\"Fi", "Wi<Fi", "Wi>Fi",
            "Wi|Fi", "Wi\nFi", "Wi-Fi.", "Wi-Fi ", "CON", "con", "PRN", "aux", "NUL", "COM1",
            "com9", "LPT1", "lpt9", "CON.foo",
        ] {
            let err = check_name(bad).unwrap_err();
            assert!(err.contains("Rename the file"), "{bad:?}: {err}");
        }
        for good in ["home", "My VPN", "work-2027", "COM10", "LPT0", "console"] {
            assert!(check_name(good).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn import_refuses_a_key_already_listed() {
        let dir = temp_dir("duplicate");
        let _ = fs::remove_dir_all(&dir);
        let private = fresh_key();
        let home = write_named(
            "dup-home",
            "home.conf",
            &valid_config(&private, &fresh_key()),
        );
        assert_eq!(import(&dir, &home).unwrap(), "home");
        let other = write_named(
            "dup-other",
            "other.conf",
            &valid_config(&private, &fresh_key()),
        );

        let err = import(&dir, &other).unwrap_err();
        assert!(
            err.contains("other.conf has the same key as home. Each config needs its own key."),
            "{err}"
        );
        assert!(!err.contains(&private), "{err}");
        assert_eq!(entries(&dir), ["home.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_same_name_with_another_key_gets_a_number() {
        let dir = temp_dir("same-name");
        let _ = fs::remove_dir_all(&dir);
        let first = write_named(
            "first",
            "home.conf",
            &valid_config(&fresh_key(), &fresh_key()),
        );
        assert_eq!(import(&dir, &first).unwrap(), "home");
        let second = write_named(
            "second",
            "Home.conf",
            &valid_config(&fresh_key(), &fresh_key()),
        );
        assert_eq!(import(&dir, &second).unwrap(), "Home (2)");
        let third = write_named(
            "third",
            "home.conf",
            &valid_config(&fresh_key(), &fresh_key()),
        );
        assert_eq!(import(&dir, &third).unwrap(), "home (3)");
        assert_eq!(
            entries(&dir),
            ["Home (2).conf", "home (3).conf", "home.conf"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_refuses_a_broken_file() {
        let dir = temp_dir("broken");
        let _ = fs::remove_dir_all(&dir);
        let source = write_named(
            "broken",
            "broken.conf",
            "not a wireguard config SECRET-MARKER",
        );
        let err = import(&dir, &source).unwrap_err();
        assert!(!err.contains("SECRET-MARKER"), "{err}");
        assert!(!dir.exists() || entries(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_refuses_files_over_64_kib() {
        let dir = temp_dir("large");
        let _ = fs::remove_dir_all(&dir);
        let mut text = valid_config(&fresh_key(), &fresh_key());
        while text.len() <= 64 * 1024 {
            text.push_str("# padding line to grow the file\n");
        }
        let source = write_named("large", "large.conf", &text);
        assert!(import(&dir, &source).is_err());
        assert!(!dir.exists() || entries(&dir).is_empty());
    }

    #[test]
    fn import_skips_a_taken_file_name() {
        let dir = temp_dir("taken");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("home.conf")).unwrap();
        let source = write_named(
            "taken",
            "home.conf",
            &valid_config(&fresh_key(), &fresh_key()),
        );
        assert_eq!(import(&dir, &source).unwrap(), "home (2)");
        assert!(dir.join("home.conf").is_dir());
        assert_eq!(entries(&dir), ["home (2).conf", "home.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_refuses_when_the_config_folder_cant_be_read() {
        let dir = temp_dir("folder-file");
        let _ = fs::remove_dir_all(&dir);
        fs::write(&dir, "not a folder").unwrap();
        let source = write_named(
            "folder-file",
            "home.conf",
            &valid_config(&fresh_key(), &fresh_key()),
        );
        assert!(import(&dir, &source).is_err());
        let _ = fs::remove_file(&dir);
    }

    #[test]
    fn a_failed_import_leaves_no_temporary_file() {
        let dir = temp_dir("temp-cleanup");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("home.conf"), "a").unwrap();
        let source = write_named("temp-cleanup", "bad.conf", "not a config");
        assert!(import(&dir, &source).is_err());
        assert_eq!(entries(&dir), ["home.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_deletes_only_that_config() {
        let dir = temp_dir("remove");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("home.conf"), "a").unwrap();
        fs::write(dir.join("other.conf"), "b").unwrap();
        remove(&dir, "home").unwrap();
        assert_eq!(entries(&dir), ["other.conf"]);
        assert!(remove(&dir, "home").is_err());
        assert!(remove(&dir, "OTHER").is_err());
        assert!(remove(&dir, "../other").is_err());
        assert_eq!(entries(&dir), ["other.conf"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
