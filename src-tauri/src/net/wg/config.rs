//! Reads one WireGuard provider config file. The keys in it are secrets, so
//! errors name fields only and a parsed config must never be logged.

use base64::{engine::general_purpose::STANDARD, Engine};
use std::net::{Ipv4Addr, SocketAddrV4};

/// One WireGuard config file. Holds private keys, so it must never be Debug-formatted or logged.
pub struct WgConfig {
    pub private_key: [u8; 32],
    pub address: Ipv4Addr,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: SocketAddrV4,
    pub mtu: u16,
}

fn key32(value: &str, field: &str) -> Result<[u8; 32], String> {
    // Errors name the field only: a value here is key material and must never surface.
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| format!("invalid {field}"))?;
    decoded.try_into().map_err(|_| format!("invalid {field}"))
}

/// Parses one WireGuard config file; errors name fields, never values (they may be keys).
pub fn parse(text: &str) -> Result<WgConfig, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let (mut section, mut peers) = (String::new(), 0usize);
    let (mut private, mut address, mut mtu) = (None, None, None);
    let mut seen_address = false;
    let (mut public, mut preshared, mut endpoint) = (None, None, None);

    for raw in text.lines() {
        // Base64, addresses and endpoints contain neither marker, so either starts a comment.
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if section == "peer" {
                peers += 1;
            }
            continue;
        }
        // Split on the first '=' only: base64 values end in '=' and would be truncated otherwise.
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
        match (section.as_str(), key.as_str()) {
            ("interface", "privatekey") => private = Some(value.to_owned()),
            // Files may repeat Address (one line per family); keep the first IPv4
            // found over all of them, and never fail on an IPv6-only line.
            ("interface", "address") => {
                seen_address = true;
                if address.is_none() {
                    address = value.split(',').find_map(|part| {
                        part.trim()
                            .split('/')
                            .next()
                            .and_then(|ip| ip.trim().parse::<Ipv4Addr>().ok())
                    });
                }
            }
            ("interface", "mtu") => {
                let mtu_value: u16 = value.parse().map_err(|_| "invalid MTU".to_owned())?;
                if !(576..=1500).contains(&mtu_value) {
                    return Err("invalid MTU".to_owned());
                }
                mtu = Some(mtu_value);
            }
            ("peer", "publickey") => public = Some(value.to_owned()),
            ("peer", "presharedkey") => preshared = Some(key32(value, "PresharedKey")?),
            ("peer", "endpoint") => {
                endpoint = Some(
                    value
                        .parse::<SocketAddrV4>()
                        .map_err(|_| "invalid Endpoint".to_owned())?,
                )
            }
            _ => {}
        }
    }

    if peers != 1 {
        return Err("exactly one [Peer] section is required".to_owned());
    }
    let private = private
        .as_deref()
        .ok_or_else(|| "missing PrivateKey".to_owned())?;
    let public = public
        .as_deref()
        .ok_or_else(|| "missing PublicKey".to_owned())?;
    let address = match (address, seen_address) {
        (Some(address), _) => address,
        (None, true) => return Err("no IPv4 Address".to_owned()),
        (None, false) => return Err("missing Address".to_owned()),
    };
    Ok(WgConfig {
        private_key: key32(private, "PrivateKey")?,
        address,
        peer_public_key: key32(public, "PublicKey")?,
        preshared_key: preshared,
        endpoint: endpoint.ok_or_else(|| "missing Endpoint".to_owned())?,
        mtu: mtu.unwrap_or(1380),
    })
}

#[cfg(test)]
mod tests {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::parse;

    fn fresh_key() -> [u8; 32] {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = ((n >> ((i % 16) * 8)) ^ u128::from(i as u32 * 37 + 11)) as u8;
        }
        key
    }

    fn config(private: &str, public: &str, extra_interface: &str, extra_peer: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {private}\nAddress = 10.64.0.2/32,fc00::2/128\n{extra_interface}\n[Peer]\nPublicKey = {public}\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n{extra_peer}\n"
        )
    }

    #[test]
    fn reads_a_provider_file() {
        let private = STANDARD.encode(fresh_key());
        let public = STANDARD.encode(fresh_key());
        let cfg = parse(&config(&private, &public, "", "")).unwrap();
        assert_eq!(cfg.address, Ipv4Addr::new(10, 64, 0, 2));
        assert_eq!(
            cfg.endpoint,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 51820)
        );
        assert_eq!(cfg.mtu, 1380);
        assert_eq!(cfg.private_key.len(), 32);
        assert_eq!(cfg.peer_public_key.len(), 32);
        assert!(cfg.preshared_key.is_none());
    }

    #[test]
    fn rejects_a_file_without_a_peer() {
        let private = STANDARD.encode(fresh_key());
        let text = format!("[Interface]\nPrivateKey = {private}\nAddress = 10.64.0.2/32\n");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn errors_never_contain_the_key() {
        let short = STANDARD.encode([7u8; 31]);
        let public = STANDARD.encode(fresh_key());
        let err = parse(&config(&short, &public, "", ""))
            .err()
            .expect("must fail");
        assert!(!err.contains(&short), "error leaked key material: {err}");
    }

    #[test]
    fn rejects_two_peers_and_bad_mtu() {
        let private = STANDARD.encode(fresh_key());
        let public = STANDARD.encode(fresh_key());
        let two = format!(
            "{}\n[Peer]\nPublicKey = {public}\nEndpoint = 192.0.2.1:51820\n",
            config(&private, &public, "", "")
        );
        assert!(parse(&two).is_err());
        assert!(parse(&config(&private, &public, "MTU = 1501", "")).is_err());
        assert!(parse(&config(&private, &public, "MTU = 575", "")).is_err());
    }

    #[test]
    fn accepts_several_address_lines() {
        let private = STANDARD.encode(fresh_key());
        let public = STANDARD.encode(fresh_key());
        let with = |addresses: &str| {
            format!(
                "[Interface]\nPrivateKey = {private}\n{addresses}[Peer]\nPublicKey = {public}\nEndpoint = 192.0.2.1:51820\n"
            )
        };
        let v4_first = with("Address = 10.64.0.2/32\nAddress = fc00::2/128\n");
        assert_eq!(
            parse(&v4_first).unwrap().address,
            Ipv4Addr::new(10, 64, 0, 2)
        );
        let v6_first = with("Address = fc00::2/128\nAddress = 10.64.0.2/32\n");
        assert_eq!(
            parse(&v6_first).unwrap().address,
            Ipv4Addr::new(10, 64, 0, 2)
        );
        let v6_only = with("Address = fc00::2/128\n");
        assert_eq!(parse(&v6_only).err().expect("must fail"), "no IPv4 Address");
        assert_eq!(
            parse(&with("")).err().expect("must fail"),
            "missing Address"
        );
    }

    #[test]
    fn handles_case_comments_crlf_and_bom() {
        let private = STANDARD.encode(fresh_key());
        let public = STANDARD.encode(fresh_key());
        let text = format!(
            "\u{feff}[interface]\r\n# comment\r\nprivatekey = {private} ; inline\r\naddress = 10.64.0.2\r\n[PEER]\r\npublickey = {public}\r\nendpoint = 192.0.2.1:51820\r\n"
        );
        let cfg = parse(&text).unwrap();
        assert_eq!(cfg.address, Ipv4Addr::new(10, 64, 0, 2));
    }
}
