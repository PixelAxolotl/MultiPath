//! DNS servers on the MultiPath adapter. The guard clears both families when
//! dropped, so turning off leaves no resolver behind.

use std::io;
use std::net::IpAddr;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid, SetInterfaceDnsSettings,
    DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
    DNS_SETTING_NAMESERVER,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

pub struct AdapterDns {
    if_index: u32,
    interface: GUID,
}

impl AdapterDns {
    pub fn set(if_index: u32, servers: &[IpAddr]) -> io::Result<AdapterDns> {
        let interface = interface_guid(if_index)?;
        let v4: Vec<IpAddr> = servers.iter().copied().filter(IpAddr::is_ipv4).collect();
        let v6: Vec<IpAddr> = servers.iter().copied().filter(IpAddr::is_ipv6).collect();
        let result = (|| {
            set_family(interface, false, &v4, if_index)?;
            set_family(interface, true, &v6, if_index)
        })();
        if let Err(err) = result {
            clear_family(interface, false, if_index);
            clear_family(interface, true, if_index);
            return Err(err);
        }
        Ok(AdapterDns {
            if_index,
            interface,
        })
    }
}

impl Drop for AdapterDns {
    fn drop(&mut self) {
        clear_family(self.interface, false, self.if_index);
        clear_family(self.interface, true, self.if_index);
    }
}

fn interface_guid(if_index: u32) -> io::Result<GUID> {
    let mut luid = NET_LUID_LH::default();
    check(
        unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) },
        &format!("converting interface {if_index} to a LUID"),
    )?;
    let mut guid = GUID::default();
    check(
        unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) },
        &format!("converting interface {if_index} to a GUID"),
    )?;
    Ok(guid)
}

fn nameservers(servers: &[IpAddr], ipv6: bool) -> String {
    servers
        .iter()
        .filter(|ip| ip.is_ipv6() == ipv6)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn set_family(interface: GUID, ipv6: bool, servers: &[IpAddr], if_index: u32) -> io::Result<()> {
    let names = nameservers(servers, ipv6);
    let names = names
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let flags =
        u64::from(DNS_SETTING_NAMESERVER) | if ipv6 { u64::from(DNS_SETTING_IPV6) } else { 0 };
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: flags,
        NameServer: names.as_ptr() as _,
        ..Default::default()
    };
    let family = if ipv6 { "IPv6" } else { "IPv4" };
    check(
        unsafe { SetInterfaceDnsSettings(interface, &settings) },
        &format!("setting {family} DNS servers on interface {if_index}"),
    )
}

fn clear_family(interface: GUID, ipv6: bool, if_index: u32) {
    if let Err(err) = set_family(interface, ipv6, &[], if_index) {
        log::warn!("clearing DNS servers on interface {if_index} failed: {err}");
    }
}

fn check(code: u32, step: &str) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{step} failed: {}",
            io::Error::from_raw_os_error(code as i32)
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::nameservers;
    use std::net::IpAddr;

    #[test]
    fn keeps_each_family_in_order_and_clears_with_empty() {
        let servers: Vec<IpAddr> = [
            "2606:4700:4700::1111",
            "8.8.8.8",
            "1.1.1.1",
            "2001:4860:4860::8888",
        ]
        .into_iter()
        .map(|ip| ip.parse().unwrap())
        .collect();
        assert_eq!(nameservers(&servers, false), "8.8.8.8,1.1.1.1");
        assert_eq!(
            nameservers(&servers, true),
            "2606:4700:4700::1111,2001:4860:4860::8888"
        );
        assert_eq!(nameservers(&[], false), "");
        assert_eq!(nameservers(&[], true), "");
    }
}
