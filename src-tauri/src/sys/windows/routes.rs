use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::{
    IpDadStatePreferred, AF_INET, AF_INET6, SOCKADDR_INET,
};

/// `MIB_IPPROTO_NETMGMT`: a route added by a management application.
const ROUTE_PROTOCOL_NETMGMT: i32 = 3;

fn sockaddr_inet(ip: IpAddr) -> SOCKADDR_INET {
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    sa
}

fn win32_result(code: u32, what: &str) -> io::Result<()> {
    // ERROR_OBJECT_ALREADY_EXISTS: the route or address is already in place.
    if code == NO_ERROR || code == 5010 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{what} failed: {}",
            io::Error::from_raw_os_error(code as i32)
        )))
    }
}

/// An on-link route through `if_index`. Kept so it can be deleted on stop.
pub struct Route {
    if_index: u32,
    prefix: IpAddr,
    prefix_len: u8,
}

impl Route {
    /// Stays `MaybeUninit`: Windows sets the `bool` fields to 255, and as a
    /// plain value that makes `Option<Route>` look like `None`.
    fn row(if_index: u32, prefix: IpAddr, prefix_len: u8) -> MaybeUninit<MIB_IPFORWARD_ROW2> {
        let mut row = MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
        let fields = row.as_mut_ptr();
        // An unspecified next hop of the same family means "on-link".
        let next_hop = match prefix {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        unsafe {
            InitializeIpForwardEntry(fields);
            (*fields).InterfaceIndex = if_index;
            (*fields).DestinationPrefix.Prefix = sockaddr_inet(prefix);
            (*fields).DestinationPrefix.PrefixLength = prefix_len;
            (*fields).NextHop = sockaddr_inet(next_hop);
            (*fields).Metric = 0;
            (*fields).Protocol = ROUTE_PROTOCOL_NETMGMT;
        }
        row
    }

    fn delete(if_index: u32, prefix: IpAddr, prefix_len: u8) -> u32 {
        unsafe { DeleteIpForwardEntry2(Self::row(if_index, prefix, prefix_len).as_ptr()) }
    }

    pub fn add(if_index: u32, prefix: IpAddr, prefix_len: u8) -> io::Result<Route> {
        let row = Self::row(if_index, prefix, prefix_len);
        win32_result(
            unsafe { CreateIpForwardEntry2(row.as_ptr()) },
            "adding a route",
        )?;
        Ok(Route {
            if_index,
            prefix,
            prefix_len,
        })
    }

    /// Deletes a route left behind by a run that didn't stop cleanly.
    /// Returns true if there was one.
    pub fn remove_stale(if_index: u32, prefix: IpAddr, prefix_len: u8) -> bool {
        Self::delete(if_index, prefix, prefix_len) == NO_ERROR
    }
}

#[cfg(test)]
impl Route {
    pub fn exists(if_index: u32, prefix: IpAddr, prefix_len: u8) -> bool {
        let mut row = Self::row(if_index, prefix, prefix_len);
        unsafe { GetIpForwardEntry2(row.as_mut_ptr()) == NO_ERROR }
    }
}

impl Drop for Route {
    fn drop(&mut self) {
        let code = Self::delete(self.if_index, self.prefix, self.prefix_len);
        // The adapter, and with it the route, may already be gone.
        if code != NO_ERROR && code != ERROR_NOT_FOUND {
            log::warn!(
                "removing a route failed: {}",
                io::Error::from_raw_os_error(code as i32)
            );
        }
    }
}

/// A configured unicast address, removed from the interface on drop.
pub struct Address {
    row: MIB_UNICASTIPADDRESS_ROW,
}

// The row only holds plain data.
unsafe impl Send for Address {}
unsafe impl Sync for Address {}

impl Address {
    pub fn add(
        if_index: u32,
        ip: IpAddr,
        prefix_len: u8,
        skip_as_source: bool,
    ) -> io::Result<Address> {
        let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceIndex = if_index;
        row.Address = sockaddr_inet(ip);
        row.OnLinkPrefixLength = prefix_len;
        row.SkipAsSource = skip_as_source;
        // Skip duplicate address detection; nothing else lives on this link.
        row.DadState = IpDadStatePreferred;
        win32_result(
            unsafe { CreateUnicastIpAddressEntry(&row) },
            "adding an address",
        )?;
        Ok(Address { row })
    }
}

impl Drop for Address {
    fn drop(&mut self) {
        let code = unsafe { DeleteUnicastIpAddressEntry(&self.row) };
        if code != NO_ERROR && code != ERROR_NOT_FOUND {
            log::warn!(
                "removing an address failed: {}",
                io::Error::from_raw_os_error(code as i32)
            );
        }
    }
}
