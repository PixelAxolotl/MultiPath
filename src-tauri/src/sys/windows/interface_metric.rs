use std::io;
use std::mem::MaybeUninit;

use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetIpInterfaceEntry, InitializeIpInterfaceEntry, SetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

pub const IDLE_METRIC: u32 = 9000;

pub struct InterfaceMetric {
    if_index: u32,
}

unsafe fn set_one(if_index: u32, v6: bool, metric: u32) -> u32 {
    // Windows leaves invalid bools in these rows after Initialize; keep it in
    // MaybeUninit and never store it as a value.
    let mut row = MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
    let ptr = row.as_mut_ptr();
    InitializeIpInterfaceEntry(ptr);
    (*ptr).Family = if v6 { AF_INET6 } else { AF_INET };
    (*ptr).InterfaceIndex = if_index;
    let code = GetIpInterfaceEntry(ptr);
    if code != NO_ERROR {
        return code;
    }
    (*ptr).UseAutomaticMetric = false;
    (*ptr).Metric = metric;
    if !v6 {
        (*ptr).SitePrefixLength = 0;
    }
    SetIpInterfaceEntry(ptr)
}

fn apply(if_index: u32, v6: bool, metric: u32) -> io::Result<()> {
    let code = unsafe { set_one(if_index, v6, metric) };
    if code == NO_ERROR || (v6 && code == ERROR_NOT_FOUND) {
        return Ok(());
    }
    let family = if v6 { "IPv6" } else { "IPv4" };
    Err(io::Error::other(format!(
        "setting {family} metric on interface {if_index} failed: {}",
        io::Error::from_raw_os_error(code as i32)
    )))
}

impl InterfaceMetric {
    pub fn set(if_index: u32, metric: u32) -> io::Result<InterfaceMetric> {
        apply(if_index, false, metric)?;
        if let Err(err) = apply(if_index, true, metric) {
            if let Err(undo) = apply(if_index, false, IDLE_METRIC) {
                log::warn!("undoing interface {if_index} metric failed: {undo}");
            }
            return Err(err);
        }
        Ok(InterfaceMetric { if_index })
    }
}

impl Drop for InterfaceMetric {
    fn drop(&mut self) {
        for v6 in [false, true] {
            if let Err(err) = apply(self.if_index, v6, IDLE_METRIC) {
                log::warn!(
                    "restoring idle metric on interface {} failed: {err}",
                    self.if_index
                );
            }
        }
    }
}

#[cfg(test)]
fn read_one(if_index: u32, v6: bool) -> Option<u32> {
    unsafe {
        let mut row = MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
        let ptr = row.as_mut_ptr();
        InitializeIpInterfaceEntry(ptr);
        (*ptr).Family = if v6 { AF_INET6 } else { AF_INET };
        (*ptr).InterfaceIndex = if_index;
        if GetIpInterfaceEntry(ptr) != NO_ERROR {
            return None;
        }
        Some((*ptr).Metric)
    }
}

#[cfg(test)]
pub fn metrics(if_index: u32) -> (Option<u32>, Option<u32>) {
    (read_one(if_index, false), read_one(if_index, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_loopback_metric() {
        let lo = netdev::get_interfaces()
            .into_iter()
            .find(|i| i.is_loopback())
            .expect("a loopback interface");
        assert!(read_one(lo.index, false).is_some());
    }
}
