//! Keeps DNS lookups out of the real cards while VPN mode is on, the way
//! WireGuard for Windows does: a WFP filter blocks remote port 53 except on
//! MultiPath's own adapters and loopback. A dynamic session removes it if
//! this process dies.

use std::io;
use std::ptr;
use std::sync::{Mutex, PoisonError};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmSubLayerAdd0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0,
    FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    FWP_ACTION_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
    FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_TYPE, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_UINT8, FWP_VALUE0, FWP_VALUE0_0,
};
use windows_sys::Win32::Networking::WinSock::{IPPROTO_TCP, IPPROTO_UDP};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const SUBLAYER_KEY: GUID = GUID::from_u128(0x8f4a2c1d_7b3e_4d6a_9c2f_5e1b3a7d9c01);
const SUBLAYER_WEIGHT: u16 = 0x8000;
const BLOCK_WEIGHT: u8 = 1;
const PERMIT_WEIGHT: u8 = 2;
const DNS_PORT: u16 = 53;

/// Blocks remote DNS on every interface, except loopback and interfaces
/// passed to [`DnsGuard::permit`], until dropped.
pub struct DnsGuard {
    engine: HANDLE,
    /// A WFP session allows one transaction at a time, and the MultiPath
    /// adapter and the tunnels are permitted from different tasks.
    changing: Mutex<()>,
}

/// Filters that allow DNS through one interface; pass back to `revoke`.
pub struct DnsPermit {
    filters: Vec<u64>,
}

// The WFP engine handle may be used and closed from any thread.
unsafe impl Send for DnsGuard {}
unsafe impl Sync for DnsGuard {}

impl DnsGuard {
    pub fn block() -> io::Result<DnsGuard> {
        let mut engine: HANDLE = ptr::null_mut();
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        check(
            unsafe {
                FwpmEngineOpen0(
                    ptr::null(),
                    RPC_C_AUTHN_WINNT,
                    ptr::null(),
                    &session,
                    &mut engine,
                )
            },
            "opening the WFP engine",
        )?;
        let guard = DnsGuard {
            engine,
            changing: Mutex::new(()),
        };
        guard.install_blocks()?;
        Ok(guard)
    }

    /// Allows DNS to leave through the interface with index `if_index`.
    pub fn permit(&self, if_index: u32) -> io::Result<DnsPermit> {
        let mut net_luid = NET_LUID_LH::default();
        check(
            unsafe { ConvertInterfaceIndexToLuid(if_index, &mut net_luid) },
            &format!("converting interface {if_index} to a LUID"),
        )?;
        let mut luid = unsafe { net_luid.Value };
        let filters = self.transaction(|| {
            let mut filters = Vec::with_capacity(2);
            for (layer, family) in [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "IPv4"),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "IPv6"),
            ] {
                let mut conditions = dns_conditions();
                conditions.push(interface_condition(&mut luid));
                filters.push(self.add_filter(
                    layer,
                    PERMIT_WEIGHT,
                    FWP_ACTION_PERMIT,
                    &mut conditions,
                    &format!("adding the {family} DNS permit filter for interface {if_index}"),
                )?);
            }
            Ok(filters)
        })?;
        Ok(DnsPermit { filters })
    }

    /// Removes the filters a permit added.
    pub fn revoke(&self, permit: DnsPermit) {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        for id in permit.filters {
            let code = unsafe { FwpmFilterDeleteById0(self.engine, id) };
            if code != NO_ERROR {
                log::warn!(
                    "revoking DNS permit filter {id} failed: {}",
                    io::Error::from_raw_os_error(code as i32)
                );
            }
        }
    }

    fn transaction<T>(&self, work: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        transaction(self.engine, work)
    }

    fn install_blocks(&self) -> io::Result<()> {
        self.transaction(|| {
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER_KEY,
                displayData: display_data(),
                weight: SUBLAYER_WEIGHT,
                ..Default::default()
            };
            check(
                unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, ptr::null_mut()) },
                "adding the DNS block sublayer",
            )?;
            for (layer, family) in [
                (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "IPv4"),
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "IPv6"),
            ] {
                let mut blocked = dns_conditions();
                self.add_filter(
                    layer,
                    BLOCK_WEIGHT,
                    FWP_ACTION_BLOCK,
                    &mut blocked,
                    &format!("adding the {family} DNS block filter"),
                )?;
                let mut loopback = dns_conditions();
                loopback.push(loopback_condition());
                self.add_filter(
                    layer,
                    PERMIT_WEIGHT,
                    FWP_ACTION_PERMIT,
                    &mut loopback,
                    &format!("adding the {family} loopback DNS permit filter"),
                )?;
            }
            Ok(())
        })
    }

    fn add_filter(
        &self,
        layer: GUID,
        weight: u8,
        action: FWP_ACTION_TYPE,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        step: &str,
    ) -> io::Result<u64> {
        let filter = FWPM_FILTER0 {
            displayData: display_data(),
            layerKey: layer,
            subLayerKey: SUBLAYER_KEY,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut id = 0u64;
        check(
            unsafe { FwpmFilterAdd0(self.engine, &filter, ptr::null_mut(), &mut id) },
            step,
        )?;
        Ok(id)
    }
}

impl Drop for DnsGuard {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            let code = unsafe { FwpmEngineClose0(self.engine) };
            if code != NO_ERROR {
                log::warn!(
                    "closing the WFP engine failed: {}",
                    io::Error::from_raw_os_error(code as i32)
                );
            }
        }
    }
}

fn transaction<T>(engine: HANDLE, work: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    check(
        unsafe { FwpmTransactionBegin0(engine, 0) },
        "beginning the WFP transaction",
    )?;
    let value = match work() {
        Ok(value) => value,
        Err(err) => {
            unsafe { FwpmTransactionAbort0(engine) };
            return Err(err);
        }
    };
    if let Err(err) = check(
        unsafe { FwpmTransactionCommit0(engine) },
        "committing the WFP transaction",
    ) {
        unsafe { FwpmTransactionAbort0(engine) };
        return Err(err);
    }
    Ok(value)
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

/// WFP refuses sublayers and filters without a name.
fn display_data() -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: windows_sys::core::w!("MultiPath DNS guard").cast_mut(),
        description: ptr::null_mut(),
    }
}

fn dns_conditions() -> Vec<FWPM_FILTER_CONDITION0> {
    vec![
        value_condition(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_MATCH_EQUAL,
            FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: DNS_PORT },
            },
        ),
        protocol_condition(IPPROTO_UDP as u8),
        protocol_condition(IPPROTO_TCP as u8),
    ]
}

fn protocol_condition(protocol: u8) -> FWPM_FILTER_CONDITION0 {
    value_condition(
        FWPM_CONDITION_IP_PROTOCOL,
        FWP_MATCH_EQUAL,
        FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
        },
    )
}

fn loopback_condition() -> FWPM_FILTER_CONDITION0 {
    value_condition(
        FWPM_CONDITION_FLAGS,
        FWP_MATCH_FLAGS_ALL_SET,
        FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        },
    )
}

fn interface_condition(luid: &mut u64) -> FWPM_FILTER_CONDITION0 {
    value_condition(
        FWPM_CONDITION_IP_LOCAL_INTERFACE,
        FWP_MATCH_EQUAL,
        FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 {
                uint64: ptr::from_mut(luid),
            },
        },
    )
}

fn value_condition(
    field: GUID,
    match_type: FWP_MATCH_TYPE,
    value: FWP_CONDITION_VALUE0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: match_type,
        conditionValue: value,
    }
}

#[cfg(test)]
mod tests {
    use super::DnsGuard;
    use std::net::{SocketAddr, UdpSocket};

    /// Needs administrator rights and briefly changes this PC's firewall rules.
    #[test]
    #[ignore = "needs administrator rights"]
    fn blocks_dns_until_dropped() {
        let guard = DnsGuard::block().expect("needs administrator rights");
        let query: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ];
        let dest: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let blocked = UdpSocket::bind("0.0.0.0:0").unwrap().send_to(&query, dest);
        assert_eq!(
            blocked.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied,
            "DNS sent outside a permitted interface must be blocked"
        );
        drop(guard);
        let sent = UdpSocket::bind("0.0.0.0:0").unwrap().send_to(&query, dest);
        assert_eq!(
            sent.unwrap(),
            query.len(),
            "DNS works again once the guard is dropped"
        );
    }
}
