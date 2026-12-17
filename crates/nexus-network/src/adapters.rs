use crate::NetworkError;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkAdapter {
    pub name: String,
    pub description: String,
    pub adapter_guid: String,
    pub status: String,
    pub mac_address: Option<String>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub gateways: Vec<String>,
    pub dns_servers: Vec<String>,
    pub mtu: u32,
    pub if_type: u32,
    pub transmit_bps: u64,
    pub receive_bps: u64,
}

#[cfg(target_os = "windows")]
pub fn list_network_adapters() -> Result<Vec<NetworkAdapter>, NetworkError> {
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{
        IfOperStatusDormant, IfOperStatusDown, IfOperStatusLowerLayerDown, IfOperStatusNotPresent,
        IfOperStatusTesting, IfOperStatusUp,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
    };

    const AF_UNSPEC: u32 = 0;
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;

    let mut buf_bytes: u32 = 16 * 1024;
    let mut backing: Vec<u64> = Vec::new();

    let mut ok = false;
    for _ in 0..5 {
        let words = (buf_bytes as usize).div_ceil(8).max(1);
        backing.resize(words, 0);
        let mut req_len = (words * 8) as u32;
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC,
                flags,
                null(),
                backing.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut req_len,
            )
        };
        if ret == NO_ERROR {
            ok = true;
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW {
            buf_bytes = req_len.max(buf_bytes.saturating_mul(2));
            continue;
        }
        return Err(NetworkError::Win32(format!(
            "GetAdaptersAddresses gagal dengan kode {ret}"
        )));
    }

    if !ok {
        return Err(NetworkError::Win32(
            "GetAdaptersAddresses buffer terus melebihi batas".to_string(),
        ));
    }

    unsafe fn pwstr_to_string(ptr: windows_sys::core::PWSTR) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 2048 && *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        String::from_utf16_lossy(slice)
    }

    unsafe fn pstr_to_string(ptr: windows_sys::core::PSTR) -> String {
        if ptr.is_null() {
            return String::new();
        }
        CStr::from_ptr(ptr as *const i8)
            .to_string_lossy()
            .into_owned()
    }

    unsafe fn format_socket_addr(addr: &SOCKET_ADDRESS) -> Option<(bool, String)> {
        if addr.lpSockaddr.is_null() || addr.iSockaddrLength < 4 {
            return None;
        }
        let family = (*addr.lpSockaddr).sa_family;
        if family == AF_INET && addr.iSockaddrLength >= std::mem::size_of::<SOCKADDR_IN>() as i32 {
            let sin = &*(addr.lpSockaddr as *const SOCKADDR_IN);
            let b = sin.sin_addr.S_un.S_un_b;
            let ip = Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
            Some((true, ip.to_string()))
        } else if family == AF_INET6
            && addr.iSockaddrLength >= std::mem::size_of::<SOCKADDR_IN6>() as i32
        {
            let sin6 = &*(addr.lpSockaddr as *const SOCKADDR_IN6);
            let ip = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
            Some((false, ip.to_string()))
        } else {
            None
        }
    }

    let mut adapters = Vec::new();
    let mut current = backing.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;

    while !current.is_null() {
        let item = unsafe { &*current };
        let name = unsafe { pwstr_to_string(item.FriendlyName) };
        let description = unsafe { pwstr_to_string(item.Description) };
        let adapter_guid = unsafe { pstr_to_string(item.AdapterName) };

        let status = match item.OperStatus {
            x if x == IfOperStatusUp => "Up",
            x if x == IfOperStatusDown => "Down",
            x if x == IfOperStatusTesting => "Testing",
            x if x == IfOperStatusDormant => "Dormant",
            x if x == IfOperStatusNotPresent => "NotPresent",
            x if x == IfOperStatusLowerLayerDown => "LowerLayerDown",
            _ => "Unknown",
        }
        .to_string();

        let mac_len = (item.PhysicalAddressLength as usize).min(item.PhysicalAddress.len());
        let mac_address = if mac_len > 0 {
            Some(
                item.PhysicalAddress[..mac_len]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(":"),
            )
        } else {
            None
        };

        let mut ipv4_addresses = Vec::new();
        let mut ipv6_addresses = Vec::new();
        let mut uni_ptr = item.FirstUnicastAddress;
        while !uni_ptr.is_null() {
            let uni = unsafe { &*uni_ptr };
            if let Some((is_v4, ip_str)) = unsafe { format_socket_addr(&uni.Address) } {
                let cidr = format!("{ip_str}/{}", uni.OnLinkPrefixLength);
                if is_v4 {
                    ipv4_addresses.push(cidr);
                } else {
                    ipv6_addresses.push(cidr);
                }
            }
            uni_ptr = uni.Next;
        }

        let mut gateways = Vec::new();
        let mut gw_ptr = item.FirstGatewayAddress;
        while !gw_ptr.is_null() {
            let gw = unsafe { &*gw_ptr };
            if let Some((_, ip_str)) = unsafe { format_socket_addr(&gw.Address) } {
                if !gateways.contains(&ip_str) {
                    gateways.push(ip_str);
                }
            }
            gw_ptr = gw.Next;
        }

        let mut dns_servers = Vec::new();
        let mut dns_ptr = item.FirstDnsServerAddress;
        while !dns_ptr.is_null() {
            let dns = unsafe { &*dns_ptr };
            if let Some((_, ip_str)) = unsafe { format_socket_addr(&dns.Address) } {
                if !dns_servers.contains(&ip_str) {
                    dns_servers.push(ip_str);
                }
            }
            dns_ptr = dns.Next;
        }

        adapters.push(NetworkAdapter {
            name: if name.is_empty() {
                adapter_guid.clone()
            } else {
                name
            },
            description,
            adapter_guid,
            status,
            mac_address,
            ipv4_addresses,
            ipv6_addresses,
            gateways,
            dns_servers,
            mtu: item.Mtu,
            if_type: item.IfType,
            transmit_bps: item.TransmitLinkSpeed,
            receive_bps: item.ReceiveLinkSpeed,
        });

        current = item.Next;
    }

    adapters.sort_by(|a, b| {
        let a_up = a.status == "Up";
        let b_up = b.status == "Up";
        b_up.cmp(&a_up)
            .then_with(|| {
                let a_loop = a.if_type == 24;
                let b_loop = b.if_type == 24;
                a_loop.cmp(&b_loop)
            })
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Ok(adapters)
}

#[cfg(not(target_os = "windows"))]
pub fn list_network_adapters() -> Result<Vec<NetworkAdapter>, NetworkError> {
    Ok(Vec::new())
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    #[test]
    fn enumerates_local_network_adapters() {
        let adapters = list_network_adapters().expect("enumerate adapters");
        assert!(
            !adapters.is_empty(),
            "Windows host should report at least one interface (e.g. Loopback)"
        );
        assert!(adapters
            .iter()
            .any(|a| !a.ipv4_addresses.is_empty() || !a.ipv6_addresses.is_empty()));
    }
}
