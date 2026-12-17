use crate::NetworkError;
use serde::Serialize;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkPortEntry {
    pub protocol: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: Option<String>,
    pub remote_port: Option<u16>,
    pub state: String,
    pub pid: u32,
    pub process_name: String,
}

#[cfg(target_os = "windows")]
struct HandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(target_os = "windows")]
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn snapshot_process_names() -> HashMap<u32, String> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut map = HashMap::new();
    map.insert(0, "System Idle Process".to_string());
    map.insert(4, "System".to_string());

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return map;
    }
    let _guard = HandleGuard(snap);

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } == 0 {
        return map;
    }

    loop {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        if !name.is_empty() {
            map.insert(entry.th32ProcessID, name);
        }

        if unsafe { Process32NextW(snap, &mut entry) } == 0 {
            break;
        }
    }

    map
}

fn port_from_be_dword(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

#[cfg(target_os = "windows")]
fn tcp_state_label(state: i32) -> &'static str {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSING,
        MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
        MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN,
        MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
    };

    match state {
        x if x == MIB_TCP_STATE_CLOSED => "CLOSED",
        x if x == MIB_TCP_STATE_LISTEN => "LISTEN",
        x if x == MIB_TCP_STATE_SYN_SENT => "SYN_SENT",
        x if x == MIB_TCP_STATE_SYN_RCVD => "SYN_RCVD",
        x if x == MIB_TCP_STATE_ESTAB => "ESTABLISHED",
        x if x == MIB_TCP_STATE_FIN_WAIT1 => "FIN_WAIT1",
        x if x == MIB_TCP_STATE_FIN_WAIT2 => "FIN_WAIT2",
        x if x == MIB_TCP_STATE_CLOSE_WAIT => "CLOSE_WAIT",
        x if x == MIB_TCP_STATE_CLOSING => "CLOSING",
        x if x == MIB_TCP_STATE_LAST_ACK => "LAST_ACK",
        x if x == MIB_TCP_STATE_TIME_WAIT => "TIME_WAIT",
        x if x == MIB_TCP_STATE_DELETE_TCB => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

#[cfg(target_os = "windows")]
fn fetch_extended_table<F>(mut caller: F) -> Result<Vec<u64>, NetworkError>
where
    F: FnMut(*mut core::ffi::c_void, *mut u32) -> u32,
{
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};

    let mut size: u32 = 8 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..5 {
        let words = (size as usize).div_ceil(8).max(1);
        buf.resize(words, 0);
        let mut req_size = (words * 8) as u32;
        let ret = caller(buf.as_mut_ptr() as *mut core::ffi::c_void, &mut req_size);
        if ret == NO_ERROR {
            return Ok(buf);
        }
        if ret == ERROR_INSUFFICIENT_BUFFER {
            size = req_size.max(size.saturating_mul(2));
            continue;
        }
        return Err(NetworkError::Win32(format!(
            "GetExtendedTcpTable/UdpTable gagal dengan kode {ret}"
        )));
    }
    Err(NetworkError::Win32(
        "Ukuran tabel IP Helper terus berubah melewati batas".to_string(),
    ))
}

#[cfg(target_os = "windows")]
fn resolve_proc_name(procs: &HashMap<u32, String>, pid: u32) -> String {
    procs
        .get(&pid)
        .cloned()
        .unwrap_or_else(|| format!("PID {pid}"))
}

#[cfg(target_os = "windows")]
pub fn list_network_ports() -> Result<Vec<NetworkPortEntry>, NetworkError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let procs = snapshot_process_names();
    let mut entries = Vec::new();

    // TCP IPv4
    let tcp4_buf = fetch_extended_table(|ptr, sz| unsafe {
        GetExtendedTcpTable(ptr, sz, 0, u32::from(AF_INET), TCP_TABLE_OWNER_PID_ALL, 0)
    })?;
    let tcp4_ptr = tcp4_buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
    let count = unsafe { (*tcp4_ptr).dwNumEntries as usize };
    let rows_base = unsafe { std::ptr::addr_of!((*tcp4_ptr).table) } as *const MIB_TCPROW_OWNER_PID;
    let offset_bytes = (rows_base as usize) - (tcp4_buf.as_ptr() as usize);
    let max_bytes = tcp4_buf.len() * 8;
    let safe_count = count.min(
        (max_bytes.saturating_sub(offset_bytes)) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>(),
    );
    for i in 0..safe_count {
        let row = unsafe { std::ptr::read_unaligned(rows_base.add(i)) };
        let state = tcp_state_label(row.dwState as i32).to_string();
        let remote_port = if state == "LISTEN" {
            None
        } else {
            Some(port_from_be_dword(row.dwRemotePort))
        };
        let remote_address = if state == "LISTEN" {
            None
        } else {
            Some(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string())
        };
        entries.push(NetworkPortEntry {
            protocol: "TCP".to_string(),
            local_address: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
            local_port: port_from_be_dword(row.dwLocalPort),
            remote_address,
            remote_port,
            state,
            pid: row.dwOwningPid,
            process_name: resolve_proc_name(&procs, row.dwOwningPid),
        });
    }

    // TCP IPv6
    let tcp6_buf = fetch_extended_table(|ptr, sz| unsafe {
        GetExtendedTcpTable(ptr, sz, 0, u32::from(AF_INET6), TCP_TABLE_OWNER_PID_ALL, 0)
    })?;
    let tcp6_ptr = tcp6_buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
    let count6 = unsafe { (*tcp6_ptr).dwNumEntries as usize };
    let rows6_base =
        unsafe { std::ptr::addr_of!((*tcp6_ptr).table) } as *const MIB_TCP6ROW_OWNER_PID;
    let offset6 = (rows6_base as usize) - (tcp6_buf.as_ptr() as usize);
    let max6 = tcp6_buf.len() * 8;
    let safe_count6 =
        count6.min((max6.saturating_sub(offset6)) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>());
    for i in 0..safe_count6 {
        let row = unsafe { std::ptr::read_unaligned(rows6_base.add(i)) };
        let state = tcp_state_label(row.dwState as i32).to_string();
        let remote_port = if state == "LISTEN" {
            None
        } else {
            Some(port_from_be_dword(row.dwRemotePort))
        };
        let remote_address = if state == "LISTEN" {
            None
        } else {
            Some(Ipv6Addr::from(row.ucRemoteAddr).to_string())
        };
        entries.push(NetworkPortEntry {
            protocol: "TCPv6".to_string(),
            local_address: Ipv6Addr::from(row.ucLocalAddr).to_string(),
            local_port: port_from_be_dword(row.dwLocalPort),
            remote_address,
            remote_port,
            state,
            pid: row.dwOwningPid,
            process_name: resolve_proc_name(&procs, row.dwOwningPid),
        });
    }

    // UDP IPv4
    let udp4_buf = fetch_extended_table(|ptr, sz| unsafe {
        GetExtendedUdpTable(ptr, sz, 0, u32::from(AF_INET), UDP_TABLE_OWNER_PID, 0)
    })?;
    let udp4_ptr = udp4_buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
    let ucount = unsafe { (*udp4_ptr).dwNumEntries as usize };
    let urows_base =
        unsafe { std::ptr::addr_of!((*udp4_ptr).table) } as *const MIB_UDPROW_OWNER_PID;
    let uoff = (urows_base as usize) - (udp4_buf.as_ptr() as usize);
    let umax = udp4_buf.len() * 8;
    let usafe =
        ucount.min((umax.saturating_sub(uoff)) / std::mem::size_of::<MIB_UDPROW_OWNER_PID>());
    for i in 0..usafe {
        let row = unsafe { std::ptr::read_unaligned(urows_base.add(i)) };
        entries.push(NetworkPortEntry {
            protocol: "UDP".to_string(),
            local_address: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
            local_port: port_from_be_dword(row.dwLocalPort),
            remote_address: None,
            remote_port: None,
            state: "STATELESS".to_string(),
            pid: row.dwOwningPid,
            process_name: resolve_proc_name(&procs, row.dwOwningPid),
        });
    }

    // UDP IPv6
    let udp6_buf = fetch_extended_table(|ptr, sz| unsafe {
        GetExtendedUdpTable(ptr, sz, 0, u32::from(AF_INET6), UDP_TABLE_OWNER_PID, 0)
    })?;
    let udp6_ptr = udp6_buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
    let ucount6 = unsafe { (*udp6_ptr).dwNumEntries as usize };
    let urows6_base =
        unsafe { std::ptr::addr_of!((*udp6_ptr).table) } as *const MIB_UDP6ROW_OWNER_PID;
    let uoff6 = (urows6_base as usize) - (udp6_buf.as_ptr() as usize);
    let umax6 = udp6_buf.len() * 8;
    let usafe6 =
        ucount6.min((umax6.saturating_sub(uoff6)) / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>());
    for i in 0..usafe6 {
        let row = unsafe { std::ptr::read_unaligned(urows6_base.add(i)) };
        entries.push(NetworkPortEntry {
            protocol: "UDPv6".to_string(),
            local_address: Ipv6Addr::from(row.ucLocalAddr).to_string(),
            local_port: port_from_be_dword(row.dwLocalPort),
            remote_address: None,
            remote_port: None,
            state: "STATELESS".to_string(),
            pid: row.dwOwningPid,
            process_name: resolve_proc_name(&procs, row.dwOwningPid),
        });
    }

    entries.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "LISTEN" => 0u8,
            "ESTABLISHED" => 1u8,
            "STATELESS" => 2u8,
            _ => 3u8,
        };
        rank(&a.state)
            .cmp(&rank(&b.state))
            .then_with(|| a.local_port.cmp(&b.local_port))
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    Ok(entries)
}

#[cfg(not(target_os = "windows"))]
pub fn list_network_ports() -> Result<Vec<NetworkPortEntry>, NetworkError> {
    Ok(Vec::new())
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn finds_bound_tcp_listener_with_pid_and_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let port = listener.local_addr().unwrap().port();
        let pid = std::process::id();

        let entries = list_network_ports().expect("list network ports");
        let found = entries.iter().find(|e| {
            e.protocol == "TCP"
                && e.local_address == "127.0.0.1"
                && e.local_port == port
                && e.pid == pid
                && e.state == "LISTEN"
        });
        assert!(
            found.is_some(),
            "Expected listening socket 127.0.0.1:{port} for PID {pid} in port table"
        );
        drop(listener);
    }
}
