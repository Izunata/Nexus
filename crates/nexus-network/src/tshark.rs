use crate::diagnostics::run_cli_with_timeout;
use crate::NetworkError;
use chrono::Utc;
use nexus_process::JobHandle;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;
use tracing::{info, warn};
use uuid::Uuid;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

const MAX_BUFFERED_CAPTURE_LINES: usize = 500;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TSharkInterface {
    pub index: String,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TSharkStatus {
    pub available: bool,
    pub executable_path: Option<String>,
    pub version: Option<String>,
    pub npcap_installed: bool,
    pub npcap_service_state: Option<String>,
    pub interfaces: Vec<TSharkInterface>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcapPacketRow {
    pub frame_number: u32,
    pub time_rel: String,
    pub source: String,
    pub destination: String,
    pub protocol: String,
    pub length: u32,
    pub info: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcapInspectionResult {
    pub file_path: String,
    pub total_displayed: usize,
    pub packets: Vec<PcapPacketRow>,
    pub protocol_hierarchy: String,
    pub raw_stderr: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureSessionInfo {
    pub capture_id: String,
    pub interface_name: String,
    pub capture_filter: Option<String>,
    pub output_path: String,
    pub started_at: String,
    pub state: String,
    pub packet_count: usize,
    pub duration_secs: u64,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CapturePollResponse {
    pub info: CaptureSessionInfo,
    pub recent_lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureFileEntry {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub modified_at: String,
}

pub fn find_tshark_path() -> Option<PathBuf> {
    let fixed_candidates = [
        PathBuf::from(r"C:\Program Files\Wireshark\tshark.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
    ];
    for candidate in &fixed_candidates {
        if candidate.is_file() {
            return Some(candidate.clone());
        }
    }

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let exe = dir.join("tshark.exe");
            if exe.is_file() {
                return Some(exe);
            }
        }
    }

    None
}

fn check_npcap_status() -> (bool, Option<String>) {
    let dll_exists = Path::new(r"C:\Windows\System32\Npcap\wpcap.dll").is_file()
        || Path::new(r"C:\Windows\SysWOW64\Npcap\wpcap.dll").is_file();

    let mut service_state = None;
    if let Ok((_, _, stdout, _, ok)) =
        run_cli_with_timeout("sc.exe", &["query".to_string(), "npcap".to_string()], 5)
    {
        if ok {
            for line in stdout.lines() {
                let upper = line.trim().to_ascii_uppercase();
                if upper.starts_with("STATE") {
                    if upper.contains("RUNNING") {
                        service_state = Some("RUNNING".to_string());
                    } else if upper.contains("STOPPED") {
                        service_state = Some("STOPPED".to_string());
                    } else {
                        service_state = Some(line.trim().to_string());
                    }
                    break;
                }
            }
        }
    }

    (dll_exists || service_state.is_some(), service_state)
}

pub fn parse_tshark_interfaces(raw: &str) -> Vec<TSharkInterface> {
    let mut interfaces = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((idx_part, rest)) = trimmed.split_once(". ") else {
            continue;
        };
        if idx_part.trim().parse::<u32>().is_err() {
            continue;
        }
        let rest_trimmed = rest.trim();
        let (name, description) = if let Some(paren_start) = rest_trimmed.rfind(" (") {
            if rest_trimmed.ends_with(')') {
                let n = rest_trimmed[..paren_start].trim();
                let d = &rest_trimmed[paren_start + 2..rest_trimmed.len() - 1];
                (n.to_string(), d.trim().to_string())
            } else {
                (rest_trimmed.to_string(), rest_trimmed.to_string())
            }
        } else {
            (rest_trimmed.to_string(), rest_trimmed.to_string())
        };

        if !name.is_empty() {
            interfaces.push(TSharkInterface {
                index: idx_part.trim().to_string(),
                name,
                description,
            });
        }
    }
    interfaces
}

pub fn detect_tshark_status() -> TSharkStatus {
    let tshark_path = find_tshark_path();
    let (npcap_installed, npcap_service_state) = check_npcap_status();

    let Some(exe) = tshark_path else {
        return TSharkStatus {
            available: false,
            executable_path: None,
            version: None,
            npcap_installed,
            npcap_service_state,
            interfaces: Vec::new(),
            note: Some(
                "TShark / Wireshark tidak ditemukan di sistem. Instal Wireshark + Npcap secara manual jika ingin menganalisis PCAP atau live capture.".to_string(),
            ),
        };
    };

    let exe_str = exe.to_string_lossy().to_string();

    let version = run_cli_with_timeout(&exe_str, &["-v".to_string()], 6)
        .ok()
        .and_then(|(_, _, stdout, _, _)| stdout.lines().next().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty());

    let interfaces = run_cli_with_timeout(&exe_str, &["-D".to_string()], 8)
        .ok()
        .map(|(_, _, stdout, _, _)| parse_tshark_interfaces(&stdout))
        .unwrap_or_default();

    let note = if !npcap_installed {
        Some("TShark ditemukan, tetapi driver Npcap tidak terdeteksi. Live capture memerlukan Npcap; pembacaan file .pcap/.pcapng tetap tersedia.".to_string())
    } else if interfaces.is_empty() {
        Some("TShark terdeteksi, tetapi belum ada interface capture yang terbaca (periksa layanan Npcap / hak akses capture lokal).".to_string())
    } else {
        None
    };

    TSharkStatus {
        available: true,
        executable_path: Some(exe_str),
        version,
        npcap_installed,
        npcap_service_state,
        interfaces,
        note,
    }
}

pub fn validate_tshark_filter(raw: Option<&str>) -> Result<Option<String>, NetworkError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 512 {
        return Err(NetworkError::InvalidFilter(
            "Filter terlalu panjang (maks 512 karakter).".to_string(),
        ));
    }
    if trimmed.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(NetworkError::InvalidFilter(
            "Filter tidak boleh mengandung karakter kontrol atau baris baru.".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn inspect_pcap(
    file_path: &Path,
    display_filter: Option<&str>,
    max_packets: usize,
) -> Result<PcapInspectionResult, NetworkError> {
    let tshark = find_tshark_path().ok_or_else(|| {
        NetworkError::TSharkUnavailable(
            "tshark.exe tidak ditemukan. Instal Wireshark untuk memeriksa file PCAP.".to_string(),
        )
    })?;

    if !file_path.is_file() {
        return Err(NetworkError::InvalidTarget(format!(
            "File PCAP tidak ditemukan: {}",
            file_path.display()
        )));
    }
    let ext_ok = file_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| matches!(e.to_ascii_lowercase().as_str(), "pcap" | "pcapng" | "cap"))
        .unwrap_or(false);
    if !ext_ok {
        return Err(NetworkError::InvalidFilter(
            "Ekstensi file harus .pcap, .pcapng, atau .cap.".to_string(),
        ));
    }

    let filter = validate_tshark_filter(display_filter)?;
    let limit = max_packets.clamp(1, 2000);
    let file_str = file_path.to_string_lossy().to_string();
    let tshark_str = tshark.to_string_lossy().to_string();

    let mut args = vec![
        "-r".to_string(),
        file_str.clone(),
        "-n".to_string(),
        "-c".to_string(),
        limit.to_string(),
    ];
    if let Some(ref flt) = filter {
        args.push("-Y".to_string());
        args.push(flt.clone());
    }
    args.extend([
        "-T".to_string(),
        "fields".to_string(),
        "-E".to_string(),
        "separator=\t".to_string(),
        "-e".to_string(),
        "_ws.col.number".to_string(),
        "-e".to_string(),
        "_ws.col.cls_time".to_string(),
        "-e".to_string(),
        "_ws.col.def_src".to_string(),
        "-e".to_string(),
        "_ws.col.def_dst".to_string(),
        "-e".to_string(),
        "_ws.col.protocol".to_string(),
        "-e".to_string(),
        "_ws.col.packet_length".to_string(),
        "-e".to_string(),
        "_ws.col.info".to_string(),
    ]);

    let (exit_code, _, stdout, stderr, success) = run_cli_with_timeout(&tshark_str, &args, 30)?;
    if !success && stdout.trim().is_empty() && !stderr.trim().is_empty() {
        return Err(NetworkError::CommandFailed(
            format!("tshark (exit {:?})", exit_code),
            stderr.trim().to_string(),
        ));
    }

    let mut packets = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.splitn(7, '\t').collect();
        if cols.len() < 7 {
            continue;
        }
        packets.push(PcapPacketRow {
            frame_number: cols[0].trim().parse::<u32>().unwrap_or(0),
            time_rel: cols[1].trim().to_string(),
            source: cols[2].trim().to_string(),
            destination: cols[3].trim().to_string(),
            protocol: cols[4].trim().to_string(),
            length: cols[5].trim().parse::<u32>().unwrap_or(0),
            info: cols[6].trim().to_string(),
        });
    }

    let mut phs_args = vec!["-r".to_string(), file_str.clone(), "-n".to_string()];
    if let Some(ref flt) = filter {
        phs_args.push("-Y".to_string());
        phs_args.push(flt.clone());
    }
    phs_args.extend(["-q".to_string(), "-z".to_string(), "io,phs".to_string()]);
    let protocol_hierarchy = run_cli_with_timeout(&tshark_str, &phs_args, 20)
        .map(|(_, _, out, _, _)| out.trim().to_string())
        .unwrap_or_default();

    Ok(PcapInspectionResult {
        file_path: file_str,
        total_displayed: packets.len(),
        packets,
        protocol_hierarchy,
        raw_stderr: stderr.trim().to_string(),
    })
}

struct CaptureEntry {
    info: CaptureSessionInfo,
    recent_lines: VecDeque<String>,
    stop_requested: Arc<AtomicBool>,
    #[cfg(target_os = "windows")]
    job: Option<Arc<JobHandle>>,
}

#[derive(Default)]
pub struct CaptureSupervisor {
    captures: Arc<Mutex<HashMap<String, CaptureEntry>>>,
}

impl CaptureSupervisor {
    pub fn new() -> Self {
        Self {
            captures: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn start_capture(
        &self,
        captures_dir: &Path,
        interface_input: &str,
        capture_filter: Option<&str>,
        duration_secs: u32,
    ) -> Result<CaptureSessionInfo, NetworkError> {
        let iface_trimmed = interface_input.trim();
        if iface_trimmed.is_empty()
            || iface_trimmed
                .chars()
                .any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            return Err(NetworkError::InvalidTarget(
                "Nama atau indeks interface capture wajib dipilih.".to_string(),
            ));
        }

        let status = detect_tshark_status();
        let tshark_exe = status.executable_path.ok_or_else(|| {
            NetworkError::TSharkUnavailable(
                "TShark tidak tersedia untuk memulai live capture.".to_string(),
            )
        })?;
        let matched_iface = status
            .interfaces
            .iter()
            .find(|i| i.name == iface_trimmed || i.index == iface_trimmed)
            .ok_or_else(|| {
                NetworkError::InvalidTarget(format!(
                    "Interface capture '{iface_trimmed}' tidak ditemukan dalam daftar `tshark -D`."
                ))
            })?
            .clone();

        let filter = validate_tshark_filter(capture_filter)?;
        let clamped_secs = u64::from(duration_secs.clamp(5, 300));

        // Ensure only one active capture runs at a time to protect system resources.
        {
            let guard = self.captures.lock().expect("capture lock poisoned");
            if let Some(existing) = guard.values().find(|c| c.info.state == "running") {
                return Err(NetworkError::CommandFailed(
                    "tshark".to_string(),
                    format!(
                        "Capture lain sedang berjalan (ID: {}). Hentikan terlebih dahulu.",
                        existing.info.capture_id
                    ),
                ));
            }
        }

        fs::create_dir_all(captures_dir)?;
        let capture_id = Uuid::new_v4().to_string();
        let stamp = Utc::now().format("%Y%m%d-%H%M%S");
        let output_path =
            captures_dir.join(format!("nexus-cap-{stamp}-{}.pcapng", &capture_id[..8]));
        let output_str = output_path.to_string_lossy().to_string();

        let mut args = vec![
            "-i".to_string(),
            matched_iface.name.clone(),
            "-l".to_string(),
            "-n".to_string(),
            "-P".to_string(),
            "-a".to_string(),
            format!("duration:{clamped_secs}"),
            "-w".to_string(),
            output_str.clone(),
        ];
        if let Some(ref bpf) = filter {
            args.push("-f".to_string());
            args.push(bpf.clone());
        }

        let mut cmd = Command::new(&tshark_exe);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(target_os = "windows")]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| NetworkError::CommandFailed("tshark".to_string(), e.to_string()))?;

        #[cfg(target_os = "windows")]
        let job_arc = {
            let job = JobHandle::create_kill_on_close();
            if let Some(ref j) = job {
                if !j.assign_child(&child) {
                    warn!(capture_id = %capture_id, "Failed to assign tshark capture process to Job Object");
                }
            }
            job.map(Arc::new)
        };

        let info_record = CaptureSessionInfo {
            capture_id: capture_id.clone(),
            interface_name: format!("{} ({})", matched_iface.description, matched_iface.index),
            capture_filter: filter,
            output_path: output_str,
            started_at: Utc::now().to_rfc3339(),
            state: "running".to_string(),
            packet_count: 0,
            duration_secs: clamped_secs,
            error_message: None,
        };

        let stop_requested = Arc::new(AtomicBool::new(false));
        {
            let mut guard = self.captures.lock().expect("capture lock poisoned");
            guard.insert(
                capture_id.clone(),
                CaptureEntry {
                    info: info_record.clone(),
                    recent_lines: VecDeque::with_capacity(MAX_BUFFERED_CAPTURE_LINES),
                    stop_requested: Arc::clone(&stop_requested),
                    #[cfg(target_os = "windows")]
                    job: job_arc,
                },
            );
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let cap_map_out = Arc::clone(&self.captures);
        let cid_out = capture_id.clone();
        let out_thread = thread::spawn(move || {
            if let Some(pipe) = stdout_pipe {
                let reader = BufReader::new(pipe);
                for line in reader.lines().map_while(Result::ok) {
                    let clean = line.trim_end().to_string();
                    if clean.is_empty() {
                        continue;
                    }
                    if let Ok(mut guard) = cap_map_out.lock() {
                        if let Some(entry) = guard.get_mut(&cid_out) {
                            entry.info.packet_count += 1;
                            if entry.recent_lines.len() >= MAX_BUFFERED_CAPTURE_LINES {
                                entry.recent_lines.pop_front();
                            }
                            entry.recent_lines.push_back(clean);
                        }
                    }
                }
            }
        });

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_buf_writer = Arc::clone(&stderr_buf);
        let err_thread = thread::spawn(move || {
            if let Some(pipe) = stderr_pipe {
                let reader = BufReader::new(pipe);
                for line in reader.lines().map_while(Result::ok) {
                    if let Ok(mut buf) = stderr_buf_writer.lock() {
                        if buf.len() < 4096 {
                            if !buf.is_empty() {
                                buf.push('\n');
                            }
                            buf.push_str(line.trim_end());
                        }
                    }
                }
            }
        });

        let cap_map_wait = Arc::clone(&self.captures);
        let cid_wait = capture_id.clone();
        let started_clock = Instant::now();
        thread::Builder::new()
            .name(format!("nexus-tshark-{}", &capture_id[..8]))
            .spawn(move || {
                let status = child.wait();
                let _ = out_thread.join();
                let _ = err_thread.join();

                let manual_stop = stop_requested.load(Ordering::SeqCst);
                let final_state = if manual_stop {
                    "stopped".to_string()
                } else if status.as_ref().map(|s| s.success()).unwrap_or(false) {
                    "completed".to_string()
                } else {
                    "failed".to_string()
                };

                let err_msg = if final_state == "failed" {
                    stderr_buf
                        .lock()
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                } else {
                    None
                };

                if let Ok(mut guard) = cap_map_wait.lock() {
                    if let Some(entry) = guard.get_mut(&cid_wait) {
                        entry.info.state = final_state.clone();
                        entry.info.duration_secs = started_clock.elapsed().as_secs();
                        entry.info.error_message = err_msg;
                        #[cfg(target_os = "windows")]
                        {
                            entry.job = None;
                        }
                    }
                }
                info!(capture_id = %cid_wait, state = %final_state, "TShark capture finished");
            })?;

        Ok(info_record)
    }

    pub fn poll_capture(&self, capture_id: &str) -> Result<CapturePollResponse, NetworkError> {
        let guard = self.captures.lock().expect("capture lock poisoned");
        let entry = guard
            .get(capture_id)
            .ok_or_else(|| NetworkError::CaptureNotFound(capture_id.to_string()))?;

        Ok(CapturePollResponse {
            info: entry.info.clone(),
            recent_lines: entry.recent_lines.iter().cloned().collect(),
        })
    }

    pub fn stop_capture(&self, capture_id: &str) -> Result<CaptureSessionInfo, NetworkError> {
        let mut guard = self.captures.lock().expect("capture lock poisoned");
        let entry = guard
            .get_mut(capture_id)
            .ok_or_else(|| NetworkError::CaptureNotFound(capture_id.to_string()))?;

        entry.stop_requested.store(true, Ordering::SeqCst);
        #[cfg(target_os = "windows")]
        if let Some(ref job) = entry.job {
            job.terminate();
        }
        if entry.info.state == "running" {
            entry.info.state = "stopped".to_string();
        }
        Ok(entry.info.clone())
    }

    pub fn stop_all(&self) {
        if let Ok(mut guard) = self.captures.lock() {
            for entry in guard.values_mut() {
                entry.stop_requested.store(true, Ordering::SeqCst);
                #[cfg(target_os = "windows")]
                if let Some(ref job) = entry.job {
                    job.terminate();
                }
                if entry.info.state == "running" {
                    entry.info.state = "stopped".to_string();
                }
            }
        }
    }
}

impl Drop for CaptureSupervisor {
    fn drop(&mut self) {
        self.stop_all();
    }
}

pub fn list_capture_files(captures_dir: &Path) -> Vec<CaptureFileEntry> {
    let Ok(rd) = fs::read_dir(captures_dir) else {
        return Vec::new();
    };
    let mut items: Vec<(std::time::SystemTime, CaptureFileEntry)> = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext_ok = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| matches!(e.to_ascii_lowercase().as_str(), "pcap" | "pcapng" | "cap"))
            .unwrap_or(false);
        if !ext_ok {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        let modified_at = chrono::DateTime::<Utc>::from(modified).to_rfc3339();
        items.push((
            modified,
            CaptureFileEntry {
                name: entry.file_name().to_string_lossy().to_string(),
                path: path.to_string_lossy().to_string(),
                size_bytes: meta.len(),
                modified_at,
            },
        ));
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.0));
    items.into_iter().map(|(_, item)| item).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tshark_interface_lines_and_validates_filters() {
        let sample = "1. \\Device\\NPF_{AAA-111} (Wi-Fi)\n2. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)\n";
        let ifaces = parse_tshark_interfaces(sample);
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].index, "1");
        assert_eq!(ifaces[0].name, "\\Device\\NPF_{AAA-111}");
        assert_eq!(ifaces[0].description, "Wi-Fi");
        assert_eq!(
            ifaces[1].description,
            "Adapter for loopback traffic capture"
        );

        assert_eq!(
            validate_tshark_filter(Some("  dns || tcp.port == 443 ")).unwrap(),
            Some("dns || tcp.port == 443".to_string())
        );
        assert_eq!(validate_tshark_filter(Some("   ")).unwrap(), None);
        assert!(validate_tshark_filter(Some("tcp\nwhoami")).is_err());
    }

    #[test]
    fn inspects_valid_pcap_when_tshark_installed() {
        if find_tshark_path().is_none() {
            return;
        }
        let dir = env::temp_dir().join(format!("nexus-pcap-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let pcap_path = dir.join("sample.pcap");

        // Build a minimal valid libpcap (little-endian) file containing one Ethernet+IPv4+UDP packet.
        let mut frame = Vec::new();
        // Ethernet header (14 bytes): dst MAC, src MAC, EtherType 0x0800
        frame.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame.extend_from_slice(&[0x08, 0x00]);
        // IPv4 header (20 bytes): total length = 28 (0x001c), proto = 17 (UDP), 127.0.0.1 -> 127.0.0.1
        frame.extend_from_slice(&[
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x7c, 0xcd, 127, 0, 0, 1,
            127, 0, 0, 1,
        ]);
        // UDP header (8 bytes): src port 5353, dst port 5353, length 8, csum 0
        frame.extend_from_slice(&[0x14, 0xe9, 0x14, 0xe9, 0x00, 0x08, 0x00, 0x00]);

        let mut pcap = Vec::new();
        // Global header (24 bytes): magic 0xa1b2c3d4 LE, v2.4, snaplen 65535, linktype Ethernet (1)
        pcap.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&1u32.to_le_bytes());
        // Packet header (16 bytes)
        pcap.extend_from_slice(&1700000000u32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        pcap.extend_from_slice(&frame);

        fs::write(&pcap_path, pcap).unwrap();

        let res = inspect_pcap(&pcap_path, Some("udp"), 100).expect("inspect sample pcap");
        assert_eq!(res.total_displayed, 1);
        assert_eq!(res.packets[0].source, "127.0.0.1");
        assert_eq!(res.packets[0].destination, "127.0.0.1");
        assert!(!res.protocol_hierarchy.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
