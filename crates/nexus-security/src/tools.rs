use crate::SecurityError;
use serde::Serialize;
use std::collections::HashMap;
use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityToolInfo {
    pub id: String,
    pub name: String,
    pub category: String,
    pub available: bool,
    pub path: Option<String>,
    pub custom_path: Option<String>,
    pub version: Option<String>,
    pub install_winget: String,
    pub install_scoop: String,
    pub privileges_note: String,
    pub status_note: String,
}

pub(crate) fn run_short_command(
    exe: &str,
    args: &[String],
    timeout_secs: u64,
) -> Result<(Option<i32>, String, String, bool), SecurityError> {
    let mut cmd = Command::new(exe);
    cmd.args(args)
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
        .map_err(|e| SecurityError::ExecutionFailed(exe.to_string(), e.to_string()))?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let t_out = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let t_err = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let start = Instant::now();
    let limit = Duration::from_secs(timeout_secs);
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if start.elapsed() >= limit {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(40));
    };

    let stdout = t_out.join().unwrap_or_default();
    let mut stderr = t_err.join().unwrap_or_default();
    if timed_out {
        stderr.push_str("\nMelewati batas waktu.");
    }

    Ok((
        status.and_then(|s| s.code()),
        stdout,
        stderr,
        status.map(|s| s.success()).unwrap_or(false) && !timed_out,
    ))
}

fn search_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        for n in names {
            let p = dir.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

pub fn validate_custom_tool_path(tool_id: &str, raw_path: &str) -> Result<String, SecurityError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let p = Path::new(trimmed);
    if !p.is_file() {
        return Err(SecurityError::InvalidInput(format!(
            "File biner tidak ditemukan di '{trimmed}'."
        )));
    }
    let stem = p
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let allowed = match tool_id {
        "nmap" => stem == "nmap",
        "zap" => matches!(stem.as_str(), "zap" | "zaproxy"),
        "mitmproxy" => matches!(stem.as_str(), "mitmdump" | "mitmproxy" | "mitmweb"),
        _ => {
            return Err(SecurityError::InvalidInput(format!(
                "Tool ID '{tool_id}' tidak mendukung kustomisasi path."
            )))
        }
    };
    if !allowed {
        return Err(SecurityError::InvalidInput(format!(
            "Nama executable '{stem}' tidak sesuai untuk integrasi '{tool_id}'."
        )));
    }
    Ok(trimmed.to_string())
}

fn first_version_line(exe: &Path, args: &[&str]) -> Option<String> {
    let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    run_short_command(&exe.to_string_lossy(), &arg_vec, 6)
        .ok()
        .and_then(|(_, out, err, _)| {
            let src = if out.trim().is_empty() { err } else { out };
            src.lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(ToString::to_string)
        })
}

pub fn resolve_tool_binary(
    tool_id: &str,
    custom_paths: &HashMap<String, String>,
) -> Option<PathBuf> {
    if let Some(custom) = custom_paths.get(tool_id).filter(|s| !s.trim().is_empty()) {
        let p = PathBuf::from(custom.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    match tool_id {
        "nmap" => [
            PathBuf::from(r"C:\Program Files (x86)\Nmap\nmap.exe"),
            PathBuf::from(r"C:\Program Files\Nmap\nmap.exe"),
        ]
        .into_iter()
        .find(|p| p.is_file())
        .or_else(|| search_in_path(&["nmap.exe"])),
        "zap" => [
            PathBuf::from(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"),
            PathBuf::from(r"C:\Program Files\OWASP\Zed Attack Proxy\zap.bat"),
            PathBuf::from(r"C:\Program Files (x86)\OWASP\Zed Attack Proxy\zap.bat"),
        ]
        .into_iter()
        .find(|p| p.is_file())
        .or_else(|| search_in_path(&["zap.bat", "zaproxy.exe"])),
        "mitmproxy" => search_in_path(&["mitmdump.exe", "mitmproxy.exe"]).or_else(|| {
            let home = env::var("USERPROFILE").unwrap_or_default();
            if home.is_empty() {
                None
            } else {
                [
                    PathBuf::from(&home).join(r"scoop\shims\mitmdump.exe"),
                    PathBuf::from(&home).join(r"scoop\apps\mitmproxy\current\mitmdump.exe"),
                ]
                .into_iter()
                .find(|p| p.is_file())
            }
        }),
        "curl" => {
            let sys = PathBuf::from(r"C:\Windows\System32\curl.exe");
            if sys.is_file() {
                Some(sys)
            } else {
                search_in_path(&["curl.exe"])
            }
        }
        "openssl" => [
            PathBuf::from(r"C:\Program Files\Git\usr\bin\openssl.exe"),
            PathBuf::from(r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe"),
        ]
        .into_iter()
        .find(|p| p.is_file())
        .or_else(|| search_in_path(&["openssl.exe"])),
        _ => None,
    }
}

pub fn detect_security_tools(custom_paths: &HashMap<String, String>) -> Vec<SecurityToolInfo> {
    struct Spec<'a> {
        id: &'a str,
        name: &'a str,
        category: &'a str,
        ver_args: &'a [&'a str],
        winget: &'a str,
        scoop: &'a str,
        priv_note: &'a str,
        missing_note: &'a str,
    }

    let specs = [
        Spec {
            id: "curl",
            name: "curl (Pemeriksaan HTTP Security Headers)",
            category: "Built-in Pasif",
            ver_args: &["--version"],
            winget: "Bawaan Windows 10/11",
            scoop: "-",
            priv_note: "Tanpa hak Administrator.",
            missing_note: "curl.exe tidak ditemukan di PATH atau System32.",
        },
        Spec {
            id: "openssl",
            name: "OpenSSL (Inspeksi Sertifikat TLS/SSL)",
            category: "Built-in Pasif",
            ver_args: &["version"],
            winget: "winget install Git.Git",
            scoop: "scoop install openssl",
            priv_note: "Tanpa hak Administrator (read-only TLS handshake).",
            missing_note: "openssl.exe tidak ditemukan. Pasang Git for Windows atau OpenSSL secara manual.",
        },
        Spec {
            id: "nmap",
            name: "Nmap (Authorized Service Inventory)",
            category: "Inventori Terotorisasi",
            ver_args: &["--version"],
            winget: "winget install Insecure.Nmap",
            scoop: "scoop install nmap",
            priv_note: "Scan TCP Connect (-sT) berjalan tanpa Admin; SYN/OS memerlukan Npcap & hak istimewa.",
            missing_note: "Nmap belum terpasang. Instal manual lewat WinGet/Scoop atau atur path nmap.exe di sini.",
        },
        Spec {
            id: "zap",
            name: "OWASP ZAP (Web Baseline Automation)",
            category: "Web Lab",
            ver_args: &["-version"],
            winget: "winget install OWASP.ZAP",
            scoop: "-",
            priv_note: "Memerlukan Java runtime yang disertakan installer ZAP; tanpa hak Admin saat runtime.",
            missing_note: "OWASP ZAP belum terdeteksi. Instal manual lewat WinGet atau arahkan path zap.bat.",
        },
        Spec {
            id: "mitmproxy",
            name: "mitmproxy / mitmdump (Local HTTP Proxy)",
            category: "Inspeksi HTTP Eksplisit",
            ver_args: &["--version"],
            winget: "winget install mitmproxy.mitmproxy",
            scoop: "scoop install mitmproxy",
            priv_note: "Mendengarkan pada 127.0.0.1 saja; sertifikat CA harus dipercaya manual bila menginspeksi HTTPS lab.",
            missing_note: "mitmproxy belum terdeteksi. Instal manual lewat WinGet/Scoop atau atur path mitmdump.exe.",
        },
    ];

    specs
        .into_iter()
        .map(|s| {
            let found = resolve_tool_binary(s.id, custom_paths);
            let custom_path = custom_paths.get(s.id).cloned().filter(|v| !v.is_empty());
            if let Some(exe) = found {
                let version = first_version_line(&exe, s.ver_args);
                SecurityToolInfo {
                    id: s.id.to_string(),
                    name: s.name.to_string(),
                    category: s.category.to_string(),
                    available: true,
                    path: Some(exe.to_string_lossy().to_string()),
                    custom_path,
                    version,
                    install_winget: s.winget.to_string(),
                    install_scoop: s.scoop.to_string(),
                    privileges_note: s.priv_note.to_string(),
                    status_note: "Tersedia dan siap digunakan sesuai Scope Gate.".to_string(),
                }
            } else {
                SecurityToolInfo {
                    id: s.id.to_string(),
                    name: s.name.to_string(),
                    category: s.category.to_string(),
                    available: false,
                    path: None,
                    custom_path,
                    version: None,
                    install_winget: s.winget.to_string(),
                    install_scoop: s.scoop.to_string(),
                    privileges_note: s.priv_note.to_string(),
                    status_note: s.missing_note.to_string(),
                }
            }
        })
        .collect()
}
