use crate::NetworkError;
use serde::Serialize;
use std::io::Read;
use std::net::ToSocketAddrs;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticResult {
    pub tool: String,
    pub target: String,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsLookupResult {
    pub target: String,
    pub resolved_ips: Vec<String>,
    pub raw_output: String,
    pub duration_ms: u64,
    pub success: bool,
}

pub fn validate_target(raw: &str) -> Result<String, NetworkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(NetworkError::InvalidTarget(
            "Host atau IP wajib diisi (maks 253 karakter).".to_string(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(NetworkError::InvalidTarget(
            "Target tidak boleh diawali karakter '-'.".to_string(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return Err(NetworkError::InvalidTarget(
            "Target hanya boleh berisi huruf/angka ASCII, titik (.), tanda hubung (-), underscore (_), atau titik dua (:) untuk IPv6.".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn run_cli_with_timeout(
    program: &str,
    args: &[String],
    timeout_secs: u64,
) -> Result<(Option<i32>, u64, String, String, bool), NetworkError> {
    let started = Instant::now();
    let mut cmd = Command::new(program);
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
        .map_err(|e| NetworkError::CommandFailed(program.to_string(), e.to_string()))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Duration::from_secs(timeout_secs);
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if started.elapsed() >= deadline {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };

    let stdout = out_handle.join().unwrap_or_default();
    let mut stderr = err_handle.join().unwrap_or_default();
    if timed_out {
        if !stderr.is_empty() {
            stderr.push('\n');
        }
        stderr.push_str(&format!(
            "Perintah melewati batas waktu {timeout_secs} detik dan dihentikan."
        ));
    }

    let duration_ms = started.elapsed().as_millis() as u64;
    Ok((
        status.and_then(|s| s.code()),
        duration_ms,
        stdout,
        stderr,
        status.map(|s| s.success()).unwrap_or(false) && !timed_out,
    ))
}

pub fn run_ping(target: &str, count: u32) -> Result<DiagnosticResult, NetworkError> {
    let host = validate_target(target)?;
    let clamped_count = count.clamp(1, 8);
    let args = vec![
        "-n".to_string(),
        clamped_count.to_string(),
        "-w".to_string(),
        "2000".to_string(),
        host.clone(),
    ];

    let timeout = u64::from(clamped_count) * 3 + 4;
    let (exit_code, duration_ms, stdout, stderr, success) =
        run_cli_with_timeout("ping.exe", &args, timeout)?;

    Ok(DiagnosticResult {
        tool: "ping".to_string(),
        target: host,
        success,
        exit_code,
        duration_ms,
        stdout,
        stderr,
    })
}

pub fn run_dns_lookup(target: &str) -> Result<DnsLookupResult, NetworkError> {
    let host = validate_target(target)?;
    let started = Instant::now();

    let mut resolved_ips = Vec::new();
    if let Ok(addrs) = (host.as_str(), 0).to_socket_addrs() {
        for sock in addrs {
            let ip = sock.ip().to_string();
            if !resolved_ips.contains(&ip) {
                resolved_ips.push(ip);
            }
        }
    }

    let (exit_code, _, stdout, stderr, cli_ok) =
        run_cli_with_timeout("nslookup.exe", std::slice::from_ref(&host), 10)?;

    let duration_ms = started.elapsed().as_millis() as u64;
    let raw_output = if stderr.trim().is_empty() {
        stdout
    } else if stdout.trim().is_empty() {
        stderr
    } else {
        format!("{stdout}\n{stderr}")
    };

    let success = !resolved_ips.is_empty() || (cli_ok && exit_code == Some(0));

    Ok(DnsLookupResult {
        target: host,
        resolved_ips,
        raw_output,
        duration_ms,
        success,
    })
}

pub fn run_traceroute(target: &str, max_hops: u32) -> Result<DiagnosticResult, NetworkError> {
    let host = validate_target(target)?;
    let hops = max_hops.clamp(1, 30);
    let args = vec![
        "-d".to_string(),
        "-h".to_string(),
        hops.to_string(),
        "-w".to_string(),
        "1200".to_string(),
        host.clone(),
    ];

    let timeout = u64::from(hops) * 2 + 8;
    let (exit_code, duration_ms, stdout, stderr, success) =
        run_cli_with_timeout("tracert.exe", &args, timeout)?;

    Ok(DiagnosticResult {
        tool: "tracert".to_string(),
        target: host,
        success,
        exit_code,
        duration_ms,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_diagnostic_targets() {
        assert_eq!(validate_target(" 127.0.0.1 ").unwrap(), "127.0.0.1");
        assert_eq!(validate_target("localhost").unwrap(), "localhost");
        assert_eq!(validate_target("::1").unwrap(), "::1");

        assert!(validate_target("").is_err());
        assert!(validate_target("-c 5 127.0.0.1").is_err());
        assert!(validate_target("127.0.0.1 & calc.exe").is_err());
        assert!(validate_target("example.com;whoami").is_err());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn loopback_ping_and_dns_work() {
        let ping = run_ping("127.0.0.1", 1).expect("ping loopback");
        assert!(ping.success, "ping stderr: {}", ping.stderr);

        let dns = run_dns_lookup("localhost").expect("resolve localhost");
        assert!(
            !dns.resolved_ips.is_empty(),
            "expected resolved IPs for localhost"
        );
    }
}
