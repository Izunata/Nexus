use crate::scope::check_target_against_scope;
use crate::tools::{resolve_tool_binary, run_short_command};
use crate::SecurityError;
use chrono::Utc;
use nexus_history::redact_secrets;
use nexus_store::{SecurityAuditRecord, SecurityFindingRecord, SecurityScopeRecord};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderAuditItem {
    pub header_name: String,
    pub present: bool,
    pub value_redacted: Option<String>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpSecurityHeaderReport {
    pub target_url: String,
    pub status_line: String,
    pub server_banner: Option<String>,
    pub is_https: bool,
    pub header_checks: Vec<HeaderAuditItem>,
    pub suggested_findings: Vec<String>,
    pub raw_headers_redacted: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsCertReport {
    pub target_host: String,
    pub port: u16,
    pub connected: bool,
    pub protocol_summary: String,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub raw_summary: String,
}

pub fn inspect_http_security_headers(
    scope: &SecurityScopeRecord,
    target_url: &str,
    custom_paths: &HashMap<String, String>,
) -> Result<HttpSecurityHeaderReport, SecurityError> {
    let checked = check_target_against_scope(
        scope,
        target_url,
        "passive_headers",
        true,
        false,
        false,
        Utc::now(),
    )?;
    let url = checked.display_target();

    let curl = resolve_tool_binary("curl", custom_paths).ok_or_else(|| {
        SecurityError::ToolUnavailable("curl".to_string(), "curl.exe tidak ditemukan.".to_string())
    })?;

    let args = vec![
        "-sS".to_string(),
        "-D".to_string(),
        "-".to_string(),
        "-o".to_string(),
        "NUL".to_string(),
        "--max-time".to_string(),
        "8".to_string(),
        url.clone(),
    ];

    let (_, stdout, stderr, success) = run_short_command(&curl.to_string_lossy(), &args, 12)?;
    if !success && stdout.trim().is_empty() {
        return Err(SecurityError::ExecutionFailed(
            "curl".to_string(),
            stderr.trim().to_string(),
        ));
    }

    let mut header_map: HashMap<String, Vec<String>> = HashMap::new();
    let mut status_line = String::new();
    let mut raw_sanitized_lines = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("HTTP/") {
            status_line = trimmed.to_string();
            raw_sanitized_lines.push(status_line.clone());
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let val_clean = if key_lower == "set-cookie" {
                redact_set_cookie_value(v.trim())
            } else {
                redact_secrets(v.trim())
            };
            raw_sanitized_lines.push(format!("{}: {}", k.trim(), val_clean));
            header_map.entry(key_lower).or_default().push(val_clean);
        }
    }

    let is_https = url.to_ascii_lowercase().starts_with("https://");
    let expected = [
        (
            "strict-transport-security",
            "Strict-Transport-Security",
            "Aktifkan HSTS (mis. max-age=31536000; includeSubDomains) pada endpoint HTTPS produksi.",
        ),
        (
            "content-security-policy",
            "Content-Security-Policy",
            "Terapkan CSP untuk membatasi eksekusi script/frame yang tidak sah (XSS mitigation).",
        ),
        (
            "x-frame-options",
            "X-Frame-Options",
            "Setel DENY atau SAMEORIGIN (atau frame-ancestors di CSP) untuk mencegah clickjacking.",
        ),
        (
            "x-content-type-options",
            "X-Content-Type-Options",
            "Setel 'nosniff' agar browser tidak melakukan MIME sniffing.",
        ),
        (
            "referrer-policy",
            "Referrer-Policy",
            "Setel strict-origin-when-cross-origin atau no-referrer.",
        ),
        (
            "permissions-policy",
            "Permissions-Policy",
            "Batasi API browser (kamera, mikrofon, geolokasi) yang tidak digunakan.",
        ),
    ];

    let mut header_checks = Vec::new();
    let mut suggested_findings = Vec::new();

    for (lower, display_name, advice) in expected {
        let vals = header_map.get(lower);
        let present = vals.map(|v| !v.is_empty()).unwrap_or(false);
        let value_redacted = vals.and_then(|v| v.first().cloned());
        if !present && (lower != "strict-transport-security" || is_https) {
            suggested_findings.push(format!(
                "Header keamanan '{display_name}' belum terpasang pada {url}"
            ));
        }
        header_checks.push(HeaderAuditItem {
            header_name: display_name.to_string(),
            present,
            value_redacted,
            recommendation: advice.to_string(),
        });
    }

    let server_banner = header_map
        .get("server")
        .and_then(|v| v.first().cloned())
        .or_else(|| {
            header_map
                .get("x-powered-by")
                .and_then(|v| v.first().cloned())
        });
    if let Some(ref banner) = server_banner {
        suggested_findings.push(format!(
            "Header server/runtime membocorkan versi atau teknologi: {banner}"
        ));
    }

    Ok(HttpSecurityHeaderReport {
        target_url: url,
        status_line,
        server_banner,
        is_https,
        header_checks,
        suggested_findings,
        raw_headers_redacted: raw_sanitized_lines.join("\n"),
    })
}

fn redact_set_cookie_value(raw_cookie: &str) -> String {
    let mut parts = raw_cookie.split(';').map(str::trim);
    let Some(first) = parts.next() else {
        return "[REDACTED]".to_string();
    };
    let cookie_name = first.split_once('=').map(|(n, _)| n).unwrap_or("cookie");
    let attrs: Vec<&str> = parts.collect();
    if attrs.is_empty() {
        format!("{cookie_name}=[REDACTED]")
    } else {
        format!("{cookie_name}=[REDACTED]; {}", attrs.join("; "))
    }
}

pub fn inspect_tls_certificate(
    scope: &SecurityScopeRecord,
    raw_host: &str,
    port: u16,
    custom_paths: &HashMap<String, String>,
) -> Result<TlsCertReport, SecurityError> {
    let checked = check_target_against_scope(
        scope,
        raw_host,
        "passive_tls",
        false,
        false,
        false,
        Utc::now(),
    )?;
    let host = checked.host_token();
    let port_clamped = if port == 0 { 443 } else { port };

    let openssl = resolve_tool_binary("openssl", custom_paths).ok_or_else(|| {
        SecurityError::ToolUnavailable(
            "openssl".to_string(),
            "openssl.exe tidak ditemukan untuk memeriksa sertifikat TLS.".to_string(),
        )
    })?;

    let mut cmd = Command::new(&openssl);
    cmd.args([
        "s_client",
        "-connect",
        &format!("{host}:{port_clamped}"),
        "-servername",
        &host,
        "-showcerts",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| SecurityError::ExecutionFailed("openssl".to_string(), e.to_string()))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"Q\n");
    }
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    let mut cert_pem = String::new();
    if let Some(start) = stdout.find("-----BEGIN CERTIFICATE-----") {
        if let Some(rel_end) = stdout[start..].find("-----END CERTIFICATE-----") {
            cert_pem =
                stdout[start..start + rel_end + "-----END CERTIFICATE-----".len()].to_string();
        }
    }

    let mut subject = None;
    let mut issuer = None;
    let mut not_before = None;
    let mut not_after = None;

    if !cert_pem.is_empty() {
        let mut xcmd = Command::new(&openssl);
        xcmd.args(["x509", "-noout", "-subject", "-issuer", "-dates"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(target_os = "windows")]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            xcmd.creation_flags(CREATE_NO_WINDOW);
        }
        if let Ok(mut xc) = xcmd.spawn() {
            if let Some(mut sin) = xc.stdin.take() {
                let _ = sin.write_all(cert_pem.as_bytes());
            }
            if let Ok(xout) = xc.wait_with_output() {
                let xtxt = String::from_utf8_lossy(&xout.stdout);
                for line in xtxt.lines() {
                    if let Some(v) = line.strip_prefix("subject=") {
                        subject = Some(v.trim().to_string());
                    } else if let Some(v) = line.strip_prefix("issuer=") {
                        issuer = Some(v.trim().to_string());
                    } else if let Some(v) = line.strip_prefix("notBefore=") {
                        not_before = Some(v.trim().to_string());
                    } else if let Some(v) = line.strip_prefix("notAfter=") {
                        not_after = Some(v.trim().to_string());
                    }
                }
            }
        }
    }

    let proto_lines: Vec<&str> = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .filter(|l| {
            l.starts_with("Protocol")
                || l.starts_with("Cipher")
                || l.starts_with("Verification")
                || l.starts_with("Verify return code")
        })
        .take(8)
        .collect();

    Ok(TlsCertReport {
        target_host: host,
        port: port_clamped,
        connected: !cert_pem.is_empty() || output.status.success(),
        protocol_summary: if proto_lines.is_empty() {
            "Lihat ringkasan di bawah".to_string()
        } else {
            proto_lines.join(" | ")
        },
        subject,
        issuer,
        not_before,
        not_after,
        raw_summary: redact_secrets(
            &format!("{stdout}\n{stderr}")
                .chars()
                .take(3500)
                .collect::<String>(),
        ),
    })
}

pub fn generate_security_report_markdown(
    exports_dir: &Path,
    scope: &SecurityScopeRecord,
    findings: &[SecurityFindingRecord],
    audits: &[SecurityAuditRecord],
) -> Result<PathBuf, SecurityError> {
    fs::create_dir_all(exports_dir)?;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let out_path = exports_dir.join(format!("nexus-security-report-{stamp}.md"));

    let mut md = String::new();
    md.push_str(&format!(
        "# Laporan Assessment Keamanan NEXUS — {}\n\n",
        scope.name
    ));
    md.push_str(&format!(
        "- **Dibuat Pada**: `{}`\n",
        Utc::now().to_rfc3339()
    ));
    md.push_str(&format!("- **Profil Lab**: `{}`\n", scope.lab_profile));
    md.push_str(&format!(
        "- **Tipe Otorisasi**: `{}` ({})\n",
        scope.authorization_type, scope.authorization_ref
    ));
    md.push_str(&format!(
        "- **Allowlist Target**: `{}`\n",
        scope.target_allowlist.join(", ")
    ));
    md.push_str(&format!(
        "- **Pengecualian**: `{}`\n",
        if scope.exclusions.is_empty() {
            "-".to_string()
        } else {
            scope.exclusions.join(", ")
        }
    ));
    md.push_str(&format!(
        "- **Batas Laju**: `{}/detik`\n\n",
        scope.max_rate_per_sec
    ));

    md.push_str(&format!("## Ringkasan Findings ({})\n\n", findings.len()));
    if findings.is_empty() {
        md.push_str("- Belum ada temuan yang dicatat pada scope ini.\n\n");
    } else {
        for (i, f) in findings.iter().enumerate() {
            md.push_str(&format!(
                "### {}. [{}][{}] {}\n",
                i + 1,
                f.severity.to_ascii_uppercase(),
                f.status.to_ascii_uppercase(),
                redact_secrets(&f.title)
            ));
            md.push_str(&format!("- **Aset Terdampak**: `{}`\n", f.affected_asset));
            if !f.evidence.is_empty() {
                md.push_str(&format!("- **Bukti**: `{}`\n", redact_secrets(&f.evidence)));
            }
            if !f.reproduction_notes.is_empty() {
                md.push_str(&format!(
                    "- **Catatan Reproduksi**: {}\n",
                    redact_secrets(&f.reproduction_notes)
                ));
            }
            if !f.remediation.is_empty() {
                md.push_str(&format!(
                    "- **Remediasi**: {}\n",
                    redact_secrets(&f.remediation)
                ));
            }
            md.push('\n');
        }
    }

    md.push_str(&format!("## Jejak Audit Terkait ({})\n\n", audits.len()));
    for a in audits.iter().take(50) {
        md.push_str(&format!(
            "- `{}` | aksi: `{}` | tool: `{}` | target: `{}` | konfirmasi: `{}` | hasil: `{}`\n",
            a.created_at,
            a.action,
            a.tool,
            a.target,
            if a.confirmed_by_user { "Ya" } else { "Tidak" },
            a.outcome
        ));
    }

    fs::write(&out_path, md.as_bytes())?;
    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn inspects_real_local_http_headers_and_redacts_cookies() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http");
        let port = listener.local_addr().unwrap().port();

        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let resp = "HTTP/1.1 200 OK\r\nServer: NexusLab/1.0\r\nX-Content-Type-Options: nosniff\r\nSet-Cookie: sid=SUPER_SECRET_COOKIE_VAL; HttpOnly; SameSite=Strict\r\nContent-Length: 2\r\n\r\nOK";
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let scope = SecurityScopeRecord {
            id: "s".to_string(),
            workspace_id: None,
            name: "Localhost Test".to_string(),
            lab_profile: "localhost".to_string(),
            authorization_type: "owned_lab".to_string(),
            authorization_ref: "Unit test loopback".to_string(),
            target_allowlist: vec!["127.0.0.1".to_string()],
            exclusions: vec![],
            permitted_tests: vec!["passive_headers".to_string()],
            time_window_start: String::new(),
            time_window_end: String::new(),
            max_rate_per_sec: 5,
            notes: String::new(),
            created_at: String::new(),
            updated_at: String::new(),
        };

        let report = inspect_http_security_headers(
            &scope,
            &format!("http://127.0.0.1:{port}/"),
            &HashMap::new(),
        )
        .expect("inspect headers");

        assert!(report.status_line.contains("200"));
        assert!(!report
            .raw_headers_redacted
            .contains("SUPER_SECRET_COOKIE_VAL"));
        assert!(report
            .raw_headers_redacted
            .contains("sid=[REDACTED]; HttpOnly; SameSite=Strict"));
        let xcto = report
            .header_checks
            .iter()
            .find(|h| h.header_name == "X-Content-Type-Options")
            .unwrap();
        assert!(xcto.present);
        let csp = report
            .header_checks
            .iter()
            .find(|h| h.header_name == "Content-Security-Policy")
            .unwrap();
        assert!(!csp.present);

        let _ = srv.join();
    }
}
