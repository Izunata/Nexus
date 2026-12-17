use chrono::{DateTime, Utc};
use nexus_history::redact_secrets;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use thiserror::Error;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Debug, Error)]
pub enum LogsError {
    #[error("File log tidak ditemukan: {0}")]
    NotFound(String),
    #[error("Sumber log tidak diizinkan atau belum disetujui: {0}")]
    UnauthorizedSource(String),
    #[error("Gagal membaca file log: {0}")]
    Io(#[from] std::io::Error),
    #[error("Gagal membaca Windows Event Log: {0}")]
    EventLogFailed(String),
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogSourceSummary {
    pub id: String,
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub modified_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogLineItem {
    pub line_number: usize,
    pub severity: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogTailResponse {
    pub path: String,
    pub total_bytes: u64,
    pub start_offset: u64,
    pub end_offset: u64,
    pub lines: Vec<LogLineItem>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogPollResponse {
    pub new_offset: u64,
    pub total_bytes: u64,
    pub lines: Vec<LogLineItem>,
}

pub fn classify_severity(line: &str) -> &'static str {
    let upper = line.to_ascii_uppercase();
    if upper.contains("FATAL")
        || upper.contains("CRITICAL")
        || upper.contains("ERROR")
        || upper.contains("[ERR")
    {
        "error"
    } else if upper.contains("WARN") {
        "warn"
    } else if upper.contains("DEBUG") || upper.contains("TRACE") {
        "debug"
    } else {
        "info"
    }
}

/// Discovers NEXUS-managed local logs (transcripts & task-outputs) without touching external folders.
pub fn list_nexus_internal_logs(data_dir: &Path) -> Vec<LogSourceSummary> {
    let mut out = Vec::new();
    let subdirs = [
        ("transcript", data_dir.join("transcripts")),
        ("task_output", data_dir.join("task-outputs")),
    ];

    for (kind, dir) in subdirs {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let modified_at = meta
                .modified()
                .ok()
                .map(|t| {
                    let dt: DateTime<Utc> = t.into();
                    dt.to_rfc3339()
                })
                .unwrap_or_default();
            let name = entry.file_name().to_string_lossy().to_string();
            let full = path.to_string_lossy().to_string();
            out.push(LogSourceSummary {
                id: full.clone(),
                name: format!("[{kind}] {name}"),
                path: full,
                kind: kind.to_string(),
                size_bytes: meta.len(),
                modified_at,
            });
        }
    }

    out.sort_by(|a, b| b.modified_at.cmp(&a.modified_at));
    out
}

/// Reads the last `max_lines` lines using bounded backward chunk reading from EOF so
/// multi-hundred-MB files never get loaded into memory at once.
pub fn read_log_tail(path: &Path, max_lines: usize) -> Result<LogTailResponse, LogsError> {
    if !path.is_file() {
        return Err(LogsError::NotFound(path.to_string_lossy().to_string()));
    }
    let mut file = File::open(path)?;
    let total_bytes = file.metadata()?.len();
    let max_lines = max_lines.clamp(1, 1000);

    // Bound tail window to at most 256 KB from EOF
    let window_bytes: u64 = 256 * 1024;
    let start_offset = total_bytes.saturating_sub(window_bytes);
    file.seek(SeekFrom::Start(start_offset))?;

    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let mut all_lines: Vec<&str> = text.lines().collect();

    // If we started mid-file, drop the first potentially truncated partial line
    if start_offset > 0 && !all_lines.is_empty() {
        all_lines.remove(0);
    }

    let skip = all_lines.len().saturating_sub(max_lines);
    let mut items = Vec::new();
    for (idx, line) in all_lines.into_iter().skip(skip).enumerate() {
        let clean = redact_secrets(line);
        items.push(LogLineItem {
            line_number: idx + 1,
            severity: classify_severity(&clean).to_string(),
            text: clean,
        });
    }

    Ok(LogTailResponse {
        path: path.to_string_lossy().to_string(),
        total_bytes,
        start_offset,
        end_offset: total_bytes,
        lines: items,
    })
}

/// Streams only newly appended bytes since `from_offset` for Live Tail mode.
pub fn poll_log_append(
    path: &Path,
    from_offset: u64,
    starting_line_num: usize,
) -> Result<LogPollResponse, LogsError> {
    if !path.is_file() {
        return Err(LogsError::NotFound(path.to_string_lossy().to_string()));
    }
    let mut file = File::open(path)?;
    let total_bytes = file.metadata()?.len();

    // Handle log rotation / truncation cleanly
    let seek_pos = if total_bytes < from_offset {
        0
    } else {
        from_offset
    };

    if total_bytes == seek_pos {
        return Ok(LogPollResponse {
            new_offset: total_bytes,
            total_bytes,
            lines: Vec::new(),
        });
    }

    file.seek(SeekFrom::Start(seek_pos))?;
    let to_read = (total_bytes - seek_pos).min(128 * 1024) as usize;
    let mut buf = vec![0u8; to_read];
    let n = file.read(&mut buf)?;
    buf.truncate(n);

    let text = String::from_utf8_lossy(&buf);
    let mut items = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let clean = redact_secrets(line);
        items.push(LogLineItem {
            line_number: starting_line_num + i + 1,
            severity: classify_severity(&clean).to_string(),
            text: clean,
        });
    }

    Ok(LogPollResponse {
        new_offset: seek_pos + n as u64,
        total_bytes,
        lines: items,
    })
}

/// Streams a file line-by-line via BufReader (constant memory) to search for query & severity.
pub fn search_log_stream(
    path: &Path,
    query: &str,
    severity_filter: Option<&str>,
    max_matches: usize,
) -> Result<Vec<LogLineItem>, LogsError> {
    if !path.is_file() {
        return Err(LogsError::NotFound(path.to_string_lossy().to_string()));
    }
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let q_lower = query.trim().to_ascii_lowercase();
    let sev_target = severity_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let limit = max_matches.clamp(1, 500);

    let mut matches = Vec::new();
    let mut buf = String::new();
    let mut line_num = 0usize;

    loop {
        buf.clear();
        let read = reader.read_line(&mut buf)?;
        if read == 0 {
            break;
        }
        line_num += 1;
        let line = buf.trim_end_matches(&['\r', '\n'][..]);
        let sev = classify_severity(line);
        if let Some(ref s) = sev_target {
            if sev != s {
                continue;
            }
        }
        if !q_lower.is_empty() && !line.to_ascii_lowercase().contains(&q_lower) {
            continue;
        }
        let clean = redact_secrets(line);
        matches.push(LogLineItem {
            line_number: line_num,
            severity: sev.to_string(),
            text: clean,
        });
        if matches.len() >= limit {
            break;
        }
    }

    Ok(matches)
}

/// Cleans only NEXUS-owned internal log directories (`transcripts` and `task-outputs`)
/// older than `max_age_days`. Never deletes external user log files.
pub fn cleanup_old_nexus_logs(data_dir: &Path, max_age_days: u64) -> Result<usize, LogsError> {
    let mut removed = 0usize;
    let cutoff = Duration::from_secs(max_age_days.max(1) * 86_400);
    let dirs = [data_dir.join("transcripts"), data_dir.join("task-outputs")];

    for dir in dirs {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if let Ok(modified) = meta.modified() {
                    if let Ok(age) = modified.elapsed() {
                        if age >= cutoff && fs::remove_file(&p).is_ok() {
                            removed += 1;
                        }
                    }
                }
            }
        }
    }
    Ok(removed)
}

/// Reads recent Windows Event Log entries (read-only) for explicitly selected non-elevated channels.
pub fn read_windows_event_log(channel: &str, count: usize) -> Result<String, LogsError> {
    let allowed = ["Application", "System"];
    let selected = allowed
        .iter()
        .find(|c| c.eq_ignore_ascii_case(channel.trim()))
        .copied()
        .ok_or_else(|| {
            LogsError::UnauthorizedSource(format!(
                "Channel '{channel}' tidak didukung tanpa elevasi. Gunakan 'Application' atau 'System'."
            ))
        })?;

    let cnt = count.clamp(1, 50).to_string();
    let mut cmd = Command::new("wevtutil.exe");
    cmd.args(["qe", selected, "/c", &cnt, "/rd:true", "/f:text"]);
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let out = cmd.output()?;
    if out.status.success() {
        Ok(redact_secrets(&String::from_utf8_lossy(&out.stdout)))
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(LogsError::EventLogFailed(err))
    }
}

pub fn export_filtered_lines(
    exports_dir: &Path,
    lines: &[LogLineItem],
) -> Result<PathBuf, LogsError> {
    fs::create_dir_all(exports_dir)?;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let out_path = exports_dir.join(format!("nexus-log-export-{stamp}.log"));
    let mut body = String::new();
    for item in lines {
        body.push_str(&format!(
            "[L{}][{}] {}\n",
            item.line_number,
            item.severity.to_ascii_uppercase(),
            item.text
        ));
    }
    fs::write(&out_path, body.as_bytes())?;
    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streams_tail_poll_and_search_with_redaction() {
        let tmp = std::env::temp_dir().join(format!("nexus_logs_test_{}.log", std::process::id()));
        fs::write(
            &tmp,
            "2026-01-01 INFO server started\n2026-01-01 WARN low disk\n2026-01-01 ERROR Authorization: Bearer tok123456\n",
        )
        .expect("write log");

        let tail = read_log_tail(&tmp, 10).expect("read tail");
        assert_eq!(tail.lines.len(), 3);
        assert_eq!(tail.lines[2].severity, "error");
        assert!(!tail.lines[2].text.contains("tok123456"));

        let errs = search_log_stream(&tmp, "", Some("error"), 50).expect("search errors");
        assert_eq!(errs.len(), 1);

        // Append line and poll
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&tmp)
            .expect("open append");
        use std::io::Write;
        writeln!(f, "2026-01-01 INFO live line arrived").expect("append");
        let polled = poll_log_append(&tmp, tail.end_offset, tail.lines.len()).expect("poll");
        assert_eq!(polled.lines.len(), 1);
        assert!(polled.lines[0].text.contains("live line arrived"));

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn handles_multi_megabyte_log_with_bounded_tail_and_streaming_search() {
        use std::io::Write;
        let tmp = std::env::temp_dir().join(format!("nexus_logs_large_{}.log", std::process::id()));
        {
            let f = File::create(&tmp).expect("create large log");
            let mut writer = std::io::BufWriter::new(f);
            // ~5.2 MB log file (~65,000 lines)
            for i in 0..65_000usize {
                if i == 12_345 || i == 64_990 {
                    writeln!(
                        writer,
                        "2026-12-17T10:00:00Z ERROR CRITICAL failure at step {i}"
                    )
                    .unwrap();
                } else {
                    writeln!(
                        writer,
                        "2026-12-17T10:00:00Z INFO routine worker heartbeat payload padding line {i}"
                    )
                    .unwrap();
                }
            }
            writer.flush().unwrap();
        }

        let start = std::time::Instant::now();
        let tail = read_log_tail(&tmp, 120).expect("bounded tail");
        assert!(tail.lines.len() <= 120);
        assert!(
            tail.lines.iter().any(|l| l.text.contains("step 64990")),
            "expected recent match in tail window"
        );
        let matches =
            search_log_stream(&tmp, "CRITICAL", Some("error"), 20).expect("stream search");
        assert_eq!(matches.len(), 2);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "expected large log tail + stream search within 3s"
        );

        let _ = fs::remove_file(&tmp);
    }
}
