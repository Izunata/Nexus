use nexus_store::{NewCommandRecord, NexusStore};
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tracing::warn;

const PWSH_INIT_SCRIPT: &str = r#"# NEXUS PowerShell Shell Integration Hook
$ErrorActionPreference = 'SilentlyContinue'
$script:__nexusLastHistoryId = 0
$script:__nexusOrigPrompt = $null
if (Test-Path Function:\prompt) {
    $script:__nexusOrigPrompt = (Get-Item Function:\prompt).ScriptBlock
}

function global:prompt {
    $__ok = $?
    $__exit = $LASTEXITCODE
    try {
        if ($env:NEXUS_INTEGRATION_FILE) {
            $h = Get-History -Count 1 -ErrorAction SilentlyContinue
            if ($null -ne $h -and $h.Id -gt $script:__nexusLastHistoryId) {
                $script:__nexusLastHistoryId = $h.Id
                $code = 0
                if ($null -ne $__exit -and $__exit -ne 0) {
                    $code = [int]$__exit
                } elseif (-not $__ok) {
                    $code = 1
                }
                $durMs = [int][Math]::Max(0, ($h.EndExecutionTime - $h.StartExecutionTime).TotalMilliseconds)
                $payload = @{
                    command = [string]$h.CommandLine
                    cwd = [string]$PWD.Path
                    exitCode = $code
                    durationMs = $durMs
                    startedAt = $h.StartExecutionTime.ToUniversalTime().ToString("o")
                    endedAt = $h.EndExecutionTime.ToUniversalTime().ToString("o")
                } | ConvertTo-Json -Compress
                $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
                [System.IO.File]::AppendAllText($env:NEXUS_INTEGRATION_FILE, $payload + [Environment]::NewLine, $utf8NoBom)
            }
        }
    } catch {
        # Never break user prompt if hook serialization fails
    }

    if ($null -ne $script:__nexusOrigPrompt) {
        & $script:__nexusOrigPrompt
    } else {
        "PS $($executionContext.SessionState.Path.CurrentLocation)$('>' * ($nestedPromptLevel + 1)) "
    }
}
"#;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PwshCommandEvent {
    command: String,
    cwd: String,
    exit_code: i64,
    duration_ms: i64,
    started_at: Option<String>,
    ended_at: Option<String>,
}

pub fn ensure_pwsh_init_script(data_dir: &Path) -> Result<PathBuf, std::io::Error> {
    let dir = data_dir.join("shell-integration");
    fs::create_dir_all(&dir)?;
    let path = dir.join("nexus-pwsh-init.ps1");
    fs::write(&path, PWSH_INIT_SCRIPT.as_bytes())?;
    Ok(path)
}

pub fn spawn_session_event_watcher<FOnAdded>(
    events_file: PathBuf,
    session_id: String,
    workspace_id: Option<String>,
    store: Arc<NexusStore>,
    stop_signal: Arc<AtomicBool>,
    on_record_added: FOnAdded,
) where
    FOnAdded: Fn() + Send + 'static,
{
    thread::Builder::new()
        .name(format!(
            "nexus-pwsh-watch-{}",
            &session_id[..8.min(session_id.len())]
        ))
        .spawn(move || {
            let mut offset: u64 = 0;
            let mut pending = String::new();

            loop {
                drain_events(
                    &events_file,
                    &mut offset,
                    &mut pending,
                    &session_id,
                    workspace_id.as_deref(),
                    &store,
                    &on_record_added,
                );

                if stop_signal.load(Ordering::SeqCst) {
                    // One final short drain after session exits
                    thread::sleep(Duration::from_millis(120));
                    drain_events(
                        &events_file,
                        &mut offset,
                        &mut pending,
                        &session_id,
                        workspace_id.as_deref(),
                        &store,
                        &on_record_added,
                    );
                    let _ = fs::remove_file(&events_file);
                    break;
                }

                thread::sleep(Duration::from_millis(250));
            }
        })
        .ok();
}

fn drain_events<FOnAdded>(
    events_file: &Path,
    offset: &mut u64,
    pending: &mut String,
    session_id: &str,
    workspace_id: Option<&str>,
    store: &NexusStore,
    on_record_added: &FOnAdded,
) where
    FOnAdded: Fn(),
{
    let Ok(mut file) = File::open(events_file) else {
        return;
    };
    if file.seek(SeekFrom::Start(*offset)).is_err() {
        return;
    }

    let mut buf = Vec::new();
    match file.read_to_end(&mut buf) {
        Ok(0) => return,
        Ok(n) => {
            *offset += n as u64;
            pending.push_str(&String::from_utf8_lossy(&buf));
        }
        Err(_) => return,
    }

    let mut added_any = false;
    while let Some(idx) = pending.find('\n') {
        let line = pending[..idx].trim().to_string();
        pending.drain(..=idx);
        if line.is_empty() {
            continue;
        }
        let clean_line = line.trim_start_matches('\u{feff}');
        match serde_json::from_str::<PwshCommandEvent>(clean_line) {
            Ok(ev) => {
                let state = if ev.exit_code == 0 {
                    "succeeded"
                } else {
                    "failed"
                };
                if let Err(e) = store.insert_command_record(NewCommandRecord {
                    workspace_id: workspace_id.map(str::to_string),
                    session_id: Some(session_id.to_string()),
                    source: "powershell_integration".to_string(),
                    command_text: ev.command,
                    cwd: ev.cwd,
                    started_at: ev.started_at,
                    ended_at: ev.ended_at,
                    duration_ms: Some(ev.duration_ms),
                    exit_code: Some(ev.exit_code),
                    state: state.to_string(),
                    output_ref: None,
                    metadata_json: None,
                }) {
                    warn!(error = %e, "Failed saving PowerShell command record");
                } else {
                    added_any = true;
                }
            }
            Err(e) => {
                warn!(error = %e, "Failed parsing PowerShell integration event line");
            }
        }
    }

    if added_any {
        on_record_added();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core::detect_shell_profiles;
    use nexus_terminal::{SessionOptions, TerminalManager};
    use std::collections::HashMap;
    use std::env;
    use std::sync::mpsc;
    use uuid::Uuid;

    #[test]
    fn powershell_hook_captures_command_into_sqlite() {
        let profiles = detect_shell_profiles();
        let ps = profiles
            .into_iter()
            .find(|p| p.id == "powershell")
            .expect("powershell profile");

        let tmp_dir = env::temp_dir().join(format!("nexus_pwsh_hook_{}", Uuid::new_v4()));
        let script = ensure_pwsh_init_script(&tmp_dir).expect("write pwsh init");
        let events_file = tmp_dir.join("session.events.jsonl");

        let store = Arc::new(NexusStore::open_in_memory().expect("store"));
        store
            .record_session_start("sess-hook-1", None, "powershell", "PowerShell", "", None)
            .expect("record session");
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (tx_added, rx_added) = mpsc::channel::<()>();

        spawn_session_event_watcher(
            events_file.clone(),
            "sess-hook-1".to_string(),
            None,
            Arc::clone(&store),
            Arc::clone(&stop_flag),
            move || {
                let _ = tx_added.send(());
            },
        );

        let manager = TerminalManager::new();
        let (tx_out, rx_out) = mpsc::channel::<String>();
        let mut extra_env = HashMap::new();
        extra_env.insert(
            "NEXUS_INTEGRATION_FILE".to_string(),
            events_file.to_string_lossy().to_string(),
        );

        let session = manager
            .create_session(
                &ps,
                SessionOptions {
                    session_id_override: Some("sess-hook-1".to_string()),
                    cols: 100,
                    rows: 30,
                    extra_args: vec![
                        "-NoExit".to_string(),
                        "-ExecutionPolicy".to_string(),
                        "Bypass".to_string(),
                        "-File".to_string(),
                        script.to_string_lossy().to_string(),
                    ],
                    extra_env,
                    tracking_mode: "powershell_integration".to_string(),
                    ..Default::default()
                },
                move |ev| {
                    let _ = tx_out.send(ev.data);
                },
                |_| {},
            )
            .expect("spawn pwsh with hook");

        let mut buf = String::new();
        let mut sent_dsr = false;
        let mut sent_cmd = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(12);
        while std::time::Instant::now() < deadline {
            if let Ok(chunk) = rx_out.recv_timeout(Duration::from_millis(200)) {
                buf.push_str(&chunk);
                if !sent_dsr && buf.contains("\x1b[6n") {
                    let _ = manager.write_input(&session.session_id, "\x1b[1;1R");
                    sent_dsr = true;
                }
                if !sent_cmd && buf.contains("PS ") {
                    let _ = manager.write_input(
                        &session.session_id,
                        "Write-Output ('PWSH_' + 'HOOK_TEST')\r\n",
                    );
                    sent_cmd = true;
                }
                if sent_cmd && buf.contains("PWSH_HOOK_TEST") {
                    break;
                }
            }
        }

        rx_added
            .recv_timeout(Duration::from_secs(5))
            .expect("watcher should record command");
        let _ = manager.write_input(&session.session_id, "exit\r\n");
        stop_flag.store(true, Ordering::SeqCst);

        let records = store
            .search_command_records(nexus_store::HistoryQuery {
                source: Some("powershell_integration".to_string()),
                ..Default::default()
            })
            .expect("query history");
        assert!(
            records
                .iter()
                .any(|r| r.command_text_redacted.contains("PWSH_")
                    && r.command_text_redacted.contains("HOOK_TEST")
                    && r.exit_code == Some(0)),
            "Expected captured PowerShell command, got: {records:?}"
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
