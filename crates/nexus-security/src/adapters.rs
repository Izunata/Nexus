use crate::scope::check_target_against_scope;
use crate::tools::resolve_tool_binary;
use crate::SecurityError;
use chrono::Utc;
use nexus_history::redact_secrets;
use nexus_process::JobHandle;
use nexus_store::SecurityScopeRecord;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{info, warn};
use uuid::Uuid;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

const MAX_RUN_OUTPUT_LINES: usize = 600;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityRunInfo {
    pub run_id: String,
    pub scope_id: String,
    pub tool: String,
    pub profile: String,
    pub target: String,
    pub state: String,
    pub exit_code: Option<i32>,
    pub output_path: Option<String>,
    pub started_at: String,
    pub duration_secs: u64,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityRunPollResponse {
    pub info: SecurityRunInfo,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartNmapRequest {
    pub scope_id: String,
    pub target: String,
    pub profile: String,
    pub custom_ports: Option<String>,
    pub confirmed_by_user: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartZapRequest {
    pub scope_id: String,
    pub target_url: String,
    pub confirmed_by_user: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartMitmproxyRequest {
    pub scope_id: String,
    pub listen_port: u16,
    pub duration_secs: u32,
    pub confirmed_by_user: bool,
}

struct SecurityRunEntry {
    info: SecurityRunInfo,
    lines: VecDeque<String>,
    stop_requested: Arc<AtomicBool>,
    #[cfg(target_os = "windows")]
    job: Option<Arc<JobHandle>>,
}

#[derive(Default)]
pub struct SecurityJobSupervisor {
    runs: Arc<Mutex<HashMap<String, SecurityRunEntry>>>,
}

impl SecurityJobSupervisor {
    pub fn new() -> Self {
        Self {
            runs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn list_runs(&self) -> Vec<SecurityRunInfo> {
        let guard = self.runs.lock().expect("security run lock poisoned");
        let mut out: Vec<SecurityRunInfo> = guard.values().map(|e| e.info.clone()).collect();
        out.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        out
    }

    pub fn poll_run(&self, run_id: &str) -> Result<SecurityRunPollResponse, SecurityError> {
        let guard = self.runs.lock().expect("security run lock poisoned");
        let entry = guard
            .get(run_id)
            .ok_or_else(|| SecurityError::RunNotFound(run_id.to_string()))?;
        Ok(SecurityRunPollResponse {
            info: entry.info.clone(),
            lines: entry.lines.iter().cloned().collect(),
        })
    }

    pub fn stop_run(&self, run_id: &str) -> Result<SecurityRunInfo, SecurityError> {
        let mut guard = self.runs.lock().expect("security run lock poisoned");
        let entry = guard
            .get_mut(run_id)
            .ok_or_else(|| SecurityError::RunNotFound(run_id.to_string()))?;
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

    pub fn emergency_stop_all(&self) -> usize {
        let mut stopped = 0usize;
        if let Ok(mut guard) = self.runs.lock() {
            for entry in guard.values_mut() {
                if entry.info.state == "running" {
                    stopped += 1;
                    entry.stop_requested.store(true, Ordering::SeqCst);
                    #[cfg(target_os = "windows")]
                    if let Some(ref job) = entry.job {
                        job.terminate();
                    }
                    entry.info.state = "stopped".to_string();
                }
            }
        }
        stopped
    }

    pub fn start_nmap_inventory(
        &self,
        scope: &SecurityScopeRecord,
        req: StartNmapRequest,
        custom_paths: &HashMap<String, String>,
        runs_dir: &Path,
    ) -> Result<SecurityRunInfo, SecurityError> {
        let checked = check_target_against_scope(
            scope,
            &req.target,
            "nmap_inventory",
            false,
            true,
            req.confirmed_by_user,
            Utc::now(),
        )?;
        let target_arg = checked.display_target();

        let nmap_exe = resolve_tool_binary("nmap", custom_paths).ok_or_else(|| {
            SecurityError::ToolUnavailable(
                "nmap".to_string(),
                "nmap.exe tidak terpasang. Instal Nmap terlebih dahulu atau atur path executable secara manual."
                    .to_string(),
            )
        })?;

        let max_rate = scope.max_rate_per_sec.clamp(1, 20).to_string();
        let mut args = Vec::new();
        match req.profile.as_str() {
            "host_discovery" => {
                args.extend(["-sn".to_string(), "-PE".to_string()]);
            }
            "safe_service_top20" => {
                args.extend([
                    "-sT".to_string(),
                    "-sV".to_string(),
                    "--top-ports".to_string(),
                    "20".to_string(),
                    "-T3".to_string(),
                ]);
            }
            "safe_service_top100" => {
                args.extend([
                    "-sT".to_string(),
                    "-sV".to_string(),
                    "--top-ports".to_string(),
                    "100".to_string(),
                    "-T3".to_string(),
                ]);
            }
            "custom_ports" => {
                let ports = validate_port_spec(req.custom_ports.as_deref().unwrap_or(""))?;
                args.extend([
                    "-sT".to_string(),
                    "-sV".to_string(),
                    "-p".to_string(),
                    ports,
                    "-T3".to_string(),
                ]);
            }
            other => {
                return Err(SecurityError::InvalidInput(format!(
                    "Profil Nmap '{other}' tidak dikenal."
                )))
            }
        }
        args.extend([
            "--max-rate".to_string(),
            max_rate,
            "-n".to_string(),
            target_arg.clone(),
        ]);

        self.spawn_guarded_tool(
            scope.id.clone(),
            "nmap",
            &req.profile,
            &target_arg,
            &nmap_exe,
            &args,
            None,
            runs_dir,
            120,
        )
    }

    pub fn start_zap_baseline(
        &self,
        scope: &SecurityScopeRecord,
        req: StartZapRequest,
        custom_paths: &HashMap<String, String>,
        exports_dir: &Path,
        runs_dir: &Path,
    ) -> Result<SecurityRunInfo, SecurityError> {
        let checked = check_target_against_scope(
            scope,
            &req.target_url,
            "zap_baseline",
            true,
            true,
            req.confirmed_by_user,
            Utc::now(),
        )?;
        let url = checked.display_target();

        let zap_exe = resolve_tool_binary("zap", custom_paths).ok_or_else(|| {
            SecurityError::ToolUnavailable(
                "zap".to_string(),
                "OWASP ZAP (zap.bat) tidak ditemukan. Pasang OWASP ZAP atau atur path-nya secara manual."
                    .to_string(),
            )
        })?;

        fs::create_dir_all(exports_dir)?;
        let stamp = Utc::now().format("%Y%m%d-%H%M%S");
        let report_path = exports_dir.join(format!("nexus-zap-{stamp}.html"));
        let report_str = report_path.to_string_lossy().to_string();

        let args = vec![
            "-cmd".to_string(),
            "-quickurl".to_string(),
            url.clone(),
            "-quickprogress".to_string(),
            "-quickout".to_string(),
            report_str.clone(),
        ];

        self.spawn_guarded_tool(
            scope.id.clone(),
            "zap",
            "quick_baseline",
            &url,
            &zap_exe,
            &args,
            Some(report_str),
            runs_dir,
            240,
        )
    }

    pub fn start_mitmproxy_inspect(
        &self,
        scope: &SecurityScopeRecord,
        req: StartMitmproxyRequest,
        custom_paths: &HashMap<String, String>,
        runs_dir: &Path,
    ) -> Result<SecurityRunInfo, SecurityError> {
        if !req.confirmed_by_user {
            return Err(SecurityError::ConfirmationRequired);
        }
        if !scope
            .permitted_tests
            .iter()
            .any(|t| t == "mitmproxy_inspect")
        {
            return Err(SecurityError::ScopeDenied(format!(
                "Jenis pengujian 'mitmproxy_inspect' tidak diizinkan pada scope '{}'.",
                scope.name
            )));
        }
        let port = if !(8080..=8999).contains(&req.listen_port) {
            return Err(SecurityError::InvalidInput(
                "Port mitmproxy harus di rentang 8080–8999 (hanya listen pada 127.0.0.1)."
                    .to_string(),
            ));
        } else {
            req.listen_port
        };

        let mitm_exe = resolve_tool_binary("mitmproxy", custom_paths).ok_or_else(|| {
            SecurityError::ToolUnavailable(
                "mitmproxy".to_string(),
                "mitmdump.exe / mitmproxy tidak ditemukan. Instal manual lewat WinGet/Scoop."
                    .to_string(),
            )
        })?;

        fs::create_dir_all(runs_dir)?;
        let stamp = Utc::now().format("%Y%m%d-%H%M%S");
        let flow_path = runs_dir.join(format!("nexus-mitm-{stamp}.flows"));
        let flow_str = flow_path.to_string_lossy().to_string();

        let args = vec![
            "--listen-host".to_string(),
            "127.0.0.1".to_string(),
            "--listen-port".to_string(),
            port.to_string(),
            "--flow-detail".to_string(),
            "1".to_string(),
            "-w".to_string(),
            flow_str.clone(),
        ];

        let max_secs = u64::from(req.duration_secs.clamp(15, 300));
        self.spawn_guarded_tool(
            scope.id.clone(),
            "mitmproxy",
            "local_proxy_127_0_0_1",
            &format!("127.0.0.1:{port}"),
            &mitm_exe,
            &args,
            Some(flow_str),
            runs_dir,
            max_secs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_guarded_tool(
        &self,
        scope_id: String,
        tool: &str,
        profile: &str,
        target: &str,
        exe_path: &PathBuf,
        args: &[String],
        output_path: Option<String>,
        runs_dir: &Path,
        timeout_secs: u64,
    ) -> Result<SecurityRunInfo, SecurityError> {
        fs::create_dir_all(runs_dir)?;
        let run_id = Uuid::new_v4().to_string();

        let mut cmd = Command::new(exe_path);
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
            .map_err(|e| SecurityError::ExecutionFailed(tool.to_string(), e.to_string()))?;

        #[cfg(target_os = "windows")]
        let job_arc = {
            let job = JobHandle::create_kill_on_close();
            if let Some(ref j) = job {
                if !j.assign_child(&child) {
                    warn!(run_id = %run_id, "Failed to assign security run process to Job Object");
                }
            }
            job.map(Arc::new)
        };

        let info = SecurityRunInfo {
            run_id: run_id.clone(),
            scope_id,
            tool: tool.to_string(),
            profile: profile.to_string(),
            target: target.to_string(),
            state: "running".to_string(),
            exit_code: None,
            output_path,
            started_at: Utc::now().to_rfc3339(),
            duration_secs: 0,
            error_message: None,
        };

        let stop_requested = Arc::new(AtomicBool::new(false));
        {
            let mut guard = self.runs.lock().expect("security run lock poisoned");
            guard.insert(
                run_id.clone(),
                SecurityRunEntry {
                    info: info.clone(),
                    lines: VecDeque::with_capacity(MAX_RUN_OUTPUT_LINES),
                    stop_requested: Arc::clone(&stop_requested),
                    #[cfg(target_os = "windows")]
                    job: job_arc.clone(),
                },
            );
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let runs_out = Arc::clone(&self.runs);
        let id_out = run_id.clone();
        let t_out = thread::spawn(move || {
            if let Some(p) = stdout_pipe {
                for line in BufReader::new(p).lines().map_while(Result::ok) {
                    push_run_line(&runs_out, &id_out, &redact_secrets(line.trim_end()));
                }
            }
        });

        let runs_err = Arc::clone(&self.runs);
        let id_err = run_id.clone();
        let t_err = thread::spawn(move || {
            if let Some(p) = stderr_pipe {
                for line in BufReader::new(p).lines().map_while(Result::ok) {
                    push_run_line(
                        &runs_err,
                        &id_err,
                        &format!("[stderr] {}", redact_secrets(line.trim_end())),
                    );
                }
            }
        });

        let runs_wait = Arc::clone(&self.runs);
        let id_wait = run_id.clone();
        let started_clock = Instant::now();
        thread::Builder::new()
            .name(format!("nexus-sec-{}", &run_id[..8]))
            .spawn(move || {
                let mut timed_out = false;
                let status = loop {
                    if stop_requested.load(Ordering::SeqCst) {
                        let _ = child.kill();
                        break child.wait().ok();
                    }
                    match child.try_wait() {
                        Ok(Some(st)) => break Some(st),
                        Ok(None) => {
                            if started_clock.elapsed().as_secs() >= timeout_secs {
                                timed_out = true;
                                #[cfg(target_os = "windows")]
                                if let Some(ref j) = job_arc {
                                    j.terminate();
                                }
                                let _ = child.kill();
                                break child.wait().ok();
                            }
                            thread::sleep(Duration::from_millis(120));
                        }
                        Err(_) => break None,
                    }
                };
                let _ = t_out.join();
                let _ = t_err.join();

                let manual_stop = stop_requested.load(Ordering::SeqCst);
                let final_state = if manual_stop || timed_out {
                    "stopped".to_string()
                } else if status.as_ref().map(|s| s.success()).unwrap_or(false) {
                    "completed".to_string()
                } else {
                    "failed".to_string()
                };

                if let Ok(mut guard) = runs_wait.lock() {
                    if let Some(entry) = guard.get_mut(&id_wait) {
                        entry.info.state = final_state.clone();
                        entry.info.exit_code = status.and_then(|s| s.code());
                        entry.info.duration_secs = started_clock.elapsed().as_secs();
                        if timed_out {
                            entry.info.error_message = Some(format!(
                                "Eksekusi otomatis dihentikan setelah batas waktu {timeout_secs} detik."
                            ));
                        }
                        #[cfg(target_os = "windows")]
                        {
                            entry.job = None;
                        }
                    }
                }
                info!(run_id = %id_wait, state = %final_state, "Security run exited");
            })?;

        Ok(info)
    }
}

impl Drop for SecurityJobSupervisor {
    fn drop(&mut self) {
        self.emergency_stop_all();
    }
}

fn push_run_line(runs: &Arc<Mutex<HashMap<String, SecurityRunEntry>>>, run_id: &str, line: &str) {
    if line.is_empty() {
        return;
    }
    if let Ok(mut guard) = runs.lock() {
        if let Some(entry) = guard.get_mut(run_id) {
            if entry.lines.len() >= MAX_RUN_OUTPUT_LINES {
                entry.lines.pop_front();
            }
            entry.lines.push_back(line.to_string());
        }
    }
}

fn validate_port_spec(raw: &str) -> Result<String, SecurityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(SecurityError::InvalidInput(
            "Daftar port kustom wajib diisi (contoh: 80,443,8080-8090).".to_string(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ',' | '-'))
    {
        return Err(SecurityError::InvalidInput(
            "Format port kustom hanya boleh angka, koma (,), atau tanda hubung (-).".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn blocks_nmap_before_spawn_without_confirmation_or_when_out_of_scope() {
        let sup = SecurityJobSupervisor::new();
        let scope = SecurityScopeRecord {
            id: "s".to_string(),
            workspace_id: None,
            name: "Local Only".to_string(),
            lab_profile: "localhost".to_string(),
            authorization_type: "owned_lab".to_string(),
            authorization_ref: "Owned local".to_string(),
            target_allowlist: vec!["127.0.0.1".to_string()],
            exclusions: vec![],
            permitted_tests: vec!["nmap_inventory".to_string()],
            time_window_start: String::new(),
            time_window_end: String::new(),
            max_rate_per_sec: 5,
            notes: String::new(),
            created_at: String::new(),
            updated_at: String::new(),
        };

        let no_confirm = sup.start_nmap_inventory(
            &scope,
            StartNmapRequest {
                scope_id: "s".to_string(),
                target: "127.0.0.1".to_string(),
                profile: "host_discovery".to_string(),
                custom_ports: None,
                confirmed_by_user: false,
            },
            &HashMap::new(),
            &env::temp_dir(),
        );
        assert!(matches!(
            no_confirm,
            Err(SecurityError::ConfirmationRequired)
        ));

        let bad_target = sup.start_nmap_inventory(
            &scope,
            StartNmapRequest {
                scope_id: "s".to_string(),
                target: "10.0.0.99".to_string(),
                profile: "host_discovery".to_string(),
                custom_ports: None,
                confirmed_by_user: true,
            },
            &HashMap::new(),
            &env::temp_dir(),
        );
        assert!(matches!(bad_target, Err(SecurityError::ScopeDenied(_))));
    }
}
