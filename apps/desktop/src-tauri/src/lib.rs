mod shell_integration;

use nexus_ai::{
    prompts::{self, AiContextItem, AiContextPreview},
    provider::{self, AiChatRequest, AiChatResponse},
};
use nexus_core::{
    built_in_command_registry, detect_shell_profiles, get_environment_summary, EnvironmentSummary,
    NexusCommandMeta, ProfileAvailability, ShellKind, ShellProfile,
};
use nexus_dev::credentials;
use nexus_dev::files::{self, FileReadResult, WorkspaceEntry};
use nexus_dev::git::{self, GitCommitEntry, GitStatusSummary};
use nexus_dev::runtimes::{self, ContainerInfo, RuntimeToolInfo};
use nexus_extensions::host::{self as ext_host, ExtensionRunResult};
use nexus_logs::{LogLineItem, LogPollResponse, LogSourceSummary, LogTailResponse};
use nexus_network::{
    adapters::{self, NetworkAdapter},
    diagnostics::{self, DiagnosticResult, DnsLookupResult},
    ports::{self, NetworkPortEntry},
    tshark::{
        self, CaptureFileEntry, CapturePollResponse, CaptureSessionInfo, CaptureSupervisor,
        PcapInspectionResult, TSharkStatus,
    },
};
use nexus_process::{read_task_output_tail, RunTaskRequest, TaskSupervisor};
use nexus_security::{
    adapters::{
        SecurityJobSupervisor, SecurityRunInfo, SecurityRunPollResponse, StartMitmproxyRequest,
        StartNmapRequest, StartZapRequest,
    },
    passive::{self, HttpSecurityHeaderReport, TlsCertReport},
    scope::validate_scope_definition,
    tools::{self, SecurityToolInfo},
};
use nexus_store::{
    AiProviderRecord, AiUsageRecord, ApprovedLogSource, CheckpointRecord, CommandRecord,
    ExtensionLogRecord, ExtensionRecord, HistoryQuery, LogBookmark, NewAiProvider, NewAiUsageLog,
    NewSecurityAuditLog, NewSecurityFinding, NewSecurityScope, NewSshProfile, NexusStore,
    SecurityAuditRecord, SecurityFindingRecord, SecurityScopeRecord, SnippetRecord,
    SshProfileRecord, StoreStats, TaskRecord, Workspace,
};
use nexus_terminal::{SessionOptions, TerminalManager, TerminalSessionInfo};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};
use tracing::info;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    terminal_manager: Arc<TerminalManager>,
    task_supervisor: Arc<TaskSupervisor>,
    capture_supervisor: Arc<CaptureSupervisor>,
    security_supervisor: Arc<SecurityJobSupervisor>,
    store: Arc<NexusStore>,
    data_dir: PathBuf,
    session_watchers: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SshProfileView {
    id: String,
    name: String,
    host: String,
    port: u16,
    username: String,
    auth_mode: String,
    key_path: String,
    notes: String,
    created_at: String,
    updated_at: String,
    has_stored_secret: bool,
}

impl From<SshProfileRecord> for SshProfileView {
    fn from(r: SshProfileRecord) -> Self {
        let has_stored_secret = credentials::has_secret("ssh", &r.id);
        Self {
            id: r.id,
            name: r.name,
            host: r.host,
            port: r.port,
            username: r.username,
            auth_mode: r.auth_mode,
            key_path: r.key_path,
            notes: r.notes,
            created_at: r.created_at,
            updated_at: r.updated_at,
            has_stored_secret,
        }
    }
}

fn resolve_workspace_root(state: &AppState, workspace_id: &str) -> Result<String, String> {
    let list = state.store.list_workspaces().map_err(|e| e.to_string())?;
    list.into_iter()
        .find(|w| w.id == workspace_id)
        .map(|w| w.root_path)
        .ok_or_else(|| format!("Workspace '{workspace_id}' tidak ditemukan."))
}

fn strip_verbatim_prefix(path: &Path) -> String {
    let s = path.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn canonicalize_existing_file(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Path file wajib diisi.".to_string());
    }
    let p = Path::new(trimmed);
    if !p.is_file() {
        return Err(format!("File tidak ditemukan: {trimmed}"));
    }
    fs::canonicalize(p).map_err(|e| format!("Gagal memverifikasi path '{trimmed}': {e}"))
}

fn is_path_inside_dir(candidate_canon: &Path, dir: &Path) -> bool {
    let Ok(dir_canon) = fs::canonicalize(dir) else {
        return false;
    };
    candidate_canon.starts_with(&dir_canon)
}

fn is_allowed_workspace_log_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "log" | "txt" | "out" | "err" | "json" | "jsonl" | "trace" | "csv"
            )
        })
        .unwrap_or(false)
}

fn is_allowed_pcap_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| matches!(ext.to_ascii_lowercase().as_str(), "pcap" | "pcapng" | "cap"))
        .unwrap_or(false)
}

fn resolve_allowed_log_path(state: &AppState, raw_path: &str) -> Result<PathBuf, String> {
    let canon = canonicalize_existing_file(raw_path)?;

    if is_path_inside_dir(&canon, &state.data_dir.join("transcripts"))
        || is_path_inside_dir(&canon, &state.data_dir.join("task-outputs"))
        || is_path_inside_dir(&canon, &state.data_dir.join("exports"))
    {
        return Ok(canon);
    }

    if let Ok(approved) = state.store.list_approved_log_sources() {
        for src in approved {
            if let Ok(src_canon) = fs::canonicalize(&src.path) {
                if src_canon == canon {
                    return Ok(canon);
                }
            }
        }
    }

    if is_allowed_workspace_log_ext(&canon) {
        if let Ok(workspaces) = state.store.list_workspaces() {
            for ws in workspaces {
                if is_path_inside_dir(&canon, Path::new(&ws.root_path)) {
                    return Ok(canon);
                }
            }
        }
    }

    Err(format!(
        "Akses log ditolak: '{}' bukan log internal NEXUS, file workspace yang diizinkan, atau sumber yang disetujui.",
        strip_verbatim_prefix(&canon)
    ))
}

fn resolve_allowed_pcap_path(state: &AppState, raw_path: &str) -> Result<PathBuf, String> {
    let canon = canonicalize_existing_file(raw_path)?;
    if !is_allowed_pcap_ext(&canon) {
        return Err("File PCAP harus berekstensi .pcap, .pcapng, atau .cap.".to_string());
    }

    if is_path_inside_dir(&canon, &state.data_dir.join("captures")) {
        return Ok(canon);
    }

    if let Ok(approved) = state.store.list_approved_log_sources() {
        for src in approved {
            if let Ok(src_canon) = fs::canonicalize(&src.path) {
                if src_canon == canon {
                    return Ok(canon);
                }
            }
        }
    }

    if let Ok(workspaces) = state.store.list_workspaces() {
        for ws in workspaces {
            if is_path_inside_dir(&canon, Path::new(&ws.root_path)) {
                return Ok(canon);
            }
        }
    }

    Err(format!(
        "Akses file PCAP ditolak: '{}' tidak berada di folder captures NEXUS, workspace, atau daftar file yang disetujui.",
        strip_verbatim_prefix(&canon)
    ))
}

#[tauri::command]
fn get_environment_info() -> EnvironmentSummary {
    get_environment_summary()
}

#[tauri::command]
fn list_shell_profiles() -> Vec<ShellProfile> {
    detect_shell_profiles()
}

#[tauri::command]
fn list_nexus_commands() -> Vec<NexusCommandMeta> {
    built_in_command_registry()
}

#[tauri::command]
fn list_active_sessions(state: State<'_, AppState>) -> Vec<TerminalSessionInfo> {
    state.terminal_manager.list_sessions()
}

#[tauri::command]
fn list_workspaces(state: State<'_, AppState>) -> Result<Vec<Workspace>, String> {
    state.store.list_workspaces().map_err(|e| e.to_string())
}

#[tauri::command]
fn create_workspace(
    state: State<'_, AppState>,
    name: String,
    root_path: String,
    description: String,
) -> Result<Workspace, String> {
    state
        .store
        .create_workspace(&name, &root_path, &description)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_workspace(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.store.delete_workspace(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_active_workspace_id(state: State<'_, AppState>) -> Result<Option<String>, String> {
    let raw = state
        .store
        .get_setting("active_workspace_id")
        .map_err(|e| e.to_string())?;
    Ok(raw.and_then(|s| serde_json::from_str::<String>(&s).ok()))
}

#[tauri::command]
fn set_active_workspace_id(state: State<'_, AppState>, workspace_id: String) -> Result<(), String> {
    let json = serde_json::to_string(&workspace_id).map_err(|e| e.to_string())?;
    state
        .store
        .set_setting("active_workspace_id", &json)
        .map_err(|e| e.to_string())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn create_terminal_session(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    cwd: Option<String>,
    workspace_id: Option<String>,
    cols: u16,
    rows: u16,
    enable_transcript: Option<bool>,
    enable_shell_integration: Option<bool>,
) -> Result<TerminalSessionInfo, String> {
    let profiles = detect_shell_profiles();
    let profile = profiles
        .into_iter()
        .find(|p| p.id == profile_id)
        .ok_or_else(|| format!("Profil shell '{profile_id}' tidak dikenal."))?;

    let session_id = Uuid::new_v4().to_string();
    let transcript_enabled = enable_transcript.unwrap_or(false);
    let transcript_path = if transcript_enabled {
        Some(
            state
                .data_dir
                .join("transcripts")
                .join(format!("{session_id}.log")),
        )
    } else {
        None
    };

    let use_pwsh_hook = enable_shell_integration.unwrap_or(true)
        && matches!(
            profile.kind,
            ShellKind::WindowsPowerShell | ShellKind::PowerShell7
        );

    let mut extra_args = Vec::new();
    let mut extra_env = HashMap::new();
    let mut tracking_mode = "session_only".to_string();
    let mut events_file_for_watch: Option<PathBuf> = None;

    if use_pwsh_hook {
        if let Ok(init_script) = shell_integration::ensure_pwsh_init_script(&state.data_dir) {
            let sessions_dir = state.data_dir.join("sessions");
            let _ = fs::create_dir_all(&sessions_dir);
            let ev_file = sessions_dir.join(format!("{session_id}.events.jsonl"));
            extra_args.push("-NoExit".to_string());
            extra_args.push("-ExecutionPolicy".to_string());
            extra_args.push("Bypass".to_string());
            extra_args.push("-File".to_string());
            extra_args.push(init_script.to_string_lossy().to_string());
            extra_env.insert(
                "NEXUS_INTEGRATION_FILE".to_string(),
                ev_file.to_string_lossy().to_string(),
            );
            extra_env.insert("NEXUS_SESSION_ID".to_string(), session_id.clone());
            tracking_mode = "powershell_integration".to_string();
            events_file_for_watch = Some(ev_file);
        }
    }

    let tr_str_pre = transcript_path
        .as_ref()
        .map(|p| p.to_string_lossy().to_string());
    let _ = state.store.record_session_start(
        &session_id,
        workspace_id.as_deref(),
        &profile.id,
        &profile.name,
        cwd.as_deref().unwrap_or(""),
        tr_str_pre.as_deref(),
    );

    let stop_watch = Arc::new(AtomicBool::new(false));
    if let Some(ev_file) = events_file_for_watch {
        if let Ok(mut guard) = state.session_watchers.lock() {
            guard.insert(session_id.clone(), Arc::clone(&stop_watch));
        }
        let app_hist = app.clone();
        shell_integration::spawn_session_event_watcher(
            ev_file,
            session_id.clone(),
            workspace_id,
            Arc::clone(&state.store),
            Arc::clone(&stop_watch),
            move || {
                let _ = app_hist.emit("history://updated", ());
            },
        );
    }

    let app_out = app.clone();
    let app_exit = app;
    let store_exit = Arc::clone(&state.store);
    let watchers_exit = Arc::clone(&state.session_watchers);

    let session = state
        .terminal_manager
        .create_session(
            &profile,
            SessionOptions {
                session_id_override: Some(session_id.clone()),
                requested_cwd: cwd,
                cols,
                rows,
                extra_args,
                extra_env,
                transcript_path,
                tracking_mode,
            },
            move |ev| {
                let _ = app_out.emit("terminal://output", ev);
            },
            move |ev| {
                if let Ok(mut guard) = watchers_exit.lock() {
                    if let Some(flag) = guard.remove(&ev.session_id) {
                        flag.store(true, Ordering::SeqCst);
                    }
                }
                let final_state = if ev.reason.contains("pengguna") {
                    "closed"
                } else {
                    "exited"
                };
                let _ = store_exit.record_session_end(
                    &ev.session_id,
                    ev.exit_code.map(i64::from),
                    final_state,
                );
                let _ = app_exit.emit("terminal://exit", ev);
            },
        )
        .map_err(|e| {
            stop_watch.store(true, Ordering::SeqCst);
            let _ = state.store.record_session_end(&session_id, None, "failed");
            e.to_string()
        })?;

    Ok(session)
}

#[tauri::command]
fn toggle_session_transcript(
    state: State<'_, AppState>,
    session_id: String,
    enabled: bool,
) -> Result<TerminalSessionInfo, String> {
    let path = if enabled {
        Some(
            state
                .data_dir
                .join("transcripts")
                .join(format!("{session_id}.log")),
        )
    } else {
        None
    };
    let info = state
        .terminal_manager
        .set_session_transcript(&session_id, path.clone())
        .map_err(|e| e.to_string())?;
    let p_str = path.map(|p| p.to_string_lossy().to_string());
    let _ = state
        .store
        .set_session_transcript_path(&session_id, p_str.as_deref());
    Ok(info)
}

#[tauri::command]
fn write_terminal_input(
    state: State<'_, AppState>,
    session_id: String,
    data: String,
) -> Result<(), String> {
    state
        .terminal_manager
        .write_input(&session_id, &data)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn resize_terminal_session(
    state: State<'_, AppState>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    state
        .terminal_manager
        .resize_session(&session_id, cols, rows)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn send_terminal_interrupt(state: State<'_, AppState>, session_id: String) -> Result<(), String> {
    state
        .terminal_manager
        .send_interrupt(&session_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn close_terminal_session(state: State<'_, AppState>, session_id: String) -> Result<(), String> {
    if let Ok(mut guard) = state.session_watchers.lock() {
        if let Some(flag) = guard.remove(&session_id) {
            flag.store(true, Ordering::SeqCst);
        }
    }
    state
        .terminal_manager
        .close_session(&session_id)
        .map_err(|e| e.to_string())
}

// --- History, Checkpoints, Snippets & Tasks (Milestone 2) ---
#[tauri::command]
fn search_command_history(
    state: State<'_, AppState>,
    query: HistoryQuery,
) -> Result<Vec<CommandRecord>, String> {
    state
        .store
        .search_command_records(query)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn toggle_history_bookmark(state: State<'_, AppState>, record_id: String) -> Result<bool, String> {
    state
        .store
        .toggle_command_bookmark(&record_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn update_history_note(
    state: State<'_, AppState>,
    record_id: String,
    note: String,
) -> Result<(), String> {
    state
        .store
        .update_command_note(&record_id, &note)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_store_stats(state: State<'_, AppState>) -> Result<StoreStats, String> {
    state.store.get_stats().map_err(|e| e.to_string())
}

#[tauri::command]
fn export_session_report(
    state: State<'_, AppState>,
    workspace_id: Option<String>,
) -> Result<String, String> {
    let md = state
        .store
        .export_session_markdown(workspace_id.as_deref())
        .map_err(|e| e.to_string())?;
    let exports_dir = state.data_dir.join("exports");
    fs::create_dir_all(&exports_dir).map_err(|e| e.to_string())?;
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let file_path = exports_dir.join(format!("nexus-report-{stamp}.md"));
    fs::write(&file_path, md.as_bytes()).map_err(|e| e.to_string())?;
    Ok(file_path.to_string_lossy().to_string())
}

#[tauri::command]
fn create_checkpoint(
    state: State<'_, AppState>,
    workspace_id: Option<String>,
    title: String,
    notes: String,
    related_record_ids: Vec<String>,
) -> Result<CheckpointRecord, String> {
    state
        .store
        .create_checkpoint(workspace_id.as_deref(), &title, &notes, related_record_ids)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_checkpoints(
    state: State<'_, AppState>,
    workspace_id: Option<String>,
) -> Result<Vec<CheckpointRecord>, String> {
    state
        .store
        .list_checkpoints(workspace_id.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_checkpoint(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .store
        .delete_checkpoint(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn create_snippet(
    state: State<'_, AppState>,
    name: String,
    command_template: String,
    shell_profile: String,
    tags: Vec<String>,
) -> Result<SnippetRecord, String> {
    state
        .store
        .create_snippet(&name, &command_template, &shell_profile, tags)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_snippets(state: State<'_, AppState>) -> Result<Vec<SnippetRecord>, String> {
    state.store.list_snippets().map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_snippet(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.store.delete_snippet(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn start_task(
    app: AppHandle,
    state: State<'_, AppState>,
    request: RunTaskRequest,
) -> Result<TaskRecord, String> {
    let output_dir = state.data_dir.join("task-outputs");
    let app_out = app.clone();
    let app_status = app;
    state
        .task_supervisor
        .start_task(
            Arc::clone(&state.store),
            &output_dir,
            request,
            move |ev| {
                let _ = app_out.emit("task://output", ev);
            },
            move |ev| {
                let _ = app_status.emit("task://status", ev);
                let _ = app_status.emit("history://updated", ());
            },
        )
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_task(state: State<'_, AppState>, task_id: String) -> Result<(), String> {
    state
        .task_supervisor
        .cancel_task(&task_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_tasks(
    state: State<'_, AppState>,
    workspace_id: Option<String>,
) -> Result<Vec<TaskRecord>, String> {
    state
        .store
        .list_tasks(workspace_id.as_deref(), 100)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn read_task_output(state: State<'_, AppState>, task_id: String) -> Result<String, String> {
    let tasks = state
        .store
        .list_tasks(None, 200)
        .map_err(|e| e.to_string())?;
    let found = tasks
        .into_iter()
        .find(|t| t.id == task_id)
        .ok_or_else(|| format!("Task '{task_id}' tidak ditemukan."))?;
    let Some(path) = found.output_ref else {
        return Ok(String::new());
    };
    read_task_output_tail(&path, 400).map_err(|e| e.to_string())
}

// --- Workspace Files, Git, Runtimes & SSH Profiles (Milestone 3) ---
#[tauri::command]
fn list_workspace_entries(
    state: State<'_, AppState>,
    workspace_id: String,
    relative_subdir: String,
) -> Result<Vec<WorkspaceEntry>, String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    files::list_entries(&root, &relative_subdir).map_err(|e| e.to_string())
}

#[tauri::command]
fn read_workspace_file(
    state: State<'_, AppState>,
    workspace_id: String,
    relative_path: String,
) -> Result<FileReadResult, String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    files::read_file_text(&root, &relative_path).map_err(|e| e.to_string())
}

#[tauri::command]
fn write_workspace_file(
    state: State<'_, AppState>,
    workspace_id: String,
    relative_path: String,
    content: String,
) -> Result<(), String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    files::write_file_text(&root, &relative_path, &content).map_err(|e| e.to_string())
}

#[tauri::command]
fn create_workspace_entry(
    state: State<'_, AppState>,
    workspace_id: String,
    relative_path: String,
    is_dir: bool,
) -> Result<(), String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    files::create_entry(&root, &relative_path, is_dir).map_err(|e| e.to_string())
}

#[tauri::command]
fn rename_workspace_entry(
    state: State<'_, AppState>,
    workspace_id: String,
    old_relative_path: String,
    new_relative_path: String,
) -> Result<(), String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    files::rename_entry(&root, &old_relative_path, &new_relative_path).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_workspace_entry(
    state: State<'_, AppState>,
    workspace_id: String,
    relative_path: String,
) -> Result<(), String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    files::delete_entry(&root, &relative_path).map_err(|e| e.to_string())
}

#[tauri::command]
fn git_get_status(
    state: State<'_, AppState>,
    workspace_id: String,
) -> Result<GitStatusSummary, String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    Ok(git::get_status(&root))
}

#[tauri::command]
fn git_get_diff(
    state: State<'_, AppState>,
    workspace_id: String,
    relative_path: Option<String>,
    staged: bool,
) -> Result<String, String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    git::get_diff(&root, relative_path.as_deref(), staged).map_err(|e| e.to_string())
}

#[tauri::command]
fn git_get_log(
    state: State<'_, AppState>,
    workspace_id: String,
    limit: usize,
) -> Result<Vec<GitCommitEntry>, String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    git::get_log(&root, limit).map_err(|e| e.to_string())
}

#[tauri::command]
fn git_stage_file(
    state: State<'_, AppState>,
    workspace_id: String,
    relative_path: String,
    stage: bool,
) -> Result<(), String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    git::stage_file(&root, &relative_path, stage).map_err(|e| e.to_string())
}

#[tauri::command]
fn git_commit(
    state: State<'_, AppState>,
    workspace_id: String,
    message: String,
) -> Result<String, String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    git::commit(&root, &message).map_err(|e| e.to_string())
}

#[tauri::command]
fn git_checkout_branch(
    state: State<'_, AppState>,
    workspace_id: String,
    branch: String,
) -> Result<String, String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    git::checkout_branch(&root, &branch).map_err(|e| e.to_string())
}

#[tauri::command]
fn git_stash(
    state: State<'_, AppState>,
    workspace_id: String,
    action: String,
) -> Result<String, String> {
    let root = resolve_workspace_root(&state, &workspace_id)?;
    git::stash_action(&root, &action).map_err(|e| e.to_string())
}

#[tauri::command]
fn detect_runtimes() -> Vec<RuntimeToolInfo> {
    runtimes::detect_runtimes()
}

#[tauri::command]
fn check_containers() -> ContainerInfo {
    runtimes::check_containers()
}

#[tauri::command]
fn list_ssh_profiles(state: State<'_, AppState>) -> Result<Vec<SshProfileView>, String> {
    let rows = state.store.list_ssh_profiles().map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(SshProfileView::from).collect())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn create_ssh_profile(
    state: State<'_, AppState>,
    name: String,
    host: String,
    port: u16,
    username: String,
    auth_mode: String,
    key_path: String,
    notes: String,
    secret_opt: Option<String>,
) -> Result<SshProfileView, String> {
    let rec = state
        .store
        .create_ssh_profile(NewSshProfile {
            name,
            host,
            port,
            username,
            auth_mode,
            key_path,
            notes,
        })
        .map_err(|e| e.to_string())?;
    if let Some(secret) = secret_opt.filter(|s| !s.is_empty()) {
        if let Err(e) = credentials::store_secret("ssh", &rec.id, &rec.username, &secret) {
            let _ = state.store.delete_ssh_profile(&rec.id);
            return Err(e.to_string());
        }
    }
    Ok(SshProfileView::from(rec))
}

#[tauri::command]
fn delete_ssh_profile(state: State<'_, AppState>, id: String) -> Result<(), String> {
    credentials::delete_secret("ssh", &id).map_err(|e| e.to_string())?;
    state
        .store
        .delete_ssh_profile(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn update_ssh_secret(
    state: State<'_, AppState>,
    profile_id: String,
    secret: String,
) -> Result<(), String> {
    let profiles = state.store.list_ssh_profiles().map_err(|e| e.to_string())?;
    let prof = profiles
        .into_iter()
        .find(|p| p.id == profile_id)
        .ok_or_else(|| format!("Profil SSH '{profile_id}' tidak ditemukan."))?;
    credentials::store_secret("ssh", &prof.id, &prof.username, &secret).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_ssh_secret(profile_id: String) -> Result<(), String> {
    credentials::delete_secret("ssh", &profile_id).map_err(|e| e.to_string())
}

#[tauri::command]
fn launch_ssh_session(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    workspace_id: Option<String>,
    cols: u16,
    rows: u16,
) -> Result<TerminalSessionInfo, String> {
    let ssh_tool = runtimes::detect_runtimes()
        .into_iter()
        .find(|r| r.id == "ssh" && r.installed)
        .ok_or_else(|| "OpenSSH Client (ssh.exe) tidak ditemukan di sistem ini.".to_string())?;

    let ssh_profiles = state.store.list_ssh_profiles().map_err(|e| e.to_string())?;
    let ssh = ssh_profiles
        .into_iter()
        .find(|p| p.id == profile_id)
        .ok_or_else(|| format!("Profil SSH '{profile_id}' tidak ditemukan."))?;

    let ssh_shell_profile = ShellProfile {
        id: format!("ssh:{}", ssh.id),
        name: format!("SSH: {}", ssh.name),
        kind: ShellKind::Cmd,
        executable_path: ssh_tool.path,
        default_args: Vec::new(),
        availability: ProfileAvailability::Available,
        status_detail: format!("{}@{}:{}", ssh.username, ssh.host, ssh.port),
        recommended: false,
    };

    let mut extra_args = vec!["-p".to_string(), ssh.port.to_string()];
    if !ssh.key_path.trim().is_empty() {
        extra_args.push("-i".to_string());
        extra_args.push(ssh.key_path.trim().to_string());
    }
    extra_args.push(format!("{}@{}", ssh.username, ssh.host));

    let session_id = Uuid::new_v4().to_string();
    let _ = state.store.record_session_start(
        &session_id,
        workspace_id.as_deref(),
        &ssh_shell_profile.id,
        &ssh_shell_profile.name,
        "",
        None,
    );

    let app_out = app.clone();
    let app_exit = app;
    let store_exit = Arc::clone(&state.store);

    state
        .terminal_manager
        .create_session(
            &ssh_shell_profile,
            SessionOptions {
                session_id_override: Some(session_id.clone()),
                requested_cwd: None,
                cols,
                rows,
                extra_args,
                tracking_mode: "session_only".to_string(),
                ..Default::default()
            },
            move |ev| {
                let _ = app_out.emit("terminal://output", ev);
            },
            move |ev| {
                let _ = store_exit.record_session_end(
                    &ev.session_id,
                    ev.exit_code.map(i64::from),
                    "exited",
                );
                let _ = app_exit.emit("terminal://exit", ev);
            },
        )
        .map_err(|e| {
            let _ = state.store.record_session_end(&session_id, None, "failed");
            e.to_string()
        })
}

fn collect_workspace_files_by_ext(root: &Path, want_pcap: bool, limit: usize) -> Vec<PathBuf> {
    let mut results = Vec::new();
    let candidate_dirs = [
        root.to_path_buf(),
        root.join("logs"),
        root.join("log"),
        root.join("captures"),
    ];
    for dir in candidate_dirs {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let matches_ext = if want_pcap {
                is_allowed_pcap_ext(&path)
            } else {
                is_allowed_workspace_log_ext(&path)
            };
            if matches_ext {
                results.push(path);
                if results.len() >= limit {
                    return results;
                }
            }
        }
    }
    results
}

#[tauri::command]
fn list_log_sources(state: State<'_, AppState>) -> Result<Vec<LogSourceSummary>, String> {
    let mut sources = nexus_logs::list_nexus_internal_logs(&state.data_dir);
    let mut seen: HashSet<PathBuf> = sources
        .iter()
        .filter_map(|s| fs::canonicalize(&s.path).ok())
        .collect();

    if let Ok(approved) = state.store.list_approved_log_sources() {
        for src in approved {
            if src.kind == "pcap" {
                continue;
            }
            let p = PathBuf::from(&src.path);
            let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            seen.insert(canon);
            let (size_bytes, modified_at) = match fs::metadata(&p) {
                Ok(m) => {
                    let mod_str = m
                        .modified()
                        .ok()
                        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
                        .unwrap_or_else(|| src.created_at.clone());
                    (m.len(), mod_str)
                }
                Err(_) => (0, src.created_at.clone()),
            };
            sources.push(LogSourceSummary {
                id: src.id,
                name: format!("[Disetujui] {}", src.name),
                path: src.path,
                kind: "approved".to_string(),
                size_bytes,
                modified_at,
            });
        }
    }

    if let Ok(workspaces) = state.store.list_workspaces() {
        for ws in workspaces {
            for p in collect_workspace_files_by_ext(Path::new(&ws.root_path), false, 20) {
                let Ok(canon) = fs::canonicalize(&p) else {
                    continue;
                };
                if !seen.insert(canon.clone()) {
                    continue;
                }
                if let Ok(m) = fs::metadata(&canon) {
                    let clean_path = strip_verbatim_prefix(&canon);
                    let fname = canon
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| clean_path.clone());
                    let mod_str = m
                        .modified()
                        .ok()
                        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
                        .unwrap_or_default();
                    sources.push(LogSourceSummary {
                        id: clean_path.clone(),
                        name: format!("[{}] {fname}", ws.name),
                        path: clean_path,
                        kind: "workspace_log".to_string(),
                        size_bytes: m.len(),
                        modified_at: mod_str,
                    });
                }
            }
        }
    }

    sources.sort_by(|a, b| b.modified_at.cmp(&a.modified_at));
    Ok(sources)
}

#[tauri::command]
fn list_approved_log_sources(state: State<'_, AppState>) -> Result<Vec<ApprovedLogSource>, String> {
    state
        .store
        .list_approved_log_sources()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn approve_log_file(
    state: State<'_, AppState>,
    name: Option<String>,
    path: String,
    kind: Option<String>,
) -> Result<ApprovedLogSource, String> {
    let canon = canonicalize_existing_file(&path)?;
    let selected_kind = kind
        .as_deref()
        .map(str::trim)
        .filter(|k| matches!(*k, "file" | "pcap"))
        .unwrap_or_else(|| {
            if is_allowed_pcap_ext(&canon) {
                "pcap"
            } else {
                "file"
            }
        });
    if selected_kind == "pcap" && !is_allowed_pcap_ext(&canon) {
        return Err("File PCAP harus berekstensi .pcap, .pcapng, atau .cap.".to_string());
    }

    let clean_path = strip_verbatim_prefix(&canon);
    let display_name = name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            canon
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| clean_path.clone())
        });

    state
        .store
        .add_approved_log_source(&display_name, &clean_path, selected_kind)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn remove_approved_log_source(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .store
        .remove_approved_log_source(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn tail_log_file(
    state: State<'_, AppState>,
    path: String,
    max_lines: Option<usize>,
) -> Result<LogTailResponse, String> {
    let allowed = resolve_allowed_log_path(&state, &path)?;
    nexus_logs::read_log_tail(&allowed, max_lines.unwrap_or(200)).map_err(|e| e.to_string())
}

#[tauri::command]
fn poll_log_file(
    state: State<'_, AppState>,
    path: String,
    from_offset: u64,
    starting_line_num: usize,
) -> Result<LogPollResponse, String> {
    let allowed = resolve_allowed_log_path(&state, &path)?;
    nexus_logs::poll_log_append(&allowed, from_offset, starting_line_num).map_err(|e| e.to_string())
}

#[tauri::command]
fn search_log_file(
    state: State<'_, AppState>,
    path: String,
    query: String,
    severity_filter: Option<String>,
    max_matches: Option<usize>,
) -> Result<Vec<LogLineItem>, String> {
    let allowed = resolve_allowed_log_path(&state, &path)?;
    nexus_logs::search_log_stream(
        &allowed,
        &query,
        severity_filter.as_deref(),
        max_matches.unwrap_or(300),
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_log_bookmarks(
    state: State<'_, AppState>,
    source_path: Option<String>,
) -> Result<Vec<LogBookmark>, String> {
    state
        .store
        .list_log_bookmarks(source_path.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn add_log_bookmark(
    state: State<'_, AppState>,
    source_path: String,
    line_number: usize,
    line_preview: String,
    note: String,
) -> Result<LogBookmark, String> {
    let _ = resolve_allowed_log_path(&state, &source_path)?;
    state
        .store
        .add_log_bookmark(&source_path, line_number, &line_preview, &note)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_log_bookmark(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .store
        .delete_log_bookmark(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn cleanup_nexus_logs(state: State<'_, AppState>, max_age_days: u64) -> Result<usize, String> {
    nexus_logs::cleanup_old_nexus_logs(&state.data_dir, max_age_days).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_filtered_log(
    state: State<'_, AppState>,
    lines: Vec<LogLineItem>,
) -> Result<String, String> {
    let path = nexus_logs::export_filtered_lines(&state.data_dir.join("exports"), &lines)
        .map_err(|e| e.to_string())?;
    Ok(strip_verbatim_prefix(&path))
}

#[tauri::command]
fn read_windows_event_log(channel: String, count: Option<usize>) -> Result<String, String> {
    nexus_logs::read_windows_event_log(&channel, count.unwrap_or(20)).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_network_adapters() -> Result<Vec<NetworkAdapter>, String> {
    adapters::list_network_adapters().map_err(|e| e.to_string())
}

#[tauri::command]
fn list_network_ports() -> Result<Vec<NetworkPortEntry>, String> {
    ports::list_network_ports().map_err(|e| e.to_string())
}

#[tauri::command]
fn network_ping(target: String, count: Option<u32>) -> Result<DiagnosticResult, String> {
    diagnostics::run_ping(&target, count.unwrap_or(4)).map_err(|e| e.to_string())
}

#[tauri::command]
fn network_dns_lookup(target: String) -> Result<DnsLookupResult, String> {
    diagnostics::run_dns_lookup(&target).map_err(|e| e.to_string())
}

#[tauri::command]
fn network_traceroute(target: String, max_hops: Option<u32>) -> Result<DiagnosticResult, String> {
    diagnostics::run_traceroute(&target, max_hops.unwrap_or(15)).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_tshark_status() -> TSharkStatus {
    tshark::detect_tshark_status()
}

#[tauri::command]
fn inspect_pcap_file(
    state: State<'_, AppState>,
    path: String,
    display_filter: Option<String>,
    max_packets: Option<usize>,
) -> Result<PcapInspectionResult, String> {
    let allowed = resolve_allowed_pcap_path(&state, &path)?;
    tshark::inspect_pcap(
        &allowed,
        display_filter.as_deref(),
        max_packets.unwrap_or(300),
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn start_tshark_capture(
    state: State<'_, AppState>,
    interface_name: String,
    capture_filter: Option<String>,
    duration_secs: Option<u32>,
) -> Result<CaptureSessionInfo, String> {
    let captures_dir = state.data_dir.join("captures");
    state
        .capture_supervisor
        .start_capture(
            &captures_dir,
            &interface_name,
            capture_filter.as_deref(),
            duration_secs.unwrap_or(30),
        )
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn poll_tshark_capture(
    state: State<'_, AppState>,
    capture_id: String,
) -> Result<CapturePollResponse, String> {
    state
        .capture_supervisor
        .poll_capture(&capture_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn stop_tshark_capture(
    state: State<'_, AppState>,
    capture_id: String,
) -> Result<CaptureSessionInfo, String> {
    state
        .capture_supervisor
        .stop_capture(&capture_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_capture_files(state: State<'_, AppState>) -> Vec<CaptureFileEntry> {
    let mut list = tshark::list_capture_files(&state.data_dir.join("captures"));
    let mut seen: HashSet<PathBuf> = list
        .iter()
        .filter_map(|c| fs::canonicalize(&c.path).ok())
        .collect();

    if let Ok(approved) = state.store.list_approved_log_sources() {
        for src in approved {
            if src.kind != "pcap" {
                continue;
            }
            let p = PathBuf::from(&src.path);
            let Ok(canon) = fs::canonicalize(&p) else {
                continue;
            };
            if !seen.insert(canon) {
                continue;
            }
            if let Ok(meta) = fs::metadata(&p) {
                let mod_str = meta
                    .modified()
                    .ok()
                    .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
                    .unwrap_or_else(|| src.created_at.clone());
                list.push(CaptureFileEntry {
                    name: format!("[Disetujui] {}", src.name),
                    path: src.path,
                    size_bytes: meta.len(),
                    modified_at: mod_str,
                });
            }
        }
    }

    if let Ok(workspaces) = state.store.list_workspaces() {
        for ws in workspaces {
            for p in collect_workspace_files_by_ext(Path::new(&ws.root_path), true, 15) {
                let Ok(canon) = fs::canonicalize(&p) else {
                    continue;
                };
                if !seen.insert(canon.clone()) {
                    continue;
                }
                if let Ok(meta) = fs::metadata(&canon) {
                    let clean_path = strip_verbatim_prefix(&canon);
                    let fname = canon
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| clean_path.clone());
                    let mod_str = meta
                        .modified()
                        .ok()
                        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
                        .unwrap_or_default();
                    list.push(CaptureFileEntry {
                        name: format!("[{}] {fname}", ws.name),
                        path: clean_path,
                        size_bytes: meta.len(),
                        modified_at: mod_str,
                    });
                }
            }
        }
    }

    list
}

fn load_custom_security_tool_paths(store: &NexusStore) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for id in ["nmap", "zap", "mitmproxy"] {
        let key = format!("security_tool_path_{id}");
        if let Ok(Some(json_val)) = store.get_setting(&key) {
            if let Ok(path_str) = serde_json::from_str::<String>(&json_val) {
                if !path_str.trim().is_empty() {
                    map.insert(id.to_string(), path_str);
                }
            }
        }
    }
    map
}

#[tauri::command]
fn list_security_tools(state: State<'_, AppState>) -> Vec<SecurityToolInfo> {
    let custom = load_custom_security_tool_paths(&state.store);
    tools::detect_security_tools(&custom)
}

#[tauri::command]
fn set_security_tool_path(
    state: State<'_, AppState>,
    tool_id: String,
    path: String,
) -> Result<Vec<SecurityToolInfo>, String> {
    let validated = tools::validate_custom_tool_path(&tool_id, &path).map_err(|e| e.to_string())?;
    let key = format!("security_tool_path_{tool_id}");
    let json = serde_json::to_string(&validated).map_err(|e| e.to_string())?;
    state
        .store
        .set_setting(&key, &json)
        .map_err(|e| e.to_string())?;
    let _ = state.store.append_security_audit(NewSecurityAuditLog {
        scope_id: None,
        action: "tool_path_updated".to_string(),
        target: validated,
        tool: tool_id,
        confirmed_by_user: true,
        outcome: "saved".to_string(),
        details: "Custom executable path updated by user".to_string(),
    });
    Ok(list_security_tools(state))
}

#[tauri::command]
fn list_security_scopes(state: State<'_, AppState>) -> Result<Vec<SecurityScopeRecord>, String> {
    state
        .store
        .list_security_scopes()
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn create_security_scope(
    state: State<'_, AppState>,
    request: NewSecurityScope,
) -> Result<SecurityScopeRecord, String> {
    let validated = validate_scope_definition(&request).map_err(|e| e.to_string())?;
    let rec = state
        .store
        .create_security_scope(validated)
        .map_err(|e| e.to_string())?;
    let _ = state.store.append_security_audit(NewSecurityAuditLog {
        scope_id: Some(rec.id.clone()),
        action: "scope_created".to_string(),
        target: rec.target_allowlist.join(", "),
        tool: rec.lab_profile.clone(),
        confirmed_by_user: true,
        outcome: "created".to_string(),
        details: format!(
            "Auth: {} ({})",
            rec.authorization_type, rec.authorization_ref
        ),
    });
    Ok(rec)
}

#[tauri::command]
fn delete_security_scope(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let _ = state.store.append_security_audit(NewSecurityAuditLog {
        scope_id: None,
        action: "scope_deleted".to_string(),
        target: id.clone(),
        tool: "scope_manager".to_string(),
        confirmed_by_user: true,
        outcome: "deleted".to_string(),
        details: "Scope removed by user".to_string(),
    });
    state
        .store
        .delete_security_scope(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn run_passive_http_headers(
    state: State<'_, AppState>,
    scope_id: String,
    target_url: String,
) -> Result<HttpSecurityHeaderReport, String> {
    let scope = state
        .store
        .get_security_scope(&scope_id)
        .map_err(|e| e.to_string())?;
    let custom = load_custom_security_tool_paths(&state.store);
    match passive::inspect_http_security_headers(&scope, &target_url, &custom) {
        Ok(report) => {
            let _ = state.store.append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id),
                action: "passive_check".to_string(),
                target: report.target_url.clone(),
                tool: "http_headers".to_string(),
                confirmed_by_user: true,
                outcome: report.status_line.clone(),
                details: format!("Findings suggested: {}", report.suggested_findings.len()),
            });
            Ok(report)
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = state.store.append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id),
                action: "tool_blocked".to_string(),
                target: target_url,
                tool: "http_headers".to_string(),
                confirmed_by_user: true,
                outcome: "denied_or_failed".to_string(),
                details: msg.clone(),
            });
            Err(msg)
        }
    }
}

#[tauri::command]
fn run_passive_tls_check(
    state: State<'_, AppState>,
    scope_id: String,
    host: String,
    port: u16,
) -> Result<TlsCertReport, String> {
    let scope = state
        .store
        .get_security_scope(&scope_id)
        .map_err(|e| e.to_string())?;
    let custom = load_custom_security_tool_paths(&state.store);
    match passive::inspect_tls_certificate(&scope, &host, port, &custom) {
        Ok(report) => {
            let _ = state.store.append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id),
                action: "passive_check".to_string(),
                target: format!("{}:{}", report.target_host, report.port),
                tool: "tls_cert".to_string(),
                confirmed_by_user: true,
                outcome: if report.connected {
                    "connected"
                } else {
                    "no_cert"
                }
                .to_string(),
                details: report.protocol_summary.clone(),
            });
            Ok(report)
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = state.store.append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id),
                action: "tool_blocked".to_string(),
                target: format!("{host}:{port}"),
                tool: "tls_cert".to_string(),
                confirmed_by_user: true,
                outcome: "denied_or_failed".to_string(),
                details: msg.clone(),
            });
            Err(msg)
        }
    }
}

#[tauri::command]
fn start_nmap_inventory(
    state: State<'_, AppState>,
    request: StartNmapRequest,
) -> Result<SecurityRunInfo, String> {
    let scope = state
        .store
        .get_security_scope(&request.scope_id)
        .map_err(|e| e.to_string())?;
    let custom = load_custom_security_tool_paths(&state.store);
    let runs_dir = state.data_dir.join("security-runs");
    let target_copy = request.target.clone();
    let conf = request.confirmed_by_user;
    match state
        .security_supervisor
        .start_nmap_inventory(&scope, request, &custom, &runs_dir)
    {
        Ok(info) => {
            let _ = state.store.append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id),
                action: "tool_launched".to_string(),
                target: info.target.clone(),
                tool: format!("nmap:{}", info.profile),
                confirmed_by_user: conf,
                outcome: "running".to_string(),
                details: format!("Run ID {}", info.run_id),
            });
            Ok(info)
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = state.store.append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id),
                action: "tool_blocked".to_string(),
                target: target_copy,
                tool: "nmap".to_string(),
                confirmed_by_user: conf,
                outcome: "blocked_or_unavailable".to_string(),
                details: msg.clone(),
            });
            Err(msg)
        }
    }
}

#[tauri::command]
fn start_zap_baseline(
    state: State<'_, AppState>,
    request: StartZapRequest,
) -> Result<SecurityRunInfo, String> {
    let scope = state
        .store
        .get_security_scope(&request.scope_id)
        .map_err(|e| e.to_string())?;
    let custom = load_custom_security_tool_paths(&state.store);
    let exports_dir = state.data_dir.join("exports");
    let runs_dir = state.data_dir.join("security-runs");
    let target_copy = request.target_url.clone();
    let conf = request.confirmed_by_user;
    match state.security_supervisor.start_zap_baseline(
        &scope,
        request,
        &custom,
        &exports_dir,
        &runs_dir,
    ) {
        Ok(info) => {
            let _ = state.store.append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id),
                action: "tool_launched".to_string(),
                target: info.target.clone(),
                tool: "owasp_zap".to_string(),
                confirmed_by_user: conf,
                outcome: "running".to_string(),
                details: format!("Run ID {}", info.run_id),
            });
            Ok(info)
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = state.store.append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id),
                action: "tool_blocked".to_string(),
                target: target_copy,
                tool: "owasp_zap".to_string(),
                confirmed_by_user: conf,
                outcome: "blocked_or_unavailable".to_string(),
                details: msg.clone(),
            });
            Err(msg)
        }
    }
}

#[tauri::command]
fn start_mitmproxy_inspect(
    state: State<'_, AppState>,
    request: StartMitmproxyRequest,
) -> Result<SecurityRunInfo, String> {
    let scope = state
        .store
        .get_security_scope(&request.scope_id)
        .map_err(|e| e.to_string())?;
    let custom = load_custom_security_tool_paths(&state.store);
    let runs_dir = state.data_dir.join("security-runs");
    let port_copy = request.listen_port;
    let conf = request.confirmed_by_user;
    match state
        .security_supervisor
        .start_mitmproxy_inspect(&scope, request, &custom, &runs_dir)
    {
        Ok(info) => {
            let _ = state.store.append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id),
                action: "tool_launched".to_string(),
                target: info.target.clone(),
                tool: "mitmproxy".to_string(),
                confirmed_by_user: conf,
                outcome: "running".to_string(),
                details: format!("Run ID {}", info.run_id),
            });
            Ok(info)
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = state.store.append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id),
                action: "tool_blocked".to_string(),
                target: format!("127.0.0.1:{port_copy}"),
                tool: "mitmproxy".to_string(),
                confirmed_by_user: conf,
                outcome: "blocked_or_unavailable".to_string(),
                details: msg.clone(),
            });
            Err(msg)
        }
    }
}

#[tauri::command]
fn poll_security_run(
    state: State<'_, AppState>,
    run_id: String,
) -> Result<SecurityRunPollResponse, String> {
    state
        .security_supervisor
        .poll_run(&run_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn stop_security_run(
    state: State<'_, AppState>,
    run_id: String,
) -> Result<SecurityRunInfo, String> {
    let info = state
        .security_supervisor
        .stop_run(&run_id)
        .map_err(|e| e.to_string())?;
    let _ = state.store.append_security_audit(NewSecurityAuditLog {
        scope_id: Some(info.scope_id.clone()),
        action: "tool_stopped".to_string(),
        target: info.target.clone(),
        tool: info.tool.clone(),
        confirmed_by_user: true,
        outcome: "stopped".to_string(),
        details: format!("Run ID {}", info.run_id),
    });
    Ok(info)
}

#[tauri::command]
fn list_security_runs(state: State<'_, AppState>) -> Vec<SecurityRunInfo> {
    state.security_supervisor.list_runs()
}

#[tauri::command]
fn emergency_stop_security(state: State<'_, AppState>) -> usize {
    let sec_stopped = state.security_supervisor.emergency_stop_all();
    state.capture_supervisor.stop_all();
    state.task_supervisor.cancel_all();
    let _ = state.store.append_security_audit(NewSecurityAuditLog {
        scope_id: None,
        action: "emergency_stop".to_string(),
        target: "all_active_jobs".to_string(),
        tool: "emergency_stop".to_string(),
        confirmed_by_user: true,
        outcome: format!("stopped_{sec_stopped}_security_runs"),
        details: "Emergency stop invoked by user".to_string(),
    });
    sec_stopped
}

#[tauri::command]
fn list_security_findings(
    state: State<'_, AppState>,
    scope_id: Option<String>,
) -> Result<Vec<SecurityFindingRecord>, String> {
    state
        .store
        .list_security_findings(scope_id.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn create_security_finding(
    state: State<'_, AppState>,
    request: NewSecurityFinding,
) -> Result<SecurityFindingRecord, String> {
    let rec = state
        .store
        .create_security_finding(request)
        .map_err(|e| e.to_string())?;
    let _ = state.store.append_security_audit(NewSecurityAuditLog {
        scope_id: Some(rec.scope_id.clone()),
        action: "finding_created".to_string(),
        target: rec.affected_asset.clone(),
        tool: "findings_manager".to_string(),
        confirmed_by_user: true,
        outcome: rec.severity.clone(),
        details: rec.title.clone(),
    });
    Ok(rec)
}

#[tauri::command]
fn update_security_finding_status(
    state: State<'_, AppState>,
    id: String,
    status: String,
) -> Result<(), String> {
    state
        .store
        .update_security_finding_status(&id, &status)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_security_finding(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .store
        .delete_security_finding(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_security_audit_logs(
    state: State<'_, AppState>,
    scope_id: Option<String>,
) -> Result<Vec<SecurityAuditRecord>, String> {
    state
        .store
        .list_security_audit_logs(scope_id.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_security_report(state: State<'_, AppState>, scope_id: String) -> Result<String, String> {
    let scope = state
        .store
        .get_security_scope(&scope_id)
        .map_err(|e| e.to_string())?;
    let findings = state
        .store
        .list_security_findings(Some(&scope.id))
        .map_err(|e| e.to_string())?;
    let audits = state
        .store
        .list_security_audit_logs(Some(&scope.id))
        .map_err(|e| e.to_string())?;
    let path = passive::generate_security_report_markdown(
        &state.data_dir.join("exports"),
        &scope,
        &findings,
        &audits,
    )
    .map_err(|e| e.to_string())?;
    let clean = strip_verbatim_prefix(&path);
    let _ = state.store.append_security_audit(NewSecurityAuditLog {
        scope_id: Some(scope.id),
        action: "report_exported".to_string(),
        target: clean.clone(),
        tool: "report_generator".to_string(),
        confirmed_by_user: true,
        outcome: "exported".to_string(),
        details: format!("Findings included: {}", findings.len()),
    });
    Ok(clean)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AiProviderView {
    id: String,
    name: String,
    provider_kind: String,
    base_url: String,
    model_id: String,
    is_default: bool,
    enabled: bool,
    created_at: String,
    updated_at: String,
    has_stored_key: bool,
}

impl From<AiProviderRecord> for AiProviderView {
    fn from(r: AiProviderRecord) -> Self {
        let has_stored_key = credentials::has_secret("ai_provider", &r.id);
        Self {
            id: r.id,
            name: r.name,
            provider_kind: r.provider_kind,
            base_url: r.base_url,
            model_id: r.model_id,
            is_default: r.is_default,
            enabled: r.enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
            has_stored_key,
        }
    }
}

#[tauri::command]
fn list_extensions(state: State<'_, AppState>) -> Result<Vec<ExtensionRecord>, String> {
    state.store.list_extensions().map_err(|e| e.to_string())
}

#[tauri::command]
fn install_extension_from_folder(
    state: State<'_, AppState>,
    folder_path: String,
) -> Result<ExtensionRecord, String> {
    let trimmed = folder_path.trim();
    if trimmed.is_empty() {
        return Err("Path folder ekstensi wajib diisi.".to_string());
    }
    let src = Path::new(trimmed);
    if !src.is_dir() {
        return Err(format!("Folder ekstensi tidak ditemukan: {trimmed}"));
    }
    let ext_root = state.data_dir.join("extensions");
    ext_host::install_extension_from_dir(&state.store, &ext_root, src).map_err(|e| e.to_string())
}

#[tauri::command]
fn install_sample_extension(state: State<'_, AppState>) -> Result<ExtensionRecord, String> {
    let ext_root = state.data_dir.join("extensions");
    ext_host::create_starter_sample_extension(&state.store, &ext_root).map_err(|e| e.to_string())
}

#[tauri::command]
fn approve_extension(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
    granted_permissions: Vec<String>,
) -> Result<ExtensionRecord, String> {
    let updated = state
        .store
        .set_extension_approval(&id, enabled, &granted_permissions)
        .map_err(|e| e.to_string())?;
    let _ = state.store.append_extension_log(
        &id,
        "info",
        if enabled {
            "Ekstensi disetujui & diaktifkan oleh pengguna."
        } else {
            "Ekstensi dinonaktifkan dan trust dicabut."
        },
    );
    Ok(updated)
}

#[tauri::command]
fn remove_extension(state: State<'_, AppState>, id: String) -> Result<(), String> {
    if let Ok(rec) = state.store.get_extension(&id) {
        let ext_root = state.data_dir.join("extensions");
        if let (Ok(root_canon), Ok(dir_canon)) = (
            fs::canonicalize(&ext_root),
            fs::canonicalize(&rec.install_dir),
        ) {
            if dir_canon.starts_with(&root_canon) && dir_canon != root_canon {
                let _ = fs::remove_dir_all(&dir_canon);
            }
        }
    }
    state.store.delete_extension(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn execute_extension_command(
    state: State<'_, AppState>,
    extension_id: String,
    command_id: String,
    input: String,
    workspace_id: Option<String>,
) -> Result<ExtensionRunResult, String> {
    let ws_root = workspace_id
        .as_deref()
        .and_then(|wid| resolve_workspace_root(&state, wid).ok());
    ext_host::execute_extension_command(
        &state.store,
        &extension_id,
        &command_id,
        &input,
        ws_root.as_deref(),
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_extension_logs(
    state: State<'_, AppState>,
    extension_id: Option<String>,
) -> Result<Vec<ExtensionLogRecord>, String> {
    state
        .store
        .list_extension_logs(extension_id.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_ai_enabled(state: State<'_, AppState>) -> Result<bool, String> {
    let raw = state
        .store
        .get_setting("ai_assistant_enabled")
        .map_err(|e| e.to_string())?;
    Ok(raw
        .and_then(|s| serde_json::from_str::<bool>(&s).ok())
        .unwrap_or(true))
}

#[tauri::command]
fn set_ai_enabled(state: State<'_, AppState>, enabled: bool) -> Result<bool, String> {
    let json = serde_json::to_string(&enabled).map_err(|e| e.to_string())?;
    state
        .store
        .set_setting("ai_assistant_enabled", &json)
        .map_err(|e| e.to_string())?;
    Ok(enabled)
}

#[tauri::command]
fn list_ai_providers(state: State<'_, AppState>) -> Result<Vec<AiProviderView>, String> {
    let rows = state.store.list_ai_providers().map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(AiProviderView::from).collect())
}

#[tauri::command]
fn create_ai_provider(
    state: State<'_, AppState>,
    request: NewAiProvider,
    api_key_opt: Option<String>,
) -> Result<AiProviderView, String> {
    provider::validate_provider_base_url(&request.provider_kind, &request.base_url)
        .map_err(|e| e.to_string())?;
    let rec = state
        .store
        .create_ai_provider(request)
        .map_err(|e| e.to_string())?;
    if let Some(key) = api_key_opt.filter(|k| !k.trim().is_empty()) {
        if let Err(e) = credentials::store_secret("ai_provider", &rec.id, &rec.name, key.trim()) {
            let _ = state.store.delete_ai_provider(&rec.id);
            return Err(e.to_string());
        }
    }
    Ok(AiProviderView::from(rec))
}

#[tauri::command]
fn set_default_ai_provider(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .store
        .set_default_ai_provider(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn update_ai_provider_key(
    state: State<'_, AppState>,
    provider_id: String,
    api_key: String,
) -> Result<(), String> {
    let list = state.store.list_ai_providers().map_err(|e| e.to_string())?;
    let prov = list
        .into_iter()
        .find(|p| p.id == provider_id)
        .ok_or_else(|| format!("AI provider '{provider_id}' tidak ditemukan."))?;
    credentials::store_secret("ai_provider", &prov.id, &prov.name, api_key.trim())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_ai_provider(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let _ = credentials::delete_secret("ai_provider", &id);
    state
        .store
        .delete_ai_provider(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn preview_ai_context(
    task_kind: String,
    user_prompt: String,
    context_items: Vec<AiContextItem>,
) -> AiContextPreview {
    prompts::preview_and_redact_context(&task_kind, &user_prompt, &context_items)
}

#[tauri::command]
fn send_ai_prompt(
    state: State<'_, AppState>,
    request: AiChatRequest,
) -> Result<AiChatResponse, String> {
    if !get_ai_enabled(state.clone())? {
        return Err("AI Assistant saat ini dinonaktifkan oleh pengguna.".to_string());
    }
    let providers = state.store.list_ai_providers().map_err(|e| e.to_string())?;
    let prov = providers
        .into_iter()
        .find(|p| p.id == request.provider_id)
        .ok_or_else(|| format!("AI provider '{}' tidak ditemukan.", request.provider_id))?;

    let api_key = credentials::read_secret("ai_provider", &prov.id).map_err(|e| e.to_string())?;
    let tmp_dir = state.data_dir.join("tmp");
    match provider::send_ai_request(&prov, api_key.as_deref(), &tmp_dir, &request) {
        Ok(resp) => {
            let _ = state.store.append_ai_usage(NewAiUsageLog {
                provider_id: prov.id,
                model_id: resp.model_id.clone(),
                task_kind: request.task_kind,
                prompt_chars: resp.prompt_chars,
                input_tokens: resp.input_tokens,
                output_tokens: resp.output_tokens,
                estimated_cost_usd: resp.estimated_cost_usd,
                status: "succeeded".to_string(),
            });
            Ok(resp)
        }
        Err(err) => {
            let msg = err.to_string();
            let _ = state.store.append_ai_usage(NewAiUsageLog {
                provider_id: prov.id,
                model_id: prov.model_id,
                task_kind: request.task_kind,
                prompt_chars: request.user_prompt.len(),
                input_tokens: 0,
                output_tokens: 0,
                estimated_cost_usd: None,
                status: "failed".to_string(),
            });
            Err(msg)
        }
    }
}

#[tauri::command]
fn execute_ai_approved_tool(
    state: State<'_, AppState>,
    tool: String,
    arg: String,
    workspace_id: Option<String>,
    confirmed_by_user: bool,
) -> Result<String, String> {
    if !confirmed_by_user {
        return Err("Eksekusi tool AI wajib mendapat konfirmasi eksplisit pengguna.".to_string());
    }
    if !get_ai_enabled(state.clone())? {
        return Err("AI Assistant sedang dinonaktifkan.".to_string());
    }

    match tool.as_str() {
        "git_status" => {
            let wid = workspace_id
                .ok_or_else(|| "Workspace aktif diperlukan untuk git_status.".to_string())?;
            let root = resolve_workspace_root(&state, &wid)?;
            let status = git::get_status(&root);
            serde_json::to_string_pretty(&status).map_err(|e| e.to_string())
        }
        "list_network_ports" => {
            let list = ports::list_network_ports().map_err(|e| e.to_string())?;
            let top: Vec<_> = list.into_iter().take(40).collect();
            serde_json::to_string_pretty(&top).map_err(|e| e.to_string())
        }
        "network_ping" => {
            let res = diagnostics::run_ping(&arg, 2).map_err(|e| e.to_string())?;
            Ok(format!("{}\n{}", res.stdout, res.stderr))
        }
        "tail_nexus_log" => {
            let allowed = resolve_allowed_log_path(&state, &arg)?;
            let tail = nexus_logs::read_log_tail(&allowed, 40).map_err(|e| e.to_string())?;
            Ok(tail
                .lines
                .into_iter()
                .map(|l| format!("L{} [{}] {}", l.line_number, l.severity, l.text))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        other => Err(format!(
            "Tool AI '{other}' ditolak: hanya tool allowlist read-only (git_status, list_network_ports, network_ping, tail_nexus_log) yang diizinkan."
        )),
    }
}

#[tauri::command]
fn list_ai_usage(state: State<'_, AppState>) -> Result<Vec<AiUsageRecord>, String> {
    state.store.list_ai_usage().map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SystemDiagnosticsView {
    schema_version: i64,
    integrity_ok: bool,
    integrity_message: String,
    db_size_bytes: u64,
    transcripts_bytes: u64,
    task_outputs_bytes: u64,
    captures_bytes: u64,
    exports_bytes: u64,
    tmp_bytes: u64,
    elevated: bool,
    capabilities_scope: String,
    csp_active: bool,
}

#[cfg(target_os = "windows")]
fn is_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(target_os = "windows"))]
fn is_process_elevated() -> bool {
    false
}

#[tauri::command]
fn run_system_diagnostics(state: State<'_, AppState>) -> Result<SystemDiagnosticsView, String> {
    let diag = state
        .store
        .run_diagnostics(&state.data_dir)
        .map_err(|e| e.to_string())?;
    Ok(SystemDiagnosticsView {
        schema_version: diag.schema_version,
        integrity_ok: diag.integrity_ok,
        integrity_message: diag.integrity_message,
        db_size_bytes: diag.db_size_bytes,
        transcripts_bytes: diag.transcripts_bytes,
        task_outputs_bytes: diag.task_outputs_bytes,
        captures_bytes: diag.captures_bytes,
        exports_bytes: diag.exports_bytes,
        tmp_bytes: diag.tmp_bytes,
        elevated: is_process_elevated(),
        capabilities_scope: "core:default (minimal)".to_string(),
        csp_active: true,
    })
}

#[tauri::command]
fn clear_temp_cache(state: State<'_, AppState>) -> Result<usize, String> {
    NexusStore::clear_temp_cache(&state.data_dir).map_err(|e| e.to_string())
}

pub fn run() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let (store, data_dir) = NexusStore::open_default().expect("failed opening NEXUS SQLite store");

    let app_state = AppState {
        terminal_manager: Arc::new(TerminalManager::new()),
        task_supervisor: Arc::new(TaskSupervisor::new()),
        capture_supervisor: Arc::new(CaptureSupervisor::new()),
        security_supervisor: Arc::new(SecurityJobSupervisor::new()),
        store: Arc::new(store),
        data_dir,
        session_watchers: Arc::new(Mutex::new(HashMap::new())),
    };

    let app = tauri::Builder::default()
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            get_environment_info,
            list_shell_profiles,
            list_nexus_commands,
            list_active_sessions,
            list_workspaces,
            create_workspace,
            delete_workspace,
            get_active_workspace_id,
            set_active_workspace_id,
            create_terminal_session,
            toggle_session_transcript,
            write_terminal_input,
            resize_terminal_session,
            send_terminal_interrupt,
            close_terminal_session,
            search_command_history,
            toggle_history_bookmark,
            update_history_note,
            get_store_stats,
            export_session_report,
            create_checkpoint,
            list_checkpoints,
            delete_checkpoint,
            create_snippet,
            list_snippets,
            delete_snippet,
            start_task,
            cancel_task,
            list_tasks,
            read_task_output,
            list_workspace_entries,
            read_workspace_file,
            write_workspace_file,
            create_workspace_entry,
            rename_workspace_entry,
            delete_workspace_entry,
            git_get_status,
            git_get_diff,
            git_get_log,
            git_stage_file,
            git_commit,
            git_checkout_branch,
            git_stash,
            detect_runtimes,
            check_containers,
            list_ssh_profiles,
            create_ssh_profile,
            delete_ssh_profile,
            update_ssh_secret,
            delete_ssh_secret,
            launch_ssh_session,
            list_log_sources,
            list_approved_log_sources,
            approve_log_file,
            remove_approved_log_source,
            tail_log_file,
            poll_log_file,
            search_log_file,
            list_log_bookmarks,
            add_log_bookmark,
            delete_log_bookmark,
            cleanup_nexus_logs,
            export_filtered_log,
            read_windows_event_log,
            list_network_adapters,
            list_network_ports,
            network_ping,
            network_dns_lookup,
            network_traceroute,
            get_tshark_status,
            inspect_pcap_file,
            start_tshark_capture,
            poll_tshark_capture,
            stop_tshark_capture,
            list_capture_files,
            list_security_tools,
            set_security_tool_path,
            list_security_scopes,
            create_security_scope,
            delete_security_scope,
            run_passive_http_headers,
            run_passive_tls_check,
            start_nmap_inventory,
            start_zap_baseline,
            start_mitmproxy_inspect,
            poll_security_run,
            stop_security_run,
            list_security_runs,
            emergency_stop_security,
            list_security_findings,
            create_security_finding,
            update_security_finding_status,
            delete_security_finding,
            list_security_audit_logs,
            export_security_report,
            list_extensions,
            install_extension_from_folder,
            install_sample_extension,
            approve_extension,
            remove_extension,
            execute_extension_command,
            list_extension_logs,
            get_ai_enabled,
            set_ai_enabled,
            list_ai_providers,
            create_ai_provider,
            set_default_ai_provider,
            update_ai_provider_key,
            delete_ai_provider,
            preview_ai_context,
            send_ai_prompt,
            execute_ai_approved_tool,
            list_ai_usage,
            run_system_diagnostics,
            clear_temp_cache,
        ])
        .build(tauri::generate_context!())
        .expect("failed to build NEXUS Tauri application");

    app.run(move |app_handle, event| {
        if let RunEvent::Exit = event {
            info!("NEXUS shutting down; closing ConPTY sessions and task/capture/security Job Objects");
            let state: State<'_, AppState> = app_handle.state();
            if let Ok(mut guard) = state.session_watchers.lock() {
                for (_, flag) in guard.drain() {
                    flag.store(true, Ordering::SeqCst);
                }
            }
            state.security_supervisor.emergency_stop_all();
            state.capture_supervisor.stop_all();
            state.task_supervisor.cancel_all();
            state.terminal_manager.close_all();
        }
    });
}
