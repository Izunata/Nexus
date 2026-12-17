use chrono::Utc;
use nexus_core::default_home_dir;
use nexus_history::redact_secrets;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use thiserror::Error;
use tracing::info;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("Database SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Gagal IO penyimpanan lokal: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialisasi JSON gagal: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Data tidak ditemukan: {0}")]
    NotFound(String),
    #[error("Input tidak valid: {0}")]
    InvalidInput(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Workspace {
    pub id: String,
    pub name: String,
    pub root_path: String,
    pub description: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalSessionRecord {
    pub id: String,
    pub workspace_id: Option<String>,
    pub profile_id: String,
    pub title: String,
    pub cwd: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub exit_code: Option<i64>,
    pub state: String,
    pub transcript_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandRecord {
    pub id: String,
    pub workspace_id: Option<String>,
    pub session_id: Option<String>,
    pub source: String,
    pub command_text_redacted: String,
    pub cwd: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub duration_ms: Option<i64>,
    pub exit_code: Option<i64>,
    pub state: String,
    pub output_ref: Option<String>,
    pub metadata_json: String,
    pub bookmarked: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewCommandRecord {
    pub workspace_id: Option<String>,
    pub session_id: Option<String>,
    pub source: String,
    pub command_text: String,
    pub cwd: String,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub duration_ms: Option<i64>,
    pub exit_code: Option<i64>,
    pub state: String,
    pub output_ref: Option<String>,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HistoryQuery {
    pub search: Option<String>,
    pub workspace_id: Option<String>,
    pub source: Option<String>,
    pub state: Option<String>,
    pub bookmarked_only: bool,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskRecord {
    pub id: String,
    pub workspace_id: Option<String>,
    pub executable: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub pid: Option<u32>,
    pub exit_code: Option<i64>,
    pub state: String,
    pub output_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointRecord {
    pub id: String,
    pub workspace_id: Option<String>,
    pub title: String,
    pub notes: String,
    pub created_at: String,
    pub related_record_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnippetRecord {
    pub id: String,
    pub name: String,
    pub command_template: String,
    pub shell_profile: String,
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreStats {
    pub workspace_count: i64,
    pub command_count: i64,
    pub task_count: i64,
    pub checkpoint_count: i64,
    pub snippet_count: i64,
    pub ssh_profile_count: i64,
    pub db_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshProfileRecord {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_mode: String,
    pub key_path: String,
    pub notes: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSshProfile {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_mode: String,
    pub key_path: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovedLogSource {
    pub id: String,
    pub name: String,
    pub path: String,
    pub kind: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogBookmark {
    pub id: String,
    pub source_path: String,
    pub line_number: usize,
    pub line_preview: String,
    pub note: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityScopeRecord {
    pub id: String,
    pub workspace_id: Option<String>,
    pub name: String,
    pub lab_profile: String,
    pub authorization_type: String,
    pub authorization_ref: String,
    pub target_allowlist: Vec<String>,
    pub exclusions: Vec<String>,
    pub permitted_tests: Vec<String>,
    pub time_window_start: String,
    pub time_window_end: String,
    pub max_rate_per_sec: u32,
    pub notes: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSecurityScope {
    pub workspace_id: Option<String>,
    pub name: String,
    pub lab_profile: String,
    pub authorization_type: String,
    pub authorization_ref: String,
    pub target_allowlist: Vec<String>,
    pub exclusions: Vec<String>,
    pub permitted_tests: Vec<String>,
    pub time_window_start: String,
    pub time_window_end: String,
    pub max_rate_per_sec: u32,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityFindingRecord {
    pub id: String,
    pub scope_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub affected_asset: String,
    pub evidence: String,
    pub reproduction_notes: String,
    pub remediation: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSecurityFinding {
    pub scope_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub affected_asset: String,
    pub evidence: String,
    pub reproduction_notes: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAuditRecord {
    pub id: String,
    pub scope_id: Option<String>,
    pub action: String,
    pub target: String,
    pub tool: String,
    pub confirmed_by_user: bool,
    pub outcome: String,
    pub details_redacted: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSecurityAuditLog {
    pub scope_id: Option<String>,
    pub action: String,
    pub target: String,
    pub tool: String,
    pub confirmed_by_user: bool,
    pub outcome: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionRecord {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub enabled: bool,
    pub trust_state: String,
    pub integrity_status: String,
    pub install_dir: String,
    pub manifest_json: String,
    pub permissions_json: String,
    pub granted_permissions_json: String,
    pub installed_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct UpsertExtensionInput {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub integrity_status: String,
    pub install_dir: String,
    pub manifest_json: String,
    pub permissions_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionLogRecord {
    pub id: String,
    pub extension_id: String,
    pub level: String,
    pub message_redacted: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiProviderRecord {
    pub id: String,
    pub name: String,
    pub provider_kind: String,
    pub base_url: String,
    pub model_id: String,
    pub is_default: bool,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAiProvider {
    pub name: String,
    pub provider_kind: String,
    pub base_url: String,
    pub model_id: String,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiUsageRecord {
    pub id: String,
    pub provider_id: String,
    pub model_id: String,
    pub task_kind: String,
    pub prompt_chars: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub estimated_cost_usd: Option<f64>,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewAiUsageLog {
    pub provider_id: String,
    pub model_id: String,
    pub task_kind: String,
    pub prompt_chars: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub estimated_cost_usd: Option<f64>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreDiagnostics {
    pub schema_version: i64,
    pub integrity_ok: bool,
    pub integrity_message: String,
    pub db_size_bytes: u64,
    pub transcripts_bytes: u64,
    pub task_outputs_bytes: u64,
    pub captures_bytes: u64,
    pub exports_bytes: u64,
    pub tmp_bytes: u64,
}

pub fn default_app_data_dir() -> PathBuf {
    let base = env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(default_home_dir()).join(".nexus"));
    base.join("NEXUS")
}

pub struct NexusStore {
    conn: Mutex<Connection>,
    db_path: String,
}

impl NexusStore {
    pub fn open_default() -> Result<(Self, PathBuf), StoreError> {
        let data_dir = default_app_data_dir();
        fs::create_dir_all(&data_dir)?;
        let db_file = data_dir.join("nexus.sqlite");
        let store = Self::open_at(&db_file)?;
        Ok((store, data_dir))
    }

    pub fn open_at(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;",
        )?;
        let store = Self {
            conn: Mutex::new(conn),
            db_path: path.to_string_lossy().to_string(),
        };
        store.run_migrations()?;
        store.ensure_default_workspace()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let store = Self {
            conn: Mutex::new(conn),
            db_path: ":memory:".to_string(),
        };
        store.run_migrations()?;
        store.ensure_default_workspace()?;
        Ok(store)
    }

    fn run_migrations(&self) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().expect("store lock poisoned");
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            );",
        )?;

        let current_version: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);

        if current_version < 1 {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE workspaces (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    root_path TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE terminal_sessions (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
                    profile_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    cwd TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    exit_code INTEGER,
                    state TEXT NOT NULL,
                    transcript_path TEXT
                );

                CREATE TABLE command_records (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
                    session_id TEXT REFERENCES terminal_sessions(id) ON DELETE SET NULL,
                    source TEXT NOT NULL,
                    command_text_redacted TEXT NOT NULL,
                    cwd TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    duration_ms INTEGER,
                    exit_code INTEGER,
                    state TEXT NOT NULL,
                    output_ref TEXT,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    bookmarked INTEGER NOT NULL DEFAULT 0,
                    note TEXT NOT NULL DEFAULT ''
                );

                CREATE INDEX idx_command_records_ws_time
                    ON command_records(workspace_id, started_at DESC);
                CREATE INDEX idx_command_records_source_state
                    ON command_records(source, state);

                CREATE TABLE tasks (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
                    executable TEXT NOT NULL,
                    args_json TEXT NOT NULL,
                    cwd TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    pid INTEGER,
                    exit_code INTEGER,
                    state TEXT NOT NULL,
                    output_ref TEXT
                );

                CREATE INDEX idx_tasks_ws_time ON tasks(workspace_id, started_at DESC);

                CREATE TABLE checkpoints (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
                    title TEXT NOT NULL,
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    related_record_ids_json TEXT NOT NULL DEFAULT '[]'
                );

                CREATE INDEX idx_checkpoints_ws_time ON checkpoints(workspace_id, created_at DESC);

                CREATE TABLE snippets (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    command_template TEXT NOT NULL,
                    shell_profile TEXT NOT NULL,
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE app_settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![1_i64, "0001_initial_milestone2", now_iso()],
            )?;
            tx.commit()?;
            info!("Applied SQLite migration 0001_initial_milestone2");
        }

        if current_version < 2 {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE VIRTUAL TABLE command_records_fts USING fts5(
                    record_id UNINDEXED,
                    command_text_redacted,
                    cwd,
                    note
                );

                CREATE TRIGGER trg_command_records_ai AFTER INSERT ON command_records BEGIN
                    INSERT INTO command_records_fts(record_id, command_text_redacted, cwd, note)
                    VALUES (new.id, new.command_text_redacted, new.cwd, new.note);
                END;

                CREATE TRIGGER trg_command_records_au AFTER UPDATE ON command_records BEGIN
                    DELETE FROM command_records_fts WHERE record_id = old.id;
                    INSERT INTO command_records_fts(record_id, command_text_redacted, cwd, note)
                    VALUES (new.id, new.command_text_redacted, new.cwd, new.note);
                END;

                CREATE TRIGGER trg_command_records_ad AFTER DELETE ON command_records BEGIN
                    DELETE FROM command_records_fts WHERE record_id = old.id;
                END;",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![2_i64, "0002_command_records_fts5", now_iso()],
            )?;
            tx.commit()?;
            info!("Applied SQLite migration 0002_command_records_fts5");
        }

        if current_version < 3 {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE ssh_profiles (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL DEFAULT 22,
                    username TEXT NOT NULL,
                    auth_mode TEXT NOT NULL DEFAULT 'key_or_agent',
                    key_path TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![3_i64, "0003_ssh_profiles", now_iso()],
            )?;
            tx.commit()?;
            info!("Applied SQLite migration 0003_ssh_profiles");
        }

        if current_version < 4 {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE approved_log_sources (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    path TEXT NOT NULL UNIQUE,
                    kind TEXT NOT NULL DEFAULT 'user_file',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE log_bookmarks (
                    id TEXT PRIMARY KEY,
                    source_path TEXT NOT NULL,
                    line_number INTEGER NOT NULL,
                    line_preview TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![4_i64, "0004_logs_center", now_iso()],
            )?;
            tx.commit()?;
            info!("Applied SQLite migration 0004_logs_center");
        }

        if current_version < 5 {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE security_scopes (
                    id TEXT PRIMARY KEY,
                    workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
                    name TEXT NOT NULL,
                    lab_profile TEXT NOT NULL,
                    authorization_type TEXT NOT NULL,
                    authorization_ref TEXT NOT NULL,
                    target_allowlist_json TEXT NOT NULL,
                    exclusions_json TEXT NOT NULL DEFAULT '[]',
                    permitted_tests_json TEXT NOT NULL,
                    time_window_start TEXT NOT NULL DEFAULT '',
                    time_window_end TEXT NOT NULL DEFAULT '',
                    max_rate_per_sec INTEGER NOT NULL DEFAULT 5,
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE security_findings (
                    id TEXT PRIMARY KEY,
                    scope_id TEXT NOT NULL REFERENCES security_scopes(id) ON DELETE CASCADE,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    affected_asset TEXT NOT NULL,
                    evidence TEXT NOT NULL DEFAULT '',
                    reproduction_notes TEXT NOT NULL DEFAULT '',
                    remediation TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX idx_sec_findings_scope ON security_findings(scope_id, created_at DESC);

                CREATE TABLE security_audit_logs (
                    id TEXT PRIMARY KEY,
                    scope_id TEXT REFERENCES security_scopes(id) ON DELETE SET NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    confirmed_by_user INTEGER NOT NULL DEFAULT 0,
                    outcome TEXT NOT NULL,
                    details_redacted TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX idx_sec_audit_time ON security_audit_logs(created_at DESC);",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![5_i64, "0005_security_lab", now_iso()],
            )?;
            tx.commit()?;
            info!("Applied SQLite migration 0005_security_lab");
        }

        if current_version < 6 {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "CREATE TABLE extensions (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    version TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 0,
                    trust_state TEXT NOT NULL DEFAULT 'untrusted',
                    integrity_status TEXT NOT NULL DEFAULT 'unverified',
                    install_dir TEXT NOT NULL,
                    manifest_json TEXT NOT NULL,
                    permissions_json TEXT NOT NULL,
                    granted_permissions_json TEXT NOT NULL DEFAULT '[]',
                    installed_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE extension_logs (
                    id TEXT PRIMARY KEY,
                    extension_id TEXT NOT NULL,
                    level TEXT NOT NULL,
                    message_redacted TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX idx_ext_logs_ext ON extension_logs(extension_id, created_at DESC);

                CREATE TABLE ai_providers (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    provider_kind TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    is_default INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE ai_usage_logs (
                    id TEXT PRIMARY KEY,
                    provider_id TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    task_kind TEXT NOT NULL,
                    prompt_chars INTEGER NOT NULL DEFAULT 0,
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    estimated_cost_usd REAL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX idx_ai_usage_time ON ai_usage_logs(created_at DESC);",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![6_i64, "0006_extensions_and_ai", now_iso()],
            )?;
            tx.commit()?;
            info!("Applied SQLite migration 0006_extensions_and_ai");
        }

        if current_version < 7 {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "INSERT INTO command_records_fts(record_id, command_text_redacted, cwd, note)
                 SELECT c.id, c.command_text_redacted, c.cwd, c.note
                 FROM command_records c
                 WHERE c.id NOT IN (SELECT record_id FROM command_records_fts);

                 CREATE INDEX IF NOT EXISTS idx_extensions_enabled ON extensions(enabled, trust_state);",
            )?;
            tx.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![7_i64, "0007_fts_backfill_and_integrity", now_iso()],
            )?;
            tx.commit()?;
            info!("Applied SQLite migration 0007_fts_backfill_and_integrity");
        }

        Ok(())
    }

    fn ensure_default_workspace(&self) -> Result<(), StoreError> {
        let count: i64 = {
            let conn = self.conn.lock().expect("store lock poisoned");
            conn.query_row("SELECT COUNT(*) FROM workspaces", [], |r| r.get(0))?
        };
        if count == 0 {
            let ws = self.create_workspace(
                "Default Workspace",
                &default_home_dir(),
                "Workspace lokal bawaan pengguna",
            )?;
            self.set_setting("active_workspace_id", &serde_json::to_string(&ws.id)?)?;
        }
        Ok(())
    }

    pub fn get_stats(&self) -> Result<StoreStats, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let workspace_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM workspaces", [], |r| r.get(0))?;
        let command_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM command_records", [], |r| r.get(0))?;
        let task_count: i64 = conn.query_row("SELECT COUNT(*) FROM tasks", [], |r| r.get(0))?;
        let checkpoint_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM checkpoints", [], |r| r.get(0))?;
        let snippet_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM snippets", [], |r| r.get(0))?;
        let ssh_profile_count: i64 =
            conn.query_row("SELECT COUNT(*) FROM ssh_profiles", [], |r| r.get(0))?;
        Ok(StoreStats {
            workspace_count,
            command_count,
            task_count,
            checkpoint_count,
            snippet_count,
            ssh_profile_count,
            db_path: self.db_path.clone(),
        })
    }

    // --- Workspaces ---
    pub fn list_workspaces(&self) -> Result<Vec<Workspace>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, root_path, description, created_at, updated_at
             FROM workspaces ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Workspace {
                id: r.get(0)?,
                name: r.get(1)?,
                root_path: r.get(2)?,
                description: r.get(3)?,
                created_at: r.get(4)?,
                updated_at: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn create_workspace(
        &self,
        name: &str,
        root_path: &str,
        description: &str,
    ) -> Result<Workspace, StoreError> {
        let trimmed_name = name.trim();
        let trimmed_path = root_path.trim();
        if trimmed_name.is_empty() || trimmed_path.is_empty() {
            return Err(StoreError::InvalidInput(
                "Nama dan folder workspace wajib diisi.".to_string(),
            ));
        }
        if !Path::new(trimmed_path).is_dir() {
            return Err(StoreError::InvalidInput(format!(
                "Folder workspace tidak ditemukan: {trimmed_path}"
            )));
        }

        let now = now_iso();
        let ws = Workspace {
            id: Uuid::new_v4().to_string(),
            name: trimmed_name.to_string(),
            root_path: trimmed_path.to_string(),
            description: description.trim().to_string(),
            created_at: now.clone(),
            updated_at: now,
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO workspaces(id, name, root_path, description, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ws.id,
                ws.name,
                ws.root_path,
                ws.description,
                ws.created_at,
                ws.updated_at
            ],
        )?;
        Ok(ws)
    }

    pub fn delete_workspace(&self, id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM workspaces", [], |r| r.get(0))?;
        if count <= 1 {
            return Err(StoreError::InvalidInput(
                "Minimal satu workspace harus tetap tersedia.".to_string(),
            ));
        }
        let changed = conn.execute("DELETE FROM workspaces WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(StoreError::NotFound(id.to_string()));
        }
        Ok(())
    }

    // --- Terminal Sessions ---
    pub fn record_session_start(
        &self,
        id: &str,
        workspace_id: Option<&str>,
        profile_id: &str,
        title: &str,
        cwd: &str,
        transcript_path: Option<&str>,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO terminal_sessions(id, workspace_id, profile_id, title, cwd, started_at, state, transcript_path)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'running', ?7)",
            params![id, workspace_id, profile_id, title, cwd, now_iso(), transcript_path],
        )?;
        Ok(())
    }

    pub fn record_session_end(
        &self,
        id: &str,
        exit_code: Option<i64>,
        state: &str,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "UPDATE terminal_sessions SET ended_at = ?2, exit_code = ?3, state = ?4 WHERE id = ?1",
            params![id, now_iso(), exit_code, state],
        )?;
        Ok(())
    }

    pub fn set_session_transcript_path(
        &self,
        id: &str,
        transcript_path: Option<&str>,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "UPDATE terminal_sessions SET transcript_path = ?2 WHERE id = ?1",
            params![id, transcript_path],
        )?;
        Ok(())
    }

    // --- Command Records ---
    pub fn insert_command_record(
        &self,
        input: NewCommandRecord,
    ) -> Result<CommandRecord, StoreError> {
        let now = now_iso();
        let rec = CommandRecord {
            id: Uuid::new_v4().to_string(),
            workspace_id: input.workspace_id,
            session_id: input.session_id,
            source: input.source,
            command_text_redacted: redact_secrets(&input.command_text),
            cwd: input.cwd,
            started_at: input.started_at.unwrap_or_else(|| now.clone()),
            ended_at: input.ended_at,
            duration_ms: input.duration_ms,
            exit_code: input.exit_code,
            state: input.state,
            output_ref: input.output_ref,
            metadata_json: input.metadata_json.unwrap_or_else(|| "{}".to_string()),
            bookmarked: false,
            note: String::new(),
        };

        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO command_records(
                id, workspace_id, session_id, source, command_text_redacted, cwd,
                started_at, ended_at, duration_ms, exit_code, state, output_ref,
                metadata_json, bookmarked, note
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, '')",
            params![
                rec.id,
                rec.workspace_id,
                rec.session_id,
                rec.source,
                rec.command_text_redacted,
                rec.cwd,
                rec.started_at,
                rec.ended_at,
                rec.duration_ms,
                rec.exit_code,
                rec.state,
                rec.output_ref,
                rec.metadata_json
            ],
        )?;
        Ok(rec)
    }

    pub fn update_command_record_completion(
        &self,
        id: &str,
        ended_at: &str,
        duration_ms: i64,
        exit_code: Option<i64>,
        state: &str,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "UPDATE command_records
             SET ended_at = ?2, duration_ms = ?3, exit_code = ?4, state = ?5
             WHERE id = ?1",
            params![id, ended_at, duration_ms, exit_code, state],
        )?;
        Ok(())
    }

    pub fn search_command_records(
        &self,
        query: HistoryQuery,
    ) -> Result<Vec<CommandRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let limit = query.limit.unwrap_or(150).min(500) as i64;

        let mut sql = String::from(
            "SELECT c.id, c.workspace_id, c.session_id, c.source, c.command_text_redacted, c.cwd,
                    c.started_at, c.ended_at, c.duration_ms, c.exit_code, c.state, c.output_ref,
                    c.metadata_json, c.bookmarked, c.note
             FROM command_records c ",
        );

        let search_trimmed = query
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut fts_query: Option<String> = None;
        if let Some(q) = search_trimmed {
            let safe_terms: Vec<String> = q
                .split_whitespace()
                .map(|w| format!("\"{}\"*", w.replace('"', "\"\"")))
                .collect();
            if !safe_terms.is_empty() {
                sql.push_str("JOIN command_records_fts f ON f.record_id = c.id ");
                fts_query = Some(safe_terms.join(" "));
            }
        }

        let mut clauses: Vec<&str> = Vec::new();
        let mut boxed_params: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(fq) = fts_query {
            clauses.push("command_records_fts MATCH ?");
            boxed_params.push(rusqlite::types::Value::Text(fq));
        }
        if let Some(ws) = query.workspace_id.as_deref().filter(|s| !s.is_empty()) {
            clauses.push("c.workspace_id = ?");
            boxed_params.push(rusqlite::types::Value::Text(ws.to_string()));
        }
        if let Some(src) = query.source.as_deref().filter(|s| !s.is_empty()) {
            clauses.push("c.source = ?");
            boxed_params.push(rusqlite::types::Value::Text(src.to_string()));
        }
        if let Some(st) = query.state.as_deref().filter(|s| !s.is_empty()) {
            clauses.push("c.state = ?");
            boxed_params.push(rusqlite::types::Value::Text(st.to_string()));
        }
        if query.bookmarked_only {
            clauses.push("c.bookmarked = 1");
        }

        if !clauses.is_empty() {
            sql.push_str("WHERE ");
            sql.push_str(&clauses.join(" AND "));
            sql.push(' ');
        }

        sql.push_str("ORDER BY c.started_at DESC LIMIT ?");
        boxed_params.push(rusqlite::types::Value::Integer(limit));

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(boxed_params.iter()), |r| {
            let bookmarked_int: i64 = r.get(13)?;
            Ok(CommandRecord {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                session_id: r.get(2)?,
                source: r.get(3)?,
                command_text_redacted: r.get(4)?,
                cwd: r.get(5)?,
                started_at: r.get(6)?,
                ended_at: r.get(7)?,
                duration_ms: r.get(8)?,
                exit_code: r.get(9)?,
                state: r.get(10)?,
                output_ref: r.get(11)?,
                metadata_json: r.get(12)?,
                bookmarked: bookmarked_int != 0,
                note: r.get(14)?,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn toggle_command_bookmark(&self, id: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let cur: Option<i64> = conn
            .query_row(
                "SELECT bookmarked FROM command_records WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        let cur = cur.ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        let next = if cur == 0 { 1_i64 } else { 0_i64 };
        conn.execute(
            "UPDATE command_records SET bookmarked = ?2 WHERE id = ?1",
            params![id, next],
        )?;
        Ok(next != 0)
    }

    pub fn update_command_note(&self, id: &str, note: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let clean_note = redact_secrets(note.trim());
        let changed = conn.execute(
            "UPDATE command_records SET note = ?2 WHERE id = ?1",
            params![id, clean_note],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(id.to_string()));
        }
        Ok(())
    }

    // --- Tasks ---
    pub fn insert_task(&self, task: &TaskRecord) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let redacted_args: Vec<String> = task.args.iter().map(|a| redact_secrets(a)).collect();
        let args_json = serde_json::to_string(&redacted_args)?;
        conn.execute(
            "INSERT INTO tasks(id, workspace_id, executable, args_json, cwd, started_at, ended_at, pid, exit_code, state, output_ref)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                task.id,
                task.workspace_id,
                task.executable,
                args_json,
                task.cwd,
                task.started_at,
                task.ended_at,
                task.pid.map(i64::from),
                task.exit_code,
                task.state,
                task.output_ref
            ],
        )?;
        Ok(())
    }

    pub fn update_task_pid(&self, id: &str, pid: u32) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "UPDATE tasks SET pid = ?2 WHERE id = ?1",
            params![id, i64::from(pid)],
        )?;
        Ok(())
    }

    pub fn update_task_finish(
        &self,
        id: &str,
        ended_at: &str,
        exit_code: Option<i64>,
        state: &str,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "UPDATE tasks SET ended_at = ?2, exit_code = ?3, state = ?4 WHERE id = ?1",
            params![id, ended_at, exit_code, state],
        )?;
        Ok(())
    }

    pub fn list_tasks(
        &self,
        workspace_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TaskRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let lim = limit.min(200) as i64;
        let mut sql = String::from(
            "SELECT id, workspace_id, executable, args_json, cwd, started_at, ended_at, pid, exit_code, state, output_ref
             FROM tasks ",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(ws) = workspace_id.filter(|s| !s.is_empty()) {
            sql.push_str("WHERE workspace_id = ? ");
            args.push(rusqlite::types::Value::Text(ws.to_string()));
        }
        sql.push_str("ORDER BY started_at DESC LIMIT ?");
        args.push(rusqlite::types::Value::Integer(lim));

        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            let args_json: String = r.get(3)?;
            let parsed_args: Vec<String> = serde_json::from_str(&args_json).unwrap_or_default();
            let pid_opt: Option<i64> = r.get(7)?;
            Ok(TaskRecord {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                executable: r.get(2)?,
                args: parsed_args,
                cwd: r.get(4)?,
                started_at: r.get(5)?,
                ended_at: r.get(6)?,
                pid: pid_opt.and_then(|v| u32::try_from(v).ok()),
                exit_code: r.get(8)?,
                state: r.get(9)?,
                output_ref: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // --- Checkpoints ---
    pub fn create_checkpoint(
        &self,
        workspace_id: Option<&str>,
        title: &str,
        notes: &str,
        related_record_ids: Vec<String>,
    ) -> Result<CheckpointRecord, StoreError> {
        let trimmed = title.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidInput(
                "Judul checkpoint tidak boleh kosong.".to_string(),
            ));
        }
        let cp = CheckpointRecord {
            id: Uuid::new_v4().to_string(),
            workspace_id: workspace_id.map(str::to_string),
            title: trimmed.to_string(),
            notes: redact_secrets(notes.trim()),
            created_at: now_iso(),
            related_record_ids,
        };
        let related_json = serde_json::to_string(&cp.related_record_ids)?;
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO checkpoints(id, workspace_id, title, notes, created_at, related_record_ids_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                cp.id,
                cp.workspace_id,
                cp.title,
                cp.notes,
                cp.created_at,
                related_json
            ],
        )?;
        Ok(cp)
    }

    pub fn list_checkpoints(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<Vec<CheckpointRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut sql = String::from(
            "SELECT id, workspace_id, title, notes, created_at, related_record_ids_json
             FROM checkpoints ",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(ws) = workspace_id.filter(|s| !s.is_empty()) {
            sql.push_str("WHERE workspace_id = ? ");
            args.push(rusqlite::types::Value::Text(ws.to_string()));
        }
        sql.push_str("ORDER BY created_at DESC LIMIT 100");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            let rel_json: String = r.get(5)?;
            let related_record_ids: Vec<String> =
                serde_json::from_str(&rel_json).unwrap_or_default();
            Ok(CheckpointRecord {
                id: r.get(0)?,
                workspace_id: r.get(1)?,
                title: r.get(2)?,
                notes: r.get(3)?,
                created_at: r.get(4)?,
                related_record_ids,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_checkpoint(&self, id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute("DELETE FROM checkpoints WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- Snippets ---
    pub fn create_snippet(
        &self,
        name: &str,
        command_template: &str,
        shell_profile: &str,
        tags: Vec<String>,
    ) -> Result<SnippetRecord, StoreError> {
        let t_name = name.trim();
        let t_cmd = command_template.trim();
        if t_name.is_empty() || t_cmd.is_empty() {
            return Err(StoreError::InvalidInput(
                "Nama snippet dan template perintah wajib diisi.".to_string(),
            ));
        }
        let now = now_iso();
        let snip = SnippetRecord {
            id: Uuid::new_v4().to_string(),
            name: t_name.to_string(),
            command_template: redact_secrets(t_cmd),
            shell_profile: shell_profile.trim().to_string(),
            tags,
            created_at: now.clone(),
            updated_at: now,
        };
        let tags_json = serde_json::to_string(&snip.tags)?;
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO snippets(id, name, command_template, shell_profile, tags_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                snip.id,
                snip.name,
                snip.command_template,
                snip.shell_profile,
                tags_json,
                snip.created_at,
                snip.updated_at
            ],
        )?;
        Ok(snip)
    }

    pub fn list_snippets(&self) -> Result<Vec<SnippetRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, command_template, shell_profile, tags_json, created_at, updated_at
             FROM snippets ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let tags_json: String = r.get(4)?;
            let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
            Ok(SnippetRecord {
                id: r.get(0)?,
                name: r.get(1)?,
                command_template: r.get(2)?,
                shell_profile: r.get(3)?,
                tags,
                created_at: r.get(5)?,
                updated_at: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_snippet(&self, id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute("DELETE FROM snippets WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- SSH Profiles (No Secrets Stored Here) ---
    pub fn list_ssh_profiles(&self) -> Result<Vec<SshProfileRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, host, port, username, auth_mode, key_path, notes, created_at, updated_at
             FROM ssh_profiles ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let port_i: i64 = r.get(3)?;
            Ok(SshProfileRecord {
                id: r.get(0)?,
                name: r.get(1)?,
                host: r.get(2)?,
                port: u16::try_from(port_i).unwrap_or(22),
                username: r.get(4)?,
                auth_mode: r.get(5)?,
                key_path: r.get(6)?,
                notes: r.get(7)?,
                created_at: r.get(8)?,
                updated_at: r.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn create_ssh_profile(&self, input: NewSshProfile) -> Result<SshProfileRecord, StoreError> {
        let t_name = input.name.trim();
        let t_host = input.host.trim();
        let t_user = input.username.trim();
        if t_name.is_empty() || t_host.is_empty() || t_user.is_empty() {
            return Err(StoreError::InvalidInput(
                "Nama profil, host, dan username SSH wajib diisi.".to_string(),
            ));
        }
        let now = now_iso();
        let rec = SshProfileRecord {
            id: Uuid::new_v4().to_string(),
            name: t_name.to_string(),
            host: t_host.to_string(),
            port: if input.port == 0 { 22 } else { input.port },
            username: t_user.to_string(),
            auth_mode: if input.auth_mode.trim().is_empty() {
                "key_or_agent".to_string()
            } else {
                input.auth_mode.trim().to_string()
            },
            key_path: input.key_path.trim().to_string(),
            notes: redact_secrets(input.notes.trim()),
            created_at: now.clone(),
            updated_at: now,
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO ssh_profiles(id, name, host, port, username, auth_mode, key_path, notes, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                rec.id,
                rec.name,
                rec.host,
                i64::from(rec.port),
                rec.username,
                rec.auth_mode,
                rec.key_path,
                rec.notes,
                rec.created_at,
                rec.updated_at
            ],
        )?;
        Ok(rec)
    }

    pub fn delete_ssh_profile(&self, id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute("DELETE FROM ssh_profiles WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- Approved Log Sources & Bookmarks (Milestone 4) ---
    pub fn list_approved_log_sources(&self) -> Result<Vec<ApprovedLogSource>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, path, kind, created_at FROM approved_log_sources ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ApprovedLogSource {
                id: r.get(0)?,
                name: r.get(1)?,
                path: r.get(2)?,
                kind: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn add_approved_log_source(
        &self,
        name: &str,
        path: &str,
        kind: &str,
    ) -> Result<ApprovedLogSource, StoreError> {
        let clean_path = path.trim();
        let p = Path::new(clean_path);
        if !p.is_file() {
            return Err(StoreError::InvalidInput(format!(
                "File log tidak ditemukan: {clean_path}"
            )));
        }
        let canon = fs::canonicalize(p)?.to_string_lossy().to_string();
        let clean_name = if name.trim().is_empty() {
            p.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "Log".to_string())
        } else {
            name.trim().to_string()
        };
        let rec = ApprovedLogSource {
            id: Uuid::new_v4().to_string(),
            name: clean_name,
            path: canon,
            kind: kind.trim().to_string(),
            created_at: now_iso(),
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO approved_log_sources(id, name, path, kind, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(path) DO UPDATE SET name = excluded.name",
            params![rec.id, rec.name, rec.path, rec.kind, rec.created_at],
        )?;
        Ok(rec)
    }

    pub fn remove_approved_log_source(&self, id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "DELETE FROM approved_log_sources WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn list_log_bookmarks(
        &self,
        source_path: Option<&str>,
    ) -> Result<Vec<LogBookmark>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut sql = String::from(
            "SELECT id, source_path, line_number, line_preview, note, created_at FROM log_bookmarks ",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(sp) = source_path.filter(|s| !s.is_empty()) {
            sql.push_str("WHERE source_path = ? ");
            args.push(rusqlite::types::Value::Text(sp.to_string()));
        }
        sql.push_str("ORDER BY created_at DESC LIMIT 100");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            let line_i: i64 = r.get(2)?;
            Ok(LogBookmark {
                id: r.get(0)?,
                source_path: r.get(1)?,
                line_number: usize::try_from(line_i).unwrap_or(0),
                line_preview: r.get(3)?,
                note: r.get(4)?,
                created_at: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn add_log_bookmark(
        &self,
        source_path: &str,
        line_number: usize,
        line_preview: &str,
        note: &str,
    ) -> Result<LogBookmark, StoreError> {
        let rec = LogBookmark {
            id: Uuid::new_v4().to_string(),
            source_path: source_path.to_string(),
            line_number,
            line_preview: redact_secrets(line_preview.trim()),
            note: redact_secrets(note.trim()),
            created_at: now_iso(),
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO log_bookmarks(id, source_path, line_number, line_preview, note, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.id,
                rec.source_path,
                i64::try_from(rec.line_number).unwrap_or(0),
                rec.line_preview,
                rec.note,
                rec.created_at
            ],
        )?;
        Ok(rec)
    }

    pub fn delete_log_bookmark(&self, id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute("DELETE FROM log_bookmarks WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- Milestone 5: Authorized Security Lab ---
    fn map_security_scope_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SecurityScopeRecord> {
        let allow_raw: String = r.get(6)?;
        let excl_raw: String = r.get(7)?;
        let perm_raw: String = r.get(8)?;
        let rate_i: i64 = r.get(11)?;
        Ok(SecurityScopeRecord {
            id: r.get(0)?,
            workspace_id: r.get(1)?,
            name: r.get(2)?,
            lab_profile: r.get(3)?,
            authorization_type: r.get(4)?,
            authorization_ref: r.get(5)?,
            target_allowlist: serde_json::from_str(&allow_raw).unwrap_or_default(),
            exclusions: serde_json::from_str(&excl_raw).unwrap_or_default(),
            permitted_tests: serde_json::from_str(&perm_raw).unwrap_or_default(),
            time_window_start: r.get(9)?,
            time_window_end: r.get(10)?,
            max_rate_per_sec: u32::try_from(rate_i).unwrap_or(5).clamp(1, 20),
            notes: r.get(12)?,
            created_at: r.get(13)?,
            updated_at: r.get(14)?,
        })
    }

    pub fn list_security_scopes(&self) -> Result<Vec<SecurityScopeRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, workspace_id, name, lab_profile, authorization_type, authorization_ref,
                    target_allowlist_json, exclusions_json, permitted_tests_json,
                    time_window_start, time_window_end, max_rate_per_sec, notes, created_at, updated_at
             FROM security_scopes
             ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], Self::map_security_scope_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_security_scope(&self, id: &str) -> Result<SecurityScopeRecord, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.query_row(
            "SELECT id, workspace_id, name, lab_profile, authorization_type, authorization_ref,
                    target_allowlist_json, exclusions_json, permitted_tests_json,
                    time_window_start, time_window_end, max_rate_per_sec, notes, created_at, updated_at
             FROM security_scopes WHERE id = ?1",
            params![id],
            Self::map_security_scope_row,
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("Scope keamanan '{id}'")))
    }

    pub fn create_security_scope(
        &self,
        req: NewSecurityScope,
    ) -> Result<SecurityScopeRecord, StoreError> {
        let name = req.name.trim().to_string();
        if name.is_empty() {
            return Err(StoreError::InvalidInput(
                "Nama scope wajib diisi.".to_string(),
            ));
        }
        let now = now_iso();
        let rec = SecurityScopeRecord {
            id: Uuid::new_v4().to_string(),
            workspace_id: req.workspace_id,
            name,
            lab_profile: req.lab_profile.trim().to_string(),
            authorization_type: req.authorization_type.trim().to_string(),
            authorization_ref: redact_secrets(req.authorization_ref.trim()),
            target_allowlist: req.target_allowlist,
            exclusions: req.exclusions,
            permitted_tests: req.permitted_tests,
            time_window_start: req.time_window_start.trim().to_string(),
            time_window_end: req.time_window_end.trim().to_string(),
            max_rate_per_sec: req.max_rate_per_sec.clamp(1, 20),
            notes: redact_secrets(req.notes.trim()),
            created_at: now.clone(),
            updated_at: now,
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO security_scopes (
                id, workspace_id, name, lab_profile, authorization_type, authorization_ref,
                target_allowlist_json, exclusions_json, permitted_tests_json,
                time_window_start, time_window_end, max_rate_per_sec, notes, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                rec.id,
                rec.workspace_id,
                rec.name,
                rec.lab_profile,
                rec.authorization_type,
                rec.authorization_ref,
                serde_json::to_string(&rec.target_allowlist)?,
                serde_json::to_string(&rec.exclusions)?,
                serde_json::to_string(&rec.permitted_tests)?,
                rec.time_window_start,
                rec.time_window_end,
                i64::from(rec.max_rate_per_sec),
                rec.notes,
                rec.created_at,
                rec.updated_at,
            ],
        )?;
        Ok(rec)
    }

    pub fn delete_security_scope(&self, id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute("DELETE FROM security_scopes WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn list_security_findings(
        &self,
        scope_id: Option<&str>,
    ) -> Result<Vec<SecurityFindingRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut sql = String::from(
            "SELECT id, scope_id, title, severity, status, affected_asset, evidence,
                    reproduction_notes, remediation, created_at, updated_at
             FROM security_findings ",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(sid) = scope_id.filter(|s| !s.is_empty()) {
            sql.push_str("WHERE scope_id = ? ");
            args.push(rusqlite::types::Value::Text(sid.to_string()));
        }
        sql.push_str("ORDER BY created_at DESC LIMIT 300");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            Ok(SecurityFindingRecord {
                id: r.get(0)?,
                scope_id: r.get(1)?,
                title: r.get(2)?,
                severity: r.get(3)?,
                status: r.get(4)?,
                affected_asset: r.get(5)?,
                evidence: r.get(6)?,
                reproduction_notes: r.get(7)?,
                remediation: r.get(8)?,
                created_at: r.get(9)?,
                updated_at: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn create_security_finding(
        &self,
        req: NewSecurityFinding,
    ) -> Result<SecurityFindingRecord, StoreError> {
        let title = req.title.trim().to_string();
        if title.is_empty() {
            return Err(StoreError::InvalidInput(
                "Judul finding wajib diisi.".to_string(),
            ));
        }
        let sev = match req.severity.trim().to_ascii_lowercase().as_str() {
            "critical" | "high" | "medium" | "low" | "info" => {
                req.severity.trim().to_ascii_lowercase()
            }
            _ => "medium".to_string(),
        };
        let status = match req.status.trim().to_ascii_lowercase().as_str() {
            "open" | "verified" | "mitigated" | "accepted" => {
                req.status.trim().to_ascii_lowercase()
            }
            _ => "open".to_string(),
        };
        let now = now_iso();
        let rec = SecurityFindingRecord {
            id: Uuid::new_v4().to_string(),
            scope_id: req.scope_id,
            title: redact_secrets(&title),
            severity: sev,
            status,
            affected_asset: req.affected_asset.trim().to_string(),
            evidence: redact_secrets(req.evidence.trim()),
            reproduction_notes: redact_secrets(req.reproduction_notes.trim()),
            remediation: redact_secrets(req.remediation.trim()),
            created_at: now.clone(),
            updated_at: now,
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO security_findings (
                id, scope_id, title, severity, status, affected_asset, evidence,
                reproduction_notes, remediation, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                rec.id,
                rec.scope_id,
                rec.title,
                rec.severity,
                rec.status,
                rec.affected_asset,
                rec.evidence,
                rec.reproduction_notes,
                rec.remediation,
                rec.created_at,
                rec.updated_at,
            ],
        )?;
        Ok(rec)
    }

    pub fn update_security_finding_status(&self, id: &str, status: &str) -> Result<(), StoreError> {
        let valid = match status.trim().to_ascii_lowercase().as_str() {
            "open" | "verified" | "mitigated" | "accepted" => status.trim().to_ascii_lowercase(),
            _ => {
                return Err(StoreError::InvalidInput(
                    "Status finding harus open/verified/mitigated/accepted.".to_string(),
                ))
            }
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "UPDATE security_findings SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![valid, now_iso(), id],
        )?;
        Ok(())
    }

    pub fn delete_security_finding(&self, id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute("DELETE FROM security_findings WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn append_security_audit(
        &self,
        req: NewSecurityAuditLog,
    ) -> Result<SecurityAuditRecord, StoreError> {
        let rec = SecurityAuditRecord {
            id: Uuid::new_v4().to_string(),
            scope_id: req.scope_id,
            action: req.action.trim().to_string(),
            target: redact_secrets(req.target.trim()),
            tool: req.tool.trim().to_string(),
            confirmed_by_user: req.confirmed_by_user,
            outcome: req.outcome.trim().to_string(),
            details_redacted: redact_secrets(req.details.trim()),
            created_at: now_iso(),
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO security_audit_logs (
                id, scope_id, action, target, tool, confirmed_by_user, outcome, details_redacted, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.id,
                rec.scope_id,
                rec.action,
                rec.target,
                rec.tool,
                if rec.confirmed_by_user { 1_i64 } else { 0_i64 },
                rec.outcome,
                rec.details_redacted,
                rec.created_at,
            ],
        )?;
        Ok(rec)
    }

    pub fn list_security_audit_logs(
        &self,
        scope_id: Option<&str>,
    ) -> Result<Vec<SecurityAuditRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut sql = String::from(
            "SELECT id, scope_id, action, target, tool, confirmed_by_user, outcome, details_redacted, created_at
             FROM security_audit_logs ",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(sid) = scope_id.filter(|s| !s.is_empty()) {
            sql.push_str("WHERE scope_id = ? ");
            args.push(rusqlite::types::Value::Text(sid.to_string()));
        }
        sql.push_str("ORDER BY created_at DESC LIMIT 200");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            let conf_i: i64 = r.get(5)?;
            Ok(SecurityAuditRecord {
                id: r.get(0)?,
                scope_id: r.get(1)?,
                action: r.get(2)?,
                target: r.get(3)?,
                tool: r.get(4)?,
                confirmed_by_user: conf_i != 0,
                outcome: r.get(6)?,
                details_redacted: r.get(7)?,
                created_at: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // --- Settings ---
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let val: Option<String> = conn
            .query_row(
                "SELECT value_json FROM app_settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn set_setting(&self, key: &str, value_json: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO app_settings(key, value_json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![key, value_json, now_iso()],
        )?;
        Ok(())
    }

    // --- Milestone 6: Extensions & AI Assistant ---
    fn map_extension_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ExtensionRecord> {
        let en: i64 = r.get(4)?;
        Ok(ExtensionRecord {
            id: r.get(0)?,
            name: r.get(1)?,
            version: r.get(2)?,
            description: r.get(3)?,
            enabled: en != 0,
            trust_state: r.get(5)?,
            integrity_status: r.get(6)?,
            install_dir: r.get(7)?,
            manifest_json: r.get(8)?,
            permissions_json: r.get(9)?,
            granted_permissions_json: r.get(10)?,
            installed_at: r.get(11)?,
            updated_at: r.get(12)?,
        })
    }

    pub fn list_extensions(&self) -> Result<Vec<ExtensionRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, version, description, enabled, trust_state, integrity_status,
                    install_dir, manifest_json, permissions_json, granted_permissions_json,
                    installed_at, updated_at
             FROM extensions
             ORDER BY updated_at DESC",
        )?;
        let rows = stmt.query_map([], Self::map_extension_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_extension(&self, id: &str) -> Result<ExtensionRecord, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.query_row(
            "SELECT id, name, version, description, enabled, trust_state, integrity_status,
                    install_dir, manifest_json, permissions_json, granted_permissions_json,
                    installed_at, updated_at
             FROM extensions WHERE id = ?1",
            params![id],
            Self::map_extension_row,
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("Ekstensi '{id}'")))
    }

    pub fn upsert_extension(
        &self,
        input: UpsertExtensionInput,
    ) -> Result<ExtensionRecord, StoreError> {
        let now = now_iso();
        let conn = self.conn.lock().expect("store lock poisoned");
        // Always resets enabled=0 and trust_state='untrusted' on fresh install OR update
        // so updated manifests cannot silently inherit previous permissions!
        conn.execute(
            "INSERT INTO extensions (
                id, name, version, description, enabled, trust_state, integrity_status,
                install_dir, manifest_json, permissions_json, granted_permissions_json,
                installed_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, 0, 'untrusted', ?5, ?6, ?7, ?8, '[]', ?9, ?9)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                version = excluded.version,
                description = excluded.description,
                enabled = 0,
                trust_state = 'untrusted',
                integrity_status = excluded.integrity_status,
                install_dir = excluded.install_dir,
                manifest_json = excluded.manifest_json,
                permissions_json = excluded.permissions_json,
                granted_permissions_json = '[]',
                updated_at = excluded.updated_at",
            params![
                input.id,
                input.name,
                input.version,
                input.description,
                input.integrity_status,
                input.install_dir,
                input.manifest_json,
                input.permissions_json,
                now,
            ],
        )?;
        drop(conn);
        self.get_extension(&input.id)
    }

    pub fn set_extension_approval(
        &self,
        id: &str,
        enabled: bool,
        granted_permissions: &[String],
    ) -> Result<ExtensionRecord, StoreError> {
        let trust = if enabled {
            "user_approved"
        } else {
            "untrusted"
        };
        let granted_json = if enabled {
            serde_json::to_string(granted_permissions)?
        } else {
            "[]".to_string()
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        let changed = conn.execute(
            "UPDATE extensions
             SET enabled = ?1, trust_state = ?2, granted_permissions_json = ?3, updated_at = ?4
             WHERE id = ?5",
            params![
                if enabled { 1_i64 } else { 0_i64 },
                trust,
                granted_json,
                now_iso(),
                id,
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("Ekstensi '{id}'")));
        }
        drop(conn);
        self.get_extension(id)
    }

    pub fn delete_extension(&self, id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute("DELETE FROM extensions WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn append_extension_log(
        &self,
        extension_id: &str,
        level: &str,
        message: &str,
    ) -> Result<ExtensionLogRecord, StoreError> {
        let rec = ExtensionLogRecord {
            id: Uuid::new_v4().to_string(),
            extension_id: extension_id.to_string(),
            level: level.to_string(),
            message_redacted: redact_secrets(message.trim()),
            created_at: now_iso(),
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO extension_logs(id, extension_id, level, message_redacted, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rec.id,
                rec.extension_id,
                rec.level,
                rec.message_redacted,
                rec.created_at
            ],
        )?;
        Ok(rec)
    }

    pub fn list_extension_logs(
        &self,
        extension_id: Option<&str>,
    ) -> Result<Vec<ExtensionLogRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut sql = String::from(
            "SELECT id, extension_id, level, message_redacted, created_at FROM extension_logs ",
        );
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(eid) = extension_id.filter(|s| !s.is_empty()) {
            sql.push_str("WHERE extension_id = ? ");
            args.push(rusqlite::types::Value::Text(eid.to_string()));
        }
        sql.push_str("ORDER BY created_at DESC LIMIT 200");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            Ok(ExtensionLogRecord {
                id: r.get(0)?,
                extension_id: r.get(1)?,
                level: r.get(2)?,
                message_redacted: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_ai_providers(&self) -> Result<Vec<AiProviderRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, name, provider_kind, base_url, model_id, is_default, enabled, created_at, updated_at
             FROM ai_providers
             ORDER BY is_default DESC, updated_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let def_i: i64 = r.get(5)?;
            let en_i: i64 = r.get(6)?;
            Ok(AiProviderRecord {
                id: r.get(0)?,
                name: r.get(1)?,
                provider_kind: r.get(2)?,
                base_url: r.get(3)?,
                model_id: r.get(4)?,
                is_default: def_i != 0,
                enabled: en_i != 0,
                created_at: r.get(7)?,
                updated_at: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn create_ai_provider(&self, req: NewAiProvider) -> Result<AiProviderRecord, StoreError> {
        let name = req.name.trim().to_string();
        let kind = req.provider_kind.trim().to_string();
        let base_url = req.base_url.trim().trim_end_matches('/').to_string();
        let model_id = req.model_id.trim().to_string();
        if name.is_empty() || base_url.is_empty() || model_id.is_empty() {
            return Err(StoreError::InvalidInput(
                "Nama provider, base URL, dan model ID wajib diisi.".to_string(),
            ));
        }
        if !matches!(
            kind.as_str(),
            "openai_compatible" | "anthropic" | "gemini" | "ollama_local"
        ) {
            return Err(StoreError::InvalidInput(format!(
                "Tipe provider '{kind}' tidak didukung."
            )));
        }
        let now = now_iso();
        let rec = AiProviderRecord {
            id: Uuid::new_v4().to_string(),
            name,
            provider_kind: kind,
            base_url,
            model_id,
            is_default: req.is_default,
            enabled: true,
            created_at: now.clone(),
            updated_at: now,
        };
        let mut conn = self.conn.lock().expect("store lock poisoned");
        let tx = conn.transaction()?;
        if rec.is_default {
            tx.execute("UPDATE ai_providers SET is_default = 0", [])?;
        }
        tx.execute(
            "INSERT INTO ai_providers (id, name, provider_kind, base_url, model_id, is_default, enabled, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8)",
            params![
                rec.id,
                rec.name,
                rec.provider_kind,
                rec.base_url,
                rec.model_id,
                if rec.is_default { 1_i64 } else { 0_i64 },
                rec.created_at,
                rec.updated_at,
            ],
        )?;
        tx.commit()?;
        Ok(rec)
    }

    pub fn set_default_ai_provider(&self, id: &str) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().expect("store lock poisoned");
        let tx = conn.transaction()?;
        tx.execute("UPDATE ai_providers SET is_default = 0", [])?;
        let changed = tx.execute(
            "UPDATE ai_providers SET is_default = 1, updated_at = ?1 WHERE id = ?2",
            params![now_iso(), id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("AI provider '{id}'")));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delete_ai_provider(&self, id: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute("DELETE FROM ai_providers WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn append_ai_usage(&self, log: NewAiUsageLog) -> Result<AiUsageRecord, StoreError> {
        let rec = AiUsageRecord {
            id: Uuid::new_v4().to_string(),
            provider_id: log.provider_id,
            model_id: log.model_id,
            task_kind: log.task_kind,
            prompt_chars: log.prompt_chars,
            input_tokens: log.input_tokens,
            output_tokens: log.output_tokens,
            estimated_cost_usd: log.estimated_cost_usd,
            status: log.status,
            created_at: now_iso(),
        };
        let conn = self.conn.lock().expect("store lock poisoned");
        conn.execute(
            "INSERT INTO ai_usage_logs (
                id, provider_id, model_id, task_kind, prompt_chars, input_tokens,
                output_tokens, estimated_cost_usd, status, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                rec.id,
                rec.provider_id,
                rec.model_id,
                rec.task_kind,
                i64::try_from(rec.prompt_chars).unwrap_or(0),
                i64::try_from(rec.input_tokens).unwrap_or(0),
                i64::try_from(rec.output_tokens).unwrap_or(0),
                rec.estimated_cost_usd,
                rec.status,
                rec.created_at,
            ],
        )?;
        Ok(rec)
    }

    pub fn list_ai_usage(&self) -> Result<Vec<AiUsageRecord>, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, provider_id, model_id, task_kind, prompt_chars, input_tokens,
                    output_tokens, estimated_cost_usd, status, created_at
             FROM ai_usage_logs
             ORDER BY created_at DESC LIMIT 200",
        )?;
        let rows = stmt.query_map([], |r| {
            let p_i: i64 = r.get(4)?;
            let in_i: i64 = r.get(5)?;
            let out_i: i64 = r.get(6)?;
            Ok(AiUsageRecord {
                id: r.get(0)?,
                provider_id: r.get(1)?,
                model_id: r.get(2)?,
                task_kind: r.get(3)?,
                prompt_chars: usize::try_from(p_i).unwrap_or(0),
                input_tokens: u64::try_from(in_i).unwrap_or(0),
                output_tokens: u64::try_from(out_i).unwrap_or(0),
                estimated_cost_usd: r.get(7)?,
                status: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn export_session_markdown(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<String, StoreError> {
        let records = self.search_command_records(HistoryQuery {
            workspace_id: workspace_id.map(str::to_string),
            limit: Some(200),
            ..Default::default()
        })?;
        let checkpoints = self.list_checkpoints(workspace_id)?;

        let mut md = String::from("# Laporan Sesi Eksekusi NEXUS\n\n");
        md.push_str(&format!("Dibuat pada: `{}`\n\n", now_iso()));

        md.push_str("## Checkpoints\n");
        if checkpoints.is_empty() {
            md.push_str("- (Belum ada checkpoint)\n");
        } else {
            for cp in &checkpoints {
                md.push_str(&format!(
                    "- **[{}]** `{}` — {}\n",
                    cp.created_at, cp.title, cp.notes
                ));
            }
        }

        md.push_str("\n## Riwayat Perintah & Task\n");
        if records.is_empty() {
            md.push_str("- (Belum ada catatan perintah)\n");
        } else {
            for r in &records {
                md.push_str(&format!(
                    "- `{}` | `{}` | status: **{}** | exit: `{}` | `{}`\n",
                    r.started_at,
                    r.source,
                    r.state,
                    r.exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    r.command_text_redacted.replace('\n', " ")
                ));
            }
        }
        Ok(md)
    }

    pub fn run_diagnostics(&self, data_dir: &Path) -> Result<StoreDiagnostics, StoreError> {
        let conn = self.conn.lock().expect("store lock poisoned");
        let schema_version: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let integrity_message: String = conn
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
            .unwrap_or_else(|e| format!("error: {e}"));
        let integrity_ok = integrity_message.eq_ignore_ascii_case("ok");
        drop(conn);

        let db_size_bytes = fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0);

        Ok(StoreDiagnostics {
            schema_version,
            integrity_ok,
            integrity_message,
            db_size_bytes,
            transcripts_bytes: dir_size_bytes(&data_dir.join("transcripts")),
            task_outputs_bytes: dir_size_bytes(&data_dir.join("task-outputs")),
            captures_bytes: dir_size_bytes(&data_dir.join("captures")),
            exports_bytes: dir_size_bytes(&data_dir.join("exports")),
            tmp_bytes: dir_size_bytes(&data_dir.join("tmp")),
        })
    }

    pub fn clear_temp_cache(data_dir: &Path) -> Result<usize, StoreError> {
        let tmp_dir = data_dir.join("tmp");
        let Ok(rd) = fs::read_dir(&tmp_dir) else {
            return Ok(0);
        };
        let mut count = 0usize;
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() && fs::remove_file(&p).is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            }
        }
    }
    total
}

pub fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_migrations_and_fts5_search_with_redaction() {
        let store = NexusStore::open_in_memory().expect("open memory db");
        let workspaces = store.list_workspaces().expect("default workspace");
        assert_eq!(workspaces.len(), 1);
        let ws_id = workspaces[0].id.clone();

        let rec = store
            .insert_command_record(NewCommandRecord {
                workspace_id: Some(ws_id.clone()),
                session_id: None,
                source: "task_runner".to_string(),
                command_text: "git clone https://user:secretpass@github.com/org/repo.git"
                    .to_string(),
                cwd: default_home_dir(),
                started_at: None,
                ended_at: None,
                duration_ms: Some(120),
                exit_code: Some(0),
                state: "succeeded".to_string(),
                output_ref: None,
                metadata_json: None,
            })
            .expect("insert record");

        assert!(!rec.command_text_redacted.contains("secretpass"));
        assert!(rec.command_text_redacted.contains("[REDACTED]"));

        let found = store
            .search_command_records(HistoryQuery {
                search: Some("git clone".to_string()),
                ..Default::default()
            })
            .expect("fts search");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, rec.id);

        let bookmarked = store.toggle_command_bookmark(&rec.id).expect("bookmark");
        assert!(bookmarked);

        let cp = store
            .create_checkpoint(
                Some(&ws_id),
                "Repo cloned",
                "Tahap 1 beres",
                vec![rec.id.clone()],
            )
            .expect("checkpoint");
        assert_eq!(cp.related_record_ids.len(), 1);

        let md = store.export_session_markdown(Some(&ws_id)).expect("export");
        assert!(md.contains("Repo cloned"));
        assert!(!md.contains("secretpass"));

        let scope = store
            .create_security_scope(NewSecurityScope {
                workspace_id: Some(ws_id),
                name: "Local Test Lab".to_string(),
                lab_profile: "localhost".to_string(),
                authorization_type: "owned_lab".to_string(),
                authorization_ref: "Owned local test lab".to_string(),
                target_allowlist: vec!["127.0.0.1".to_string()],
                exclusions: vec![],
                permitted_tests: vec!["passive_headers".to_string()],
                time_window_start: String::new(),
                time_window_end: String::new(),
                max_rate_per_sec: 5,
                notes: "Token=topsecret123".to_string(),
            })
            .expect("create security scope");
        assert!(!scope.notes.contains("topsecret123"));

        let finding = store
            .create_security_finding(NewSecurityFinding {
                scope_id: scope.id.clone(),
                title: "Missing CSP header".to_string(),
                severity: "low".to_string(),
                status: "open".to_string(),
                affected_asset: "http://127.0.0.1:8080".to_string(),
                evidence: "Authorization: Bearer myjwt999".to_string(),
                reproduction_notes: "curl -I http://127.0.0.1:8080".to_string(),
                remediation: "Set Content-Security-Policy header".to_string(),
            })
            .expect("create finding");
        assert!(!finding.evidence.contains("myjwt999"));

        let audit = store
            .append_security_audit(NewSecurityAuditLog {
                scope_id: Some(scope.id.clone()),
                action: "passive_check".to_string(),
                target: "127.0.0.1".to_string(),
                tool: "http_headers".to_string(),
                confirmed_by_user: true,
                outcome: "ok".to_string(),
                details: "secret=abc12345".to_string(),
            })
            .expect("append audit");
        assert!(!audit.details_redacted.contains("abc12345"));

        let ext = store
            .upsert_extension(UpsertExtensionInput {
                id: "acme.sample-ext".to_string(),
                name: "Sample Ext".to_string(),
                version: "0.1.0".to_string(),
                description: "Demo".to_string(),
                integrity_status: "verified_sha256".to_string(),
                install_dir: "C:\\temp\\ext".to_string(),
                manifest_json: "{}".to_string(),
                permissions_json: "[\"workspace_read\"]".to_string(),
            })
            .expect("upsert ext");
        assert!(!ext.enabled);
        assert_eq!(ext.trust_state, "untrusted");

        let prov = store
            .create_ai_provider(NewAiProvider {
                name: "Local Ollama".to_string(),
                provider_kind: "ollama_local".to_string(),
                base_url: "http://127.0.0.1:11434".to_string(),
                model_id: "llama3.2".to_string(),
                is_default: true,
            })
            .expect("create ai provider");
        assert!(prov.is_default);
    }
}
