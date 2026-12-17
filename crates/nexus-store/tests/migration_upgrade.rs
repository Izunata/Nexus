use nexus_store::{HistoryQuery, NewCommandRecord, NexusStore};
use rusqlite::{params, Connection};
use std::env;
use std::fs;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[test]
fn upgrades_v1_database_to_v7_preserving_user_data_and_backfilling_fts5() {
    let dir = env::temp_dir().join(format!("nexus-upgrade-test-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("legacy-v1.sqlite");

    // Seed a real Milestone 2 v1 database BEFORE FTS5 or Milestone 3-7 existed
    {
        let conn = Connection::open(&db_path).expect("create legacy db");
        conn.execute_batch(
            "CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            );
            CREATE TABLE workspaces (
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
            CREATE TABLE checkpoints (
                id TEXT PRIMARY KEY,
                workspace_id TEXT REFERENCES workspaces(id) ON DELETE SET NULL,
                title TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                related_record_ids_json TEXT NOT NULL DEFAULT '[]'
            );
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
        )
        .unwrap();

        conn.execute(
            "INSERT INTO schema_migrations(version, name, applied_at) VALUES (1, '0001_initial_milestone2', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO workspaces(id, name, root_path, description, created_at, updated_at)
             VALUES ('ws-legacy', 'Legacy Project', 'C:\\Legacy', 'Saved user project', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO app_settings(key, value_json, updated_at) VALUES (?1, ?2, '2026-01-01T00:00:00Z')",
            params!["active_workspace_id", "\"ws-legacy\""],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO command_records(id, workspace_id, session_id, source, command_text_redacted, cwd, started_at, state, note)
             VALUES ('rec-v1', 'ws-legacy', NULL, 'task_runner', 'cargo check --workspace legacy', 'C:\\Legacy', '2026-01-01T00:00:00Z', 'succeeded', 'v1 command')",
            [],
        )
        .unwrap();
    }

    // Re-open via NexusStore::open_at to execute upgrade migrations 2..7
    let store = NexusStore::open_at(&db_path).expect("upgrade legacy db");
    let diag = store.run_diagnostics(&dir).expect("diagnostics");
    assert_eq!(diag.schema_version, 7);
    assert!(diag.integrity_ok, "integrity: {}", diag.integrity_message);

    // User setting & workspace must survive upgrade untouched
    let active_ws = store.get_setting("active_workspace_id").unwrap();
    assert_eq!(active_ws.as_deref(), Some("\"ws-legacy\""));
    let workspaces = store.list_workspaces().unwrap();
    assert!(workspaces
        .iter()
        .any(|w| w.id == "ws-legacy" && w.name == "Legacy Project"));

    // Migration 7 backfill ensures v1 record is searchable via FTS5!
    let hits = store
        .search_command_records(HistoryQuery {
            search: Some("legacy".to_string()),
            ..Default::default()
        })
        .expect("search upgraded fts5");
    assert!(
        hits.iter().any(|r| r.id == "rec-v1"),
        "expected legacy v1 command record to be indexed in FTS5 after upgrade"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn handles_bulk_history_insert_and_fts5_search_within_budget() {
    let store = NexusStore::open_in_memory().expect("open store");
    let started = Instant::now();

    for i in 0..500 {
        store
            .insert_command_record(NewCommandRecord {
                workspace_id: None,
                session_id: None,
                source: "task_runner".to_string(),
                command_text: if i == 333 {
                    "npm run build-needle-artifact".to_string()
                } else {
                    format!("echo routine step number {i}")
                },
                cwd: "C:\\".to_string(),
                started_at: None,
                ended_at: None,
                duration_ms: Some(12),
                exit_code: Some(0),
                state: "succeeded".to_string(),
                output_ref: None,
                metadata_json: None,
            })
            .expect("insert");
    }

    let found = store
        .search_command_records(HistoryQuery {
            search: Some("needle".to_string()),
            ..Default::default()
        })
        .expect("fts query");
    assert_eq!(found.len(), 1);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "500 record insert + FTS5 search exceeded 5s budget: {:?}",
        started.elapsed()
    );
}
