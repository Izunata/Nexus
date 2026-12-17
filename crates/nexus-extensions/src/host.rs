use crate::manifest::{compute_file_sha256, validate_manifest, ExtensionManifest};
use crate::ExtensionError;
use nexus_history::redact_secrets;
use nexus_process::JobHandle;
use nexus_store::{ExtensionRecord, NexusStore, UpsertExtensionInput};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionRunResult {
    pub extension_id: String,
    pub command_id: String,
    pub success: bool,
    pub output_text: String,
    pub data_json: Option<Value>,
    pub stderr_redacted: String,
    pub duration_ms: u64,
}

fn find_runtime_exe(runtime: &str) -> Result<String, ExtensionError> {
    let candidates: &[&str] = match runtime {
        "python" => &["python.exe", "python3.exe"],
        "node" => &["node.exe"],
        "powershell" => &["pwsh.exe", "powershell.exe"],
        _ => return Ok(String::new()),
    };

    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            for bin in candidates {
                let full = dir.join(bin);
                if full.is_file() {
                    return Ok(full.to_string_lossy().to_string());
                }
            }
        }
    }

    if runtime == "powershell" {
        let sys_ps = Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        if sys_ps.is_file() {
            return Ok(sys_ps.to_string_lossy().to_string());
        }
    }

    Err(ExtensionError::ExecutionFailed(
        runtime.to_string(),
        format!("Runtime '{runtime}' tidak ditemukan di PATH Windows."),
    ))
}

fn copy_dir_flat_safe(src_dir: &Path, dst_dir: &Path) -> Result<(), ExtensionError> {
    if dst_dir.exists() {
        fs::remove_dir_all(dst_dir)?;
    }
    fs::create_dir_all(dst_dir)?;

    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_flat_safe(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

pub fn install_extension_from_dir(
    store: &NexusStore,
    extensions_root: &Path,
    source_dir: &Path,
) -> Result<ExtensionRecord, ExtensionError> {
    let manifest_path = source_dir.join("nexus-extension.json");
    if !manifest_path.is_file() {
        return Err(ExtensionError::InvalidManifest(
            "File 'nexus-extension.json' tidak ditemukan di folder sumber.".to_string(),
        ));
    }

    let raw_manifest = fs::read_to_string(&manifest_path)?;
    let manifest: ExtensionManifest = serde_json::from_str(&raw_manifest)
        .map_err(|e| ExtensionError::InvalidManifest(format!("JSON manifest tidak valid: {e}")))?;
    let (_, integrity_status) = validate_manifest(&manifest, source_dir)?;

    let install_dir = extensions_root.join(&manifest.id);
    if fs::canonicalize(source_dir).ok() != fs::canonicalize(&install_dir).ok() {
        copy_dir_flat_safe(source_dir, &install_dir)?;
    }
    let clean_dir = fs::canonicalize(&install_dir)?
        .to_string_lossy()
        .strip_prefix(r"\\?\")
        .map(ToString::to_string)
        .unwrap_or_else(|| install_dir.to_string_lossy().to_string());

    let perms_json = serde_json::to_string(&manifest.permissions)
        .map_err(|e| ExtensionError::InvalidManifest(e.to_string()))?;

    let rec = store
        .upsert_extension(UpsertExtensionInput {
            id: manifest.id.clone(),
            name: manifest.name,
            version: manifest.version,
            description: manifest.description,
            integrity_status,
            install_dir: clean_dir,
            manifest_json: raw_manifest,
            permissions_json: perms_json,
        })
        .map_err(|e| ExtensionError::ExecutionFailed("store".to_string(), e.to_string()))?;

    let _ = store.append_extension_log(
        &rec.id,
        "info",
        "Ekstensi terpasang dalam status NONAKTIF & BELUM DIPERCAYA. Tinjau izin sebelum mengaktifkan.",
    );

    Ok(rec)
}

pub fn create_starter_sample_extension(
    store: &NexusStore,
    extensions_root: &Path,
) -> Result<ExtensionRecord, ExtensionError> {
    let sample_dir = extensions_root.join("nexus.text-tools");
    fs::create_dir_all(&sample_dir)?;

    let script_path = sample_dir.join("main.py");
    let script_body = r#"import base64
import hashlib
import json
import sys

def handle_request(req):
    params = req.get("params", {})
    cmd = params.get("commandId", "")
    text = params.get("input", "") or ""
    if cmd == "sha256":
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return {"outputText": f"SHA-256 ({len(text)} chars): {digest}", "sha256": digest}
    if cmd == "b64encode":
        enc = base64.b64encode(text.encode("utf-8")).decode("ascii")
        return {"outputText": enc}
    if cmd == "json_pretty":
        parsed = json.loads(text)
        return {"outputText": json.dumps(parsed, indent=2, ensure_ascii=False)}
    raise ValueError(f"Unknown command: {cmd}")

def main():
    raw = sys.stdin.readline()
    req = json.loads(raw)
    try:
        res = handle_request(req)
        resp = {"jsonrpc": "2.0", "id": req.get("id"), "result": res}
    except Exception as exc:
        resp = {"jsonrpc": "2.0", "id": req.get("id"), "error": {"code": -32000, "message": str(exc)}}
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
    sys.stdout.flush()

if __name__ == "__main__":
    main()
"#;
    fs::write(&script_path, script_body.as_bytes())?;
    let sha = compute_file_sha256(&script_path)?;

    let manifest = ExtensionManifest {
        id: "nexus.text-tools".to_string(),
        name: "NEXUS Offline Text & Hash Utilities".to_string(),
        version: "1.0.0".to_string(),
        api_version: "1.0".to_string(),
        description:
            "Contoh ekstensi resmi out-of-process (JSON-RPC stdin/stdout): SHA-256, Base64, & JSON formatter offline."
                .to_string(),
        supported_os: vec!["windows".to_string()],
        runtime: "python".to_string(),
        entry_point: "main.py".to_string(),
        entry_sha256: Some(sha),
        commands: vec![
            crate::manifest::ExtensionCommandDef {
                id: "sha256".to_string(),
                title: "Hitung Hash SHA-256 Teks".to_string(),
                description: "Menghitung digest SHA-256 UTF-8 tanpa akses jaringan.".to_string(),
                accepts_input: true,
            },
            crate::manifest::ExtensionCommandDef {
                id: "b64encode".to_string(),
                title: "Encode Base64".to_string(),
                description: "Mengubah teks menjadi Base64 standar.".to_string(),
                accepts_input: true,
            },
            crate::manifest::ExtensionCommandDef {
                id: "json_pretty".to_string(),
                title: "Rapikan JSON (Pretty Print)".to_string(),
                description: "Memformat ulang JSON dengan indentasi rapi.".to_string(),
                accepts_input: true,
            },
        ],
        permissions: vec!["process_execution".to_string()],
    };

    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| ExtensionError::InvalidManifest(e.to_string()))?;
    fs::write(
        sample_dir.join("nexus-extension.json"),
        manifest_json.as_bytes(),
    )?;

    install_extension_from_dir(store, extensions_root, &sample_dir)
}

pub fn execute_extension_command(
    store: &NexusStore,
    extension_id: &str,
    command_id: &str,
    input: &str,
    workspace_path: Option<&str>,
) -> Result<ExtensionRunResult, ExtensionError> {
    let rec = store
        .get_extension(extension_id)
        .map_err(|e| ExtensionError::ExecutionFailed(extension_id.to_string(), e.to_string()))?;

    if !rec.enabled || rec.trust_state != "user_approved" {
        return Err(ExtensionError::UntrustedOrDisabled(rec.id));
    }

    let manifest: ExtensionManifest = serde_json::from_str(&rec.manifest_json)
        .map_err(|e| ExtensionError::InvalidManifest(e.to_string()))?;
    let granted: Vec<String> =
        serde_json::from_str(&rec.granted_permissions_json).unwrap_or_default();

    for req_perm in &manifest.permissions {
        if !granted.iter().any(|g| g == req_perm) {
            let msg = format!(
                "Izin '{req_perm}' diperlukan oleh '{}' tetapi belum disetujui pengguna.",
                rec.id
            );
            let _ = store.append_extension_log(&rec.id, "warn", &msg);
            return Err(ExtensionError::MissingPermission(msg));
        }
    }

    if !manifest.commands.iter().any(|c| c.id == command_id) {
        return Err(ExtensionError::InvalidManifest(format!(
            "Perintah '{command_id}' tidak terdaftar di manifest '{}'.",
            rec.id
        )));
    }

    let ext_dir = Path::new(&rec.install_dir);
    let (entry_abs, _) = validate_manifest(&manifest, ext_dir)?;

    let (exe_program, mut args) = match manifest.runtime.as_str() {
        "python" => (
            find_runtime_exe("python")?,
            vec![entry_abs.to_string_lossy().to_string()],
        ),
        "node" => (
            find_runtime_exe("node")?,
            vec![entry_abs.to_string_lossy().to_string()],
        ),
        "powershell" => (
            find_runtime_exe("powershell")?,
            vec![
                "-NoProfile".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-File".to_string(),
                entry_abs.to_string_lossy().to_string(),
            ],
        ),
        "native_exe" => (entry_abs.to_string_lossy().to_string(), Vec::new()),
        other => {
            return Err(ExtensionError::ExecutionFailed(
                other.to_string(),
                "Runtime tidak didukung".to_string(),
            ))
        }
    };

    let ws_context = if granted.iter().any(|g| g == "workspace_read") {
        workspace_path.map(ToString::to_string)
    } else {
        None
    };

    let rpc_id = Uuid::new_v4().to_string();
    let rpc_req = json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "nexus/execute",
        "params": {
            "commandId": command_id,
            "input": input,
            "workspacePath": ws_context,
            "grantedPermissions": granted,
        }
    });
    let mut req_line = serde_json::to_string(&rpc_req)
        .map_err(|e| ExtensionError::ExecutionFailed(rec.id.clone(), e.to_string()))?;
    req_line.push('\n');

    let started = Instant::now();
    let mut cmd = Command::new(&exe_program);
    cmd.args(args.drain(..))
        .current_dir(ext_dir)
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
        .map_err(|e| ExtensionError::ExecutionFailed(rec.id.clone(), e.to_string()))?;

    #[cfg(target_os = "windows")]
    let _job = {
        let j = JobHandle::create_kill_on_close();
        if let Some(ref job) = j {
            let _ = job.assign_child(&child);
        }
        j
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(req_line.as_bytes());
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let t_out = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stdout_pipe {
            let _ = p.take(512 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let t_err = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stderr_pipe {
            let _ = p.take(32 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Duration::from_secs(15);
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if started.elapsed() >= deadline {
            timed_out = true;
            #[cfg(target_os = "windows")]
            if let Some(ref job) = _job {
                job.terminate();
            }
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(30));
    };

    let raw_out = t_out.join().unwrap_or_default();
    let raw_err = redact_secrets(&t_err.join().unwrap_or_default());
    let duration_ms = started.elapsed().as_millis() as u64;

    if timed_out {
        let _ = store.append_extension_log(
            &rec.id,
            "error",
            &format!("Eksekusi command '{command_id}' dihentikan karena timeout 15 detik."),
        );
        return Err(ExtensionError::ExecutionFailed(
            rec.id,
            "Ekstensi melewati batas waktu 15 detik.".to_string(),
        ));
    }

    let first_line = raw_out.lines().next().unwrap_or("").trim();
    let parsed_rpc: Value = serde_json::from_str(first_line).map_err(|e| {
        let _ = store.append_extension_log(
            &rec.id,
            "error",
            &format!("Output JSON-RPC tidak valid dari '{command_id}': {e} | stderr: {raw_err}"),
        );
        ExtensionError::ExecutionFailed(
            rec.id.clone(),
            format!(
                "Respons JSON-RPC tidak valid (exit {:?}): {e}",
                status.and_then(|s| s.code())
            ),
        )
    })?;

    if let Some(err_obj) = parsed_rpc.get("error") {
        let msg = redact_secrets(&err_obj.to_string());
        let _ = store.append_extension_log(&rec.id, "error", &format!("[{command_id}] {msg}"));
        return Ok(ExtensionRunResult {
            extension_id: rec.id,
            command_id: command_id.to_string(),
            success: false,
            output_text: msg,
            data_json: Some(err_obj.clone()),
            stderr_redacted: raw_err,
            duration_ms,
        });
    }

    let result_val = parsed_rpc.get("result").cloned().unwrap_or(Value::Null);
    let output_text = result_val
        .get("outputText")
        .and_then(|v| v.as_str())
        .map(redact_secrets)
        .unwrap_or_else(|| redact_secrets(&result_val.to_string()));

    let _ = store.append_extension_log(
        &rec.id,
        "info",
        &format!("Berhasil menjalankan '{command_id}' dalam {duration_ms} ms."),
    );

    Ok(ExtensionRunResult {
        extension_id: rec.id,
        command_id: command_id.to_string(),
        success: status.map(|s| s.success()).unwrap_or(false),
        output_text,
        data_json: Some(result_val),
        stderr_redacted: raw_err,
        duration_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_untrusted_by_default_permissions_integrity_and_runs_jsonrpc() {
        let store = NexusStore::open_in_memory().expect("open store");
        let ext_root = env::temp_dir().join(format!("nexus-ext-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&ext_root).unwrap();

        let rec = create_starter_sample_extension(&store, &ext_root).expect("create starter ext");
        assert!(!rec.enabled);
        assert_eq!(rec.trust_state, "untrusted");
        assert_eq!(rec.integrity_status, "verified_sha256");

        // Blocked while disabled/untrusted
        let blocked = execute_extension_command(&store, &rec.id, "sha256", "hello", None);
        assert!(matches!(
            blocked,
            Err(ExtensionError::UntrustedOrDisabled(_))
        ));

        // Approved without required 'process_execution' permission -> blocked
        store
            .set_extension_approval(&rec.id, true, &[])
            .expect("approve empty perms");
        let missing_perm = execute_extension_command(&store, &rec.id, "sha256", "hello", None);
        assert!(matches!(
            missing_perm,
            Err(ExtensionError::MissingPermission(_))
        ));

        // Grant permission and run JSON-RPC command out-of-process
        store
            .set_extension_approval(&rec.id, true, &["process_execution".to_string()])
            .expect("grant process_execution");
        let run = execute_extension_command(&store, &rec.id, "sha256", "nexus", None)
            .expect("execute json-rpc command");
        assert!(run.success);
        assert!(run.output_text.contains("SHA-256"));

        // Tamper entry_point file on disk -> integrity mismatch blocks run
        let entry = Path::new(&rec.install_dir).join("main.py");
        fs::write(&entry, "# tampered\n").expect("tamper script");
        let tampered = execute_extension_command(&store, &rec.id, "sha256", "nexus", None);
        assert!(matches!(
            tampered,
            Err(ExtensionError::IntegrityMismatch(_))
        ));

        let _ = fs::remove_dir_all(&ext_root);
    }
}
