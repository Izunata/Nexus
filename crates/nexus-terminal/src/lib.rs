use nexus_core::{default_home_dir, ProfileAvailability, ShellProfile};
use nexus_history::{redact_secrets, strip_ansi};
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use serde::Serialize;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use thiserror::Error;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum TerminalError {
    #[error("Profil shell '{0}' tidak tersedia: {1}")]
    ProfileUnavailable(String, String),
    #[error("Direktori kerja tidak valid atau tidak ditemukan: {0}")]
    InvalidWorkingDirectory(String),
    #[error("Gagal membuat sesi ConPTY: {0}")]
    PtyCreationFailed(String),
    #[error("Sesi terminal '{0}' tidak ditemukan")]
    SessionNotFound(String),
    #[error("Gagal menulis input ke PTY: {0}")]
    WriteFailed(String),
    #[error("Gagal mengubah ukuran PTY: {0}")]
    ResizeFailed(String),
    #[error("Gagal mengelola file transkrip: {0}")]
    TranscriptIo(#[from] std::io::Error),
}

#[derive(Debug, Clone, Default)]
pub struct SessionOptions {
    pub session_id_override: Option<String>,
    pub requested_cwd: Option<String>,
    pub cols: u16,
    pub rows: u16,
    pub extra_args: Vec<String>,
    pub extra_env: HashMap<String, String>,
    pub transcript_path: Option<PathBuf>,
    pub tracking_mode: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalSessionInfo {
    pub session_id: String,
    pub profile_id: String,
    pub profile_name: String,
    pub executable_path: String,
    pub cwd: String,
    pub tracking_mode: String,
    pub transcript_enabled: bool,
    pub transcript_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalOutputEvent {
    pub session_id: String,
    pub data: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalExitEvent {
    pub session_id: String,
    pub exit_code: Option<u32>,
    pub reason: String,
}

struct SessionHandle {
    info: TerminalSessionInfo,
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    closed: Arc<AtomicBool>,
    transcript_writer: Arc<Mutex<Option<BufWriter<File>>>>,
}

#[derive(Default)]
pub struct TerminalManager {
    sessions: Arc<Mutex<HashMap<String, SessionHandle>>>,
}

impl TerminalManager {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn list_sessions(&self) -> Vec<TerminalSessionInfo> {
        let guard = self.sessions.lock().expect("terminal lock poisoned");
        guard.values().map(|s| s.info.clone()).collect()
    }

    pub fn create_session<FOut, FExit>(
        &self,
        profile: &ShellProfile,
        options: SessionOptions,
        on_output: FOut,
        on_exit: FExit,
    ) -> Result<TerminalSessionInfo, TerminalError>
    where
        FOut: Fn(TerminalOutputEvent) + Send + Sync + 'static,
        FExit: Fn(TerminalExitEvent) + Send + Sync + 'static,
    {
        if profile.availability != ProfileAvailability::Available {
            return Err(TerminalError::ProfileUnavailable(
                profile.name.clone(),
                profile.status_detail.clone(),
            ));
        }

        let exe_path = Path::new(&profile.executable_path);
        if !exe_path.is_file() {
            return Err(TerminalError::ProfileUnavailable(
                profile.name.clone(),
                format!("Executable tidak ditemukan: {}", profile.executable_path),
            ));
        }

        let cwd = match options.requested_cwd {
            Some(dir) if !dir.trim().is_empty() => {
                let p = Path::new(dir.trim());
                if !p.is_dir() {
                    return Err(TerminalError::InvalidWorkingDirectory(dir));
                }
                p.to_string_lossy().to_string()
            }
            _ => default_home_dir(),
        };

        let safe_cols = options.cols.max(20);
        let safe_rows = options.rows.max(5);

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: safe_rows,
                cols: safe_cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| TerminalError::PtyCreationFailed(e.to_string()))?;

        let mut cmd = CommandBuilder::new(&profile.executable_path);
        for arg in &profile.default_args {
            cmd.arg(arg);
        }
        for arg in &options.extra_args {
            cmd.arg(arg);
        }
        cmd.cwd(&cwd);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        for (k, v) in &options.extra_env {
            cmd.env(k, v);
        }

        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| TerminalError::PtyCreationFailed(e.to_string()))?;
        drop(pair.slave);

        let killer = child.clone_killer();
        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| TerminalError::PtyCreationFailed(e.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| TerminalError::PtyCreationFailed(e.to_string()))?;

        let session_id = options
            .session_id_override
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let transcript_writer_opt = match &options.transcript_path {
            Some(path) => Some(open_transcript_writer(path)?),
            None => None,
        };
        let transcript_writer = Arc::new(Mutex::new(transcript_writer_opt));

        let tracking_mode = if options.tracking_mode.trim().is_empty() {
            "session_only".to_string()
        } else {
            options.tracking_mode
        };

        let info = TerminalSessionInfo {
            session_id: session_id.clone(),
            profile_id: profile.id.clone(),
            profile_name: profile.name.clone(),
            executable_path: profile.executable_path.clone(),
            cwd,
            tracking_mode,
            transcript_enabled: options.transcript_path.is_some(),
            transcript_path: options
                .transcript_path
                .map(|p| p.to_string_lossy().to_string()),
        };

        let closed = Arc::new(AtomicBool::new(false));
        let handle = SessionHandle {
            info: info.clone(),
            master: pair.master,
            writer,
            killer,
            closed: Arc::clone(&closed),
            transcript_writer: Arc::clone(&transcript_writer),
        };

        {
            let mut guard = self.sessions.lock().expect("terminal lock poisoned");
            guard.insert(session_id.clone(), handle);
        }

        info!(session_id = %session_id, profile = %profile.id, "ConPTY session started");

        let (tx_exit_code, rx_exit_code) = mpsc::channel::<Option<u32>>();

        let sessions_for_wait = Arc::clone(&self.sessions);
        let sid_wait = session_id.clone();
        thread::Builder::new()
            .name(format!("nexus-pty-wait-{}", &sid_wait[..8]))
            .spawn(move || {
                let code = match child.wait() {
                    Ok(status) => Some(status.exit_code()),
                    Err(e) => {
                        error!(session_id = %sid_wait, error = %e, "Failed waiting for child");
                        None
                    }
                };
                let _ = tx_exit_code.send(code);

                let removed = {
                    let mut guard = sessions_for_wait.lock().expect("terminal lock poisoned");
                    guard.remove(&sid_wait)
                };
                drop(removed);
            })
            .map_err(|e| TerminalError::PtyCreationFailed(e.to_string()))?;

        let sid_read = session_id.clone();
        let closed_ref = Arc::clone(&closed);
        let tw_read = Arc::clone(&transcript_writer);
        thread::Builder::new()
            .name(format!("nexus-pty-read-{}", &sid_read[..8]))
            .spawn(move || {
                let mut buf = [0u8; 8192];
                let mut pending_utf8: Vec<u8> = Vec::new();

                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => {
                            debug!(session_id = %sid_read, "PTY EOF reached");
                            break;
                        }
                        Ok(n) => {
                            pending_utf8.extend_from_slice(&buf[..n]);
                            let decoded = decode_utf8_stream(&mut pending_utf8);
                            if !decoded.is_empty() {
                                write_transcript_chunk(&tw_read, &decoded);
                                on_output(TerminalOutputEvent {
                                    session_id: sid_read.clone(),
                                    data: decoded,
                                });
                            }
                        }
                        Err(e) => {
                            if !closed_ref.load(Ordering::SeqCst) {
                                warn!(session_id = %sid_read, error = %e, "PTY read error");
                            }
                            break;
                        }
                    }
                }

                if !pending_utf8.is_empty() {
                    let rem = String::from_utf8_lossy(&pending_utf8).to_string();
                    write_transcript_chunk(&tw_read, &rem);
                    on_output(TerminalOutputEvent {
                        session_id: sid_read.clone(),
                        data: rem,
                    });
                }

                if let Ok(mut guard) = tw_read.lock() {
                    if let Some(ref mut w) = *guard {
                        let _ = w.flush();
                    }
                }

                let exit_code = rx_exit_code
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .ok()
                    .flatten();
                let was_closed_by_user = closed_ref.load(Ordering::SeqCst);

                on_exit(TerminalExitEvent {
                    session_id: sid_read,
                    exit_code,
                    reason: if was_closed_by_user {
                        "Ditutup oleh pengguna".to_string()
                    } else {
                        "Proses shell selesai".to_string()
                    },
                });
            })
            .map_err(|e| TerminalError::PtyCreationFailed(e.to_string()))?;

        Ok(info)
    }

    pub fn set_session_transcript(
        &self,
        session_id: &str,
        transcript_path: Option<PathBuf>,
    ) -> Result<TerminalSessionInfo, TerminalError> {
        let mut guard = self.sessions.lock().expect("terminal lock poisoned");
        let session = guard
            .get_mut(session_id)
            .ok_or_else(|| TerminalError::SessionNotFound(session_id.to_string()))?;

        let new_writer = match &transcript_path {
            Some(p) => Some(open_transcript_writer(p)?),
            None => None,
        };

        {
            let mut tw = session
                .transcript_writer
                .lock()
                .expect("transcript lock poisoned");
            if let Some(ref mut existing) = *tw {
                let _ = existing.flush();
            }
            *tw = new_writer;
        }

        session.info.transcript_enabled = transcript_path.is_some();
        session.info.transcript_path = transcript_path.map(|p| p.to_string_lossy().to_string());
        Ok(session.info.clone())
    }

    pub fn write_input(&self, session_id: &str, data: &str) -> Result<(), TerminalError> {
        let mut guard = self.sessions.lock().expect("terminal lock poisoned");
        let session = guard
            .get_mut(session_id)
            .ok_or_else(|| TerminalError::SessionNotFound(session_id.to_string()))?;
        session
            .writer
            .write_all(data.as_bytes())
            .map_err(|e| TerminalError::WriteFailed(e.to_string()))?;
        session
            .writer
            .flush()
            .map_err(|e| TerminalError::WriteFailed(e.to_string()))?;
        Ok(())
    }

    pub fn send_interrupt(&self, session_id: &str) -> Result<(), TerminalError> {
        self.write_input(session_id, "\x03")
    }

    pub fn resize_session(
        &self,
        session_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<(), TerminalError> {
        let guard = self.sessions.lock().expect("terminal lock poisoned");
        let session = guard
            .get(session_id)
            .ok_or_else(|| TerminalError::SessionNotFound(session_id.to_string()))?;
        session
            .master
            .resize(PtySize {
                rows: rows.max(5),
                cols: cols.max(20),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| TerminalError::ResizeFailed(e.to_string()))?;
        Ok(())
    }

    pub fn close_session(&self, session_id: &str) -> Result<(), TerminalError> {
        let mut session = {
            let mut guard = self.sessions.lock().expect("terminal lock poisoned");
            guard
                .remove(session_id)
                .ok_or_else(|| TerminalError::SessionNotFound(session_id.to_string()))?
        };
        session.closed.store(true, Ordering::SeqCst);
        let _ = session.killer.kill();
        drop(session);
        info!(session_id = %session_id, "ConPTY session closed");
        Ok(())
    }

    pub fn close_all(&self) {
        let drained: Vec<SessionHandle> = {
            let mut guard = self.sessions.lock().expect("terminal lock poisoned");
            guard.drain().map(|(_, v)| v).collect()
        };
        for mut session in drained {
            session.closed.store(true, Ordering::SeqCst);
            let _ = session.killer.kill();
            drop(session);
        }
    }
}

impl Drop for TerminalManager {
    fn drop(&mut self) {
        self.close_all();
    }
}

fn open_transcript_writer(path: &Path) -> Result<BufWriter<File>, std::io::Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    Ok(BufWriter::new(file))
}

fn write_transcript_chunk(writer_arc: &Arc<Mutex<Option<BufWriter<File>>>>, raw: &str) {
    if let Ok(mut guard) = writer_arc.lock() {
        if let Some(ref mut w) = *guard {
            let clean = redact_secrets(&strip_ansi(raw));
            if !clean.is_empty() {
                let _ = w.write_all(clean.as_bytes());
                let _ = w.flush();
            }
        }
    }
}

/// Decodes complete UTF-8 sequences while keeping trailing incomplete multi-byte sequences
/// buffered for the next read chunk so Unicode characters never break mid-chunk.
fn decode_utf8_stream(buffer: &mut Vec<u8>) -> String {
    match std::str::from_utf8(buffer) {
        Ok(valid) => {
            let s = valid.to_string();
            buffer.clear();
            s
        }
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            let mut out = String::new();
            if valid_up_to > 0 {
                if let Ok(prefix) = std::str::from_utf8(&buffer[..valid_up_to]) {
                    out.push_str(prefix);
                }
            }
            if let Some(error_len) = err.error_len() {
                out.push('\u{FFFD}');
                let drain_end = valid_up_to + error_len;
                buffer.drain(..drain_end);
                out.push_str(&decode_utf8_stream(buffer));
            } else {
                buffer.drain(..valid_up_to);
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core::detect_shell_profiles;
    use std::env;
    use std::time::Duration;

    #[test]
    fn spawns_cmd_conpty_and_streams_output() {
        let profiles = detect_shell_profiles();
        let cmd_profile = profiles
            .into_iter()
            .find(|p| p.id == "cmd")
            .expect("cmd profile");

        let transcript_file = env::temp_dir().join(format!("nexus_tr_{}.log", Uuid::new_v4()));
        let manager = TerminalManager::new();
        let (tx_out, rx_out) = mpsc::channel::<String>();
        let (tx_exit, rx_exit) = mpsc::channel::<TerminalExitEvent>();

        let session = manager
            .create_session(
                &cmd_profile,
                SessionOptions {
                    cols: 100,
                    rows: 30,
                    transcript_path: Some(transcript_file.clone()),
                    ..Default::default()
                },
                move |ev| {
                    let _ = tx_out.send(ev.data);
                },
                move |ev| {
                    let _ = tx_exit.send(ev);
                },
            )
            .expect("spawn cmd session");

        let mut combined = String::new();
        let mut sent_dsr_reply = false;
        let mut sent_cmd = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);

        while std::time::Instant::now() < deadline {
            if let Ok(chunk) = rx_out.recv_timeout(Duration::from_millis(150)) {
                combined.push_str(&chunk);
                if !sent_dsr_reply && combined.contains("\x1b[6n") {
                    let _ = manager.write_input(&session.session_id, "\x1b[1;1R");
                    sent_dsr_reply = true;
                }
                if sent_dsr_reply && !sent_cmd && combined.contains('>') {
                    manager
                        .resize_session(&session.session_id, 110, 35)
                        .expect("resize works");
                    manager
                        .write_input(&session.session_id, "echo NEXUS_PTY_MARKER\r\nexit\r\n")
                        .expect("write input");
                    sent_cmd = true;
                }
                if combined.contains("NEXUS_PTY_MARKER") {
                    break;
                }
            } else if !sent_cmd && std::time::Instant::now() + Duration::from_secs(8) < deadline {
                manager
                    .resize_session(&session.session_id, 110, 35)
                    .expect("resize works");
                manager
                    .write_input(&session.session_id, "echo NEXUS_PTY_MARKER\r\nexit\r\n")
                    .expect("write input");
                sent_cmd = true;
            }
        }

        assert!(
            combined.contains("NEXUS_PTY_MARKER"),
            "Expected PTY output marker, got: {combined:?}"
        );

        let exit = rx_exit
            .recv_timeout(Duration::from_secs(5))
            .expect("receive exit event");
        assert_eq!(exit.session_id, session.session_id);
        assert_eq!(exit.exit_code, Some(0));
        assert!(manager.list_sessions().is_empty());

        let tr_text = fs::read_to_string(&transcript_file).expect("transcript written");
        assert!(tr_text.contains("NEXUS_PTY_MARKER"));
        let _ = fs::remove_file(&transcript_file);
    }

    #[test]
    fn closes_running_powershell_session_cleanly() {
        let profiles = detect_shell_profiles();
        let ps_profile = profiles
            .into_iter()
            .find(|p| p.id == "powershell")
            .expect("powershell profile");

        let manager = TerminalManager::new();
        let (tx_out, rx_out) = mpsc::channel::<String>();
        let (tx_exit, rx_exit) = mpsc::channel::<TerminalExitEvent>();

        let session = manager
            .create_session(
                &ps_profile,
                SessionOptions {
                    cols: 90,
                    rows: 25,
                    ..Default::default()
                },
                move |ev| {
                    let _ = tx_out.send(ev.data);
                },
                move |ev| {
                    let _ = tx_exit.send(ev);
                },
            )
            .expect("spawn powershell session");

        assert_eq!(manager.list_sessions().len(), 1);

        if let Ok(first) = rx_out.recv_timeout(Duration::from_secs(2)) {
            if first.contains("\x1b[6n") {
                let _ = manager.write_input(&session.session_id, "\x1b[1;1R");
            }
        }

        manager
            .close_session(&session.session_id)
            .expect("close active session");

        assert!(manager.list_sessions().is_empty());
        let exit = rx_exit
            .recv_timeout(Duration::from_secs(5))
            .expect("receive close exit event");
        assert_eq!(exit.session_id, session.session_id);
    }
}
