use nexus_core::default_home_dir;
use nexus_history::redact_secrets;
use nexus_store::{now_iso, NewCommandRecord, NexusStore, TaskRecord};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;
use thiserror::Error;
use tracing::{error, info, warn};
use uuid::Uuid;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("Executable wajib diisi.")]
    MissingExecutable,
    #[error("Direktori kerja tidak ditemukan: {0}")]
    InvalidWorkingDirectory(String),
    #[error("Gagal menjalankan proses '{0}': {1}")]
    SpawnFailed(String, String),
    #[error("Task '{0}' tidak sedang berjalan")]
    TaskNotRunning(String),
    #[error("Gagal mengakses penyimpanan: {0}")]
    Store(#[from] nexus_store::StoreError),
    #[error("Gagal menulis file output task: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunTaskRequest {
    pub workspace_id: Option<String>,
    pub executable: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskOutputEvent {
    pub task_id: String,
    pub stream: String,
    pub line: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskStatusEvent {
    pub task_id: String,
    pub state: String,
    pub exit_code: Option<i64>,
    pub ended_at: String,
}

#[cfg(target_os = "windows")]
pub struct JobHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(target_os = "windows")]
unsafe impl Send for JobHandle {}
#[cfg(target_os = "windows")]
unsafe impl Sync for JobHandle {}

#[cfg(target_os = "windows")]
impl JobHandle {
    pub fn create_kill_on_close() -> Option<Self> {
        use std::mem::{size_of, zeroed};
        use std::ptr;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        unsafe {
            let job = CreateJobObjectW(ptr::null(), ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                windows_sys::Win32::Foundation::CloseHandle(job);
                return None;
            }
            Some(Self(job))
        }
    }

    pub fn assign_child(&self, child: &std::process::Child) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        let raw = child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        unsafe { AssignProcessToJobObject(self.0, raw) != 0 }
    }

    pub fn terminate(&self) -> bool {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        unsafe { TerminateJobObject(self.0, 1) != 0 }
    }
}

#[cfg(target_os = "windows")]
impl Drop for JobHandle {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

struct RunningTaskControl {
    cancelled: Arc<AtomicBool>,
    #[cfg(target_os = "windows")]
    job: Option<Arc<JobHandle>>,
}

#[derive(Default)]
pub struct TaskSupervisor {
    running: Arc<Mutex<HashMap<String, RunningTaskControl>>>,
}

impl TaskSupervisor {
    pub fn new() -> Self {
        Self {
            running: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn start_task<FOut, FStatus>(
        &self,
        store: Arc<NexusStore>,
        output_dir: &Path,
        req: RunTaskRequest,
        on_output: FOut,
        on_status: FStatus,
    ) -> Result<TaskRecord, ProcessError>
    where
        FOut: Fn(TaskOutputEvent) + Send + Sync + 'static,
        FStatus: Fn(TaskStatusEvent) + Send + Sync + 'static,
    {
        let exe = req.executable.trim().to_string();
        if exe.is_empty() {
            return Err(ProcessError::MissingExecutable);
        }

        let cwd = match req.cwd {
            Some(ref d) if !d.trim().is_empty() => {
                let p = Path::new(d.trim());
                if !p.is_dir() {
                    return Err(ProcessError::InvalidWorkingDirectory(d.clone()));
                }
                p.to_string_lossy().to_string()
            }
            _ => default_home_dir(),
        };

        fs::create_dir_all(output_dir)?;

        let task_id = Uuid::new_v4().to_string();
        let output_path: PathBuf = output_dir.join(format!("{task_id}.log"));
        let output_ref = output_path.to_string_lossy().to_string();
        let started_at = now_iso();
        let started_instant = Instant::now();

        let mut cmd = Command::new(&exe);
        cmd.args(&req.args)
            .current_dir(&cwd)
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
            .map_err(|e| ProcessError::SpawnFailed(exe.clone(), e.to_string()))?;

        let pid = child.id();

        #[cfg(target_os = "windows")]
        let job_arc = {
            let j = JobHandle::create_kill_on_close();
            if let Some(ref job) = j {
                if !job.assign_child(&child) {
                    warn!(task_id = %task_id, "Failed assigning child process to Job Object");
                }
            }
            j.map(Arc::new)
        };

        let task_record = TaskRecord {
            id: task_id.clone(),
            workspace_id: req.workspace_id.clone(),
            executable: exe.clone(),
            args: req.args.clone(),
            cwd: cwd.clone(),
            started_at: started_at.clone(),
            ended_at: None,
            pid: Some(pid),
            exit_code: None,
            state: "running".to_string(),
            output_ref: Some(output_ref.clone()),
        };

        store.insert_task(&task_record)?;

        let display_cmd = format_command_display(&exe, &req.args);
        let cmd_record = store.insert_command_record(NewCommandRecord {
            workspace_id: req.workspace_id,
            session_id: None,
            source: "task_runner".to_string(),
            command_text: display_cmd,
            cwd,
            started_at: Some(started_at),
            ended_at: None,
            duration_ms: None,
            exit_code: None,
            state: "running".to_string(),
            output_ref: Some(output_ref),
            metadata_json: Some(format!(r#"{{"taskId":"{}","pid":{}}}"#, task_id, pid)),
        })?;

        let cancelled = Arc::new(AtomicBool::new(false));
        {
            let mut guard = self.running.lock().expect("task lock poisoned");
            guard.insert(
                task_id.clone(),
                RunningTaskControl {
                    cancelled: Arc::clone(&cancelled),
                    #[cfg(target_os = "windows")]
                    job: job_arc.clone(),
                },
            );
        }

        let log_file = File::create(&output_path)?;
        let log_writer = Arc::new(Mutex::new(BufWriter::new(log_file)));
        let on_output = Arc::new(on_output);

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let tid_out = task_id.clone();
        let lw_out = Arc::clone(&log_writer);
        let cb_out = Arc::clone(&on_output);
        let stdout_thread = thread::spawn(move || {
            if let Some(out) = stdout_pipe {
                stream_pipe(out, &tid_out, "stdout", lw_out, cb_out);
            }
        });

        let tid_err = task_id.clone();
        let lw_err = Arc::clone(&log_writer);
        let cb_err = Arc::clone(&on_output);
        let stderr_thread = thread::spawn(move || {
            if let Some(err) = stderr_pipe {
                stream_pipe(err, &tid_err, "stderr", lw_err, cb_err);
            }
        });

        let running_ref = Arc::clone(&self.running);
        let tid_wait = task_id.clone();
        let cmd_rec_id = cmd_record.id;
        thread::Builder::new()
            .name(format!("nexus-task-wait-{}", &tid_wait[..8]))
            .spawn(move || {
                let status = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();

                if let Ok(mut w) = log_writer.lock() {
                    let _ = w.flush();
                }

                let was_cancelled = cancelled.load(Ordering::SeqCst);
                let exit_code: Option<i64> = match status {
                    Ok(s) => s.code().map(i64::from),
                    Err(e) => {
                        error!(task_id = %tid_wait, error = %e, "Failed waiting on task child");
                        None
                    }
                };

                let final_state = if was_cancelled {
                    "cancelled"
                } else if exit_code == Some(0) {
                    "succeeded"
                } else {
                    "failed"
                };

                let ended_at = now_iso();
                let duration_ms = started_instant.elapsed().as_millis() as i64;

                let _ = store.update_task_finish(&tid_wait, &ended_at, exit_code, final_state);
                let _ = store.update_command_record_completion(
                    &cmd_rec_id,
                    &ended_at,
                    duration_ms,
                    exit_code,
                    final_state,
                );

                {
                    let mut guard = running_ref.lock().expect("task lock poisoned");
                    guard.remove(&tid_wait);
                }

                info!(task_id = %tid_wait, state = %final_state, exit_code = ?exit_code, "Task completed");

                on_status(TaskStatusEvent {
                    task_id: tid_wait,
                    state: final_state.to_string(),
                    exit_code,
                    ended_at,
                });
            })
            .map_err(|e| ProcessError::SpawnFailed(exe, e.to_string()))?;

        Ok(task_record)
    }

    pub fn cancel_task(&self, task_id: &str) -> Result<(), ProcessError> {
        let ctrl = {
            let guard = self.running.lock().expect("task lock poisoned");
            guard
                .get(task_id)
                .map(|c| RunningTaskControl {
                    cancelled: Arc::clone(&c.cancelled),
                    #[cfg(target_os = "windows")]
                    job: c.job.clone(),
                })
                .ok_or_else(|| ProcessError::TaskNotRunning(task_id.to_string()))?
        };
        ctrl.cancelled.store(true, Ordering::SeqCst);
        #[cfg(target_os = "windows")]
        if let Some(job) = ctrl.job {
            job.terminate();
        }
        Ok(())
    }

    pub fn cancel_all(&self) {
        let all: Vec<RunningTaskControl> = {
            let mut guard = self.running.lock().expect("task lock poisoned");
            guard.drain().map(|(_, v)| v).collect()
        };
        for ctrl in all {
            ctrl.cancelled.store(true, Ordering::SeqCst);
            #[cfg(target_os = "windows")]
            if let Some(job) = ctrl.job {
                job.terminate();
            }
        }
    }
}

impl Drop for TaskSupervisor {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

fn stream_pipe<R, FOut>(
    pipe: R,
    task_id: &str,
    stream_name: &str,
    writer: Arc<Mutex<BufWriter<File>>>,
    on_output: Arc<FOut>,
) where
    R: std::io::Read,
    FOut: Fn(TaskOutputEvent) + Send + Sync,
{
    let reader = BufReader::new(pipe);
    for line_res in reader.lines() {
        match line_res {
            Ok(line) => {
                let clean = redact_secrets(&line);
                if let Ok(mut w) = writer.lock() {
                    let _ = writeln!(w, "[{stream_name}] {clean}");
                }
                on_output(TaskOutputEvent {
                    task_id: task_id.to_string(),
                    stream: stream_name.to_string(),
                    line: clean,
                });
            }
            Err(_) => break,
        }
    }
}

fn format_command_display(exe: &str, args: &[String]) -> String {
    if args.is_empty() {
        return exe.to_string();
    }
    let formatted_args: Vec<String> = args
        .iter()
        .map(|a| {
            if a.contains(' ') {
                format!("\"{a}\"")
            } else {
                a.clone()
            }
        })
        .collect();
    format!("{exe} {}", formatted_args.join(" "))
}

pub fn read_task_output_tail(
    output_path: &str,
    max_lines: usize,
) -> Result<String, std::io::Error> {
    let content = fs::read_to_string(output_path)?;
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(max_lines.max(1));
    Ok(lines[start..].join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn runs_structured_task_and_records_completion() {
        let store = Arc::new(NexusStore::open_in_memory().expect("in-memory store"));
        let supervisor = TaskSupervisor::new();
        let tmp_dir = env::temp_dir().join(format!("nexus_task_test_{}", Uuid::new_v4()));
        let (tx_out, rx_out) = mpsc::channel::<String>();
        let (tx_status, rx_status) = mpsc::channel::<TaskStatusEvent>();

        let task = supervisor
            .start_task(
                Arc::clone(&store),
                &tmp_dir,
                RunTaskRequest {
                    workspace_id: None,
                    executable: "powershell.exe".to_string(),
                    args: vec![
                        "-NoProfile".to_string(),
                        "-Command".to_string(),
                        "Write-Output 'NEXUS_TASK_OK'".to_string(),
                    ],
                    cwd: None,
                },
                move |ev| {
                    let _ = tx_out.send(ev.line);
                },
                move |ev| {
                    let _ = tx_status.send(ev);
                },
            )
            .expect("start task");

        let status = rx_status
            .recv_timeout(Duration::from_secs(10))
            .expect("task finish status");
        assert_eq!(status.task_id, task.id);
        assert_eq!(status.state, "succeeded");
        assert_eq!(status.exit_code, Some(0));

        let mut lines = Vec::new();
        while let Ok(l) = rx_out.try_recv() {
            lines.push(l);
        }
        assert!(lines.iter().any(|l| l.contains("NEXUS_TASK_OK")));

        let history = store
            .search_command_records(nexus_store::HistoryQuery::default())
            .expect("history query");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].source, "task_runner");
        assert_eq!(history[0].state, "succeeded");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cancels_long_running_task_via_job_object() {
        let store = Arc::new(NexusStore::open_in_memory().expect("in-memory store"));
        let supervisor = TaskSupervisor::new();
        let tmp_dir = env::temp_dir().join(format!("nexus_task_cancel_{}", Uuid::new_v4()));
        let (tx_status, rx_status) = mpsc::channel::<TaskStatusEvent>();

        let task = supervisor
            .start_task(
                Arc::clone(&store),
                &tmp_dir,
                RunTaskRequest {
                    workspace_id: None,
                    executable: "powershell.exe".to_string(),
                    args: vec![
                        "-NoProfile".to_string(),
                        "-Command".to_string(),
                        "Start-Sleep -Seconds 30".to_string(),
                    ],
                    cwd: None,
                },
                |_| {},
                move |ev| {
                    let _ = tx_status.send(ev);
                },
            )
            .expect("start long task");

        thread::sleep(Duration::from_millis(400));
        supervisor.cancel_task(&task.id).expect("cancel task");

        let status = rx_status
            .recv_timeout(Duration::from_secs(5))
            .expect("cancel status");
        assert_eq!(status.state, "cancelled");

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
