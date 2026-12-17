use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShellKind {
    Cmd,
    WindowsPowerShell,
    PowerShell7,
    GitBash,
    Wsl,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProfileAvailability {
    Available,
    Missing,
    RequiresSetup,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellProfile {
    pub id: String,
    pub name: String,
    pub kind: ShellKind,
    pub executable_path: String,
    pub default_args: Vec<String>,
    pub availability: ProfileAvailability,
    pub status_detail: String,
    pub recommended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentSummary {
    pub os_name: String,
    pub arch: String,
    pub user_home: String,
    pub windows_build_ok: bool,
    pub compatibility_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NexusCommandMeta {
    pub id: String,
    pub command: String,
    pub category: String,
    pub description: String,
}

pub fn default_home_dir() -> String {
    env::var("USERPROFILE")
        .or_else(|_| env::var("HOME"))
        .unwrap_or_else(|_| "C:\\".to_string())
}

fn find_in_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn system32_dir() -> PathBuf {
    let sys_root = env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    Path::new(&sys_root).join("System32")
}

fn detect_git_bash() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("C:\\Program Files\\Git\\bin\\bash.exe"),
        PathBuf::from("C:\\Program Files (x86)\\Git\\bin\\bash.exe"),
    ];
    if let Ok(local_app_data) = env::var("LOCALAPPDATA") {
        candidates.push(Path::new(&local_app_data).join("Programs\\Git\\bin\\bash.exe"));
    }
    if let Some(git_exe) = find_in_path("git.exe") {
        if let Some(git_root) = git_exe.parent().and_then(|p| p.parent()) {
            candidates.push(git_root.join("bin\\bash.exe"));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn detect_pwsh() -> Option<PathBuf> {
    if let Some(p) = find_in_path("pwsh.exe") {
        return Some(p);
    }
    let standard = PathBuf::from("C:\\Program Files\\PowerShell\\7\\pwsh.exe");
    if standard.is_file() {
        return Some(standard);
    }
    None
}

fn check_wsl_distro_installed(wsl_exe: &Path) -> (ProfileAvailability, String) {
    #[cfg(target_os = "windows")]
    use std::os::windows::process::CommandExt;

    let mut cmd = Command::new(wsl_exe);
    cmd.args(["--list", "--quiet"]);
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    match cmd.output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout)
                .replace('\0', "")
                .trim()
                .to_string();
            if text.is_empty() {
                (
                    ProfileAvailability::RequiresSetup,
                    "wsl.exe tersedia, tetapi belum ada distro Linux yang terpasang.".to_string(),
                )
            } else {
                let first = text.lines().next().unwrap_or("Linux").trim().to_string();
                (
                    ProfileAvailability::Available,
                    format!("WSL siap digunakan (distro terdeteksi: {first})."),
                )
            }
        }
        Ok(_) => (
            ProfileAvailability::RequiresSetup,
            "WSL belum diaktifkan atau belum memiliki distro Linux terpasang.".to_string(),
        ),
        Err(e) => (
            ProfileAvailability::RequiresSetup,
            format!("Gagal memeriksa status WSL: {e}"),
        ),
    }
}

pub fn detect_shell_profiles() -> Vec<ShellProfile> {
    let sys32 = system32_dir();
    let mut profiles = Vec::new();

    // 1. Windows PowerShell
    let win_ps = sys32.join("WindowsPowerShell\\v1.0\\powershell.exe");
    profiles.push(ShellProfile {
        id: "powershell".to_string(),
        name: "Windows PowerShell".to_string(),
        kind: ShellKind::WindowsPowerShell,
        executable_path: win_ps.to_string_lossy().to_string(),
        default_args: vec!["-NoLogo".to_string()],
        availability: if win_ps.is_file() {
            ProfileAvailability::Available
        } else {
            ProfileAvailability::Missing
        },
        status_detail: if win_ps.is_file() {
            "Shell PowerShell bawaan Windows siap digunakan.".to_string()
        } else {
            "powershell.exe tidak ditemukan di System32.".to_string()
        },
        recommended: true,
    });

    // 2. Command Prompt (CMD)
    let cmd_exe = env::var("COMSPEC")
        .map(PathBuf::from)
        .unwrap_or_else(|_| sys32.join("cmd.exe"));
    profiles.push(ShellProfile {
        id: "cmd".to_string(),
        name: "Command Prompt (CMD)".to_string(),
        kind: ShellKind::Cmd,
        executable_path: cmd_exe.to_string_lossy().to_string(),
        default_args: vec![],
        availability: if cmd_exe.is_file() {
            ProfileAvailability::Available
        } else {
            ProfileAvailability::Missing
        },
        status_detail: if cmd_exe.is_file() {
            "Command Prompt klasik Windows siap digunakan.".to_string()
        } else {
            "cmd.exe tidak ditemukan.".to_string()
        },
        recommended: false,
    });

    // 3. PowerShell 7+ (optional)
    if let Some(pwsh) = detect_pwsh() {
        profiles.push(ShellProfile {
            id: "pwsh".to_string(),
            name: "PowerShell 7+".to_string(),
            kind: ShellKind::PowerShell7,
            executable_path: pwsh.to_string_lossy().to_string(),
            default_args: vec!["-NoLogo".to_string()],
            availability: ProfileAvailability::Available,
            status_detail: "PowerShell 7+ terdeteksi dan siap digunakan.".to_string(),
            recommended: false,
        });
    } else {
        profiles.push(ShellProfile {
            id: "pwsh".to_string(),
            name: "PowerShell 7+".to_string(),
            kind: ShellKind::PowerShell7,
            executable_path: "pwsh.exe".to_string(),
            default_args: vec!["-NoLogo".to_string()],
            availability: ProfileAvailability::Missing,
            status_detail: "PowerShell 7 (pwsh.exe) belum terpasang (opsional).".to_string(),
            recommended: false,
        });
    }

    // 4. Git Bash (optional)
    if let Some(bash) = detect_git_bash() {
        profiles.push(ShellProfile {
            id: "git-bash".to_string(),
            name: "Git Bash".to_string(),
            kind: ShellKind::GitBash,
            executable_path: bash.to_string_lossy().to_string(),
            default_args: vec!["--login".to_string(), "-i".to_string()],
            availability: ProfileAvailability::Available,
            status_detail: "Git Bash terdeteksi dari instalasi Git for Windows.".to_string(),
            recommended: false,
        });
    } else {
        profiles.push(ShellProfile {
            id: "git-bash".to_string(),
            name: "Git Bash".to_string(),
            kind: ShellKind::GitBash,
            executable_path: "bash.exe".to_string(),
            default_args: vec!["--login".to_string(), "-i".to_string()],
            availability: ProfileAvailability::Missing,
            status_detail: "Git Bash tidak ditemukan di lokasi instalasi standar.".to_string(),
            recommended: false,
        });
    }

    // 5. WSL (optional)
    let wsl_exe = sys32.join("wsl.exe");
    if wsl_exe.is_file() {
        let (avail, detail) = check_wsl_distro_installed(&wsl_exe);
        profiles.push(ShellProfile {
            id: "wsl".to_string(),
            name: "WSL (Opsional)".to_string(),
            kind: ShellKind::Wsl,
            executable_path: wsl_exe.to_string_lossy().to_string(),
            default_args: vec![],
            availability: avail,
            status_detail: detail,
            recommended: false,
        });
    } else {
        profiles.push(ShellProfile {
            id: "wsl".to_string(),
            name: "WSL (Opsional)".to_string(),
            kind: ShellKind::Wsl,
            executable_path: "wsl.exe".to_string(),
            default_args: vec![],
            availability: ProfileAvailability::Missing,
            status_detail: "wsl.exe tidak ditemukan pada sistem ini.".to_string(),
            recommended: false,
        });
    }

    profiles
}

pub fn get_environment_summary() -> EnvironmentSummary {
    EnvironmentSummary {
        os_name: env::consts::OS.to_string(),
        arch: env::consts::ARCH.to_string(),
        user_home: default_home_dir(),
        windows_build_ok: cfg!(target_os = "windows"),
        compatibility_warning: if cfg!(target_os = "windows") {
            None
        } else {
            Some("NEXUS saat ini menargetkan Windows 10 1809+ / Windows 11.".to_string())
        },
    }
}

pub fn built_in_command_registry() -> Vec<NexusCommandMeta> {
    vec![
        NexusCommandMeta {
            id: "terminal.new".to_string(),
            command: "nexus terminal new".to_string(),
            category: "Terminal".to_string(),
            description: "Buka tab terminal baru menggunakan profil pilihan".to_string(),
        },
        NexusCommandMeta {
            id: "terminal.interrupt".to_string(),
            command: "nexus terminal interrupt".to_string(),
            category: "Terminal".to_string(),
            description: "Kirim sinyal Ctrl+C ke sesi terminal aktif".to_string(),
        },
        NexusCommandMeta {
            id: "terminal.clear".to_string(),
            command: "nexus terminal clear".to_string(),
            category: "Terminal".to_string(),
            description: "Bersihkan tampilan layar terminal aktif".to_string(),
        },
        NexusCommandMeta {
            id: "profiles.refresh".to_string(),
            command: "nexus profiles status".to_string(),
            category: "Lingkungan".to_string(),
            description: "Pindai ulang profil shell yang terpasang di Windows".to_string(),
        },
        NexusCommandMeta {
            id: "history.open".to_string(),
            command: "nexus history search".to_string(),
            category: "Riwayat".to_string(),
            description: "Buka pencarian riwayat perintah, bookmark & checkpoints".to_string(),
        },
        NexusCommandMeta {
            id: "tasks.open".to_string(),
            command: "nexus task list".to_string(),
            category: "Task".to_string(),
            description: "Buka panel Task Runner & monitor proses terstruktur".to_string(),
        },
        NexusCommandMeta {
            id: "workspaces.open".to_string(),
            command: "nexus workspace list".to_string(),
            category: "Workspace".to_string(),
            description: "Kelola workspace proyek & snippet perintah".to_string(),
        },
        NexusCommandMeta {
            id: "dev.open".to_string(),
            command: "nexus dev editor".to_string(),
            category: "Developer".to_string(),
            description: "Buka File Explorer, Monaco Editor, Git, Runtime & SSH".to_string(),
        },
        NexusCommandMeta {
            id: "logs.open".to_string(),
            command: "nexus logs open".to_string(),
            category: "Logs".to_string(),
            description: "Buka Logs Center, Live Tail, Bookmark & Event Viewer".to_string(),
        },
        NexusCommandMeta {
            id: "network.open".to_string(),
            command: "nexus network open".to_string(),
            category: "Jaringan".to_string(),
            description: "Buka Adapter Lokal, Port+PID, Diagnostik & TShark/PCAP".to_string(),
        },
        NexusCommandMeta {
            id: "security.open".to_string(),
            command: "nexus security open".to_string(),
            category: "Keamanan".to_string(),
            description: "Buka Authorized Security Lab (Scope Gate, Pasif, Nmap/ZAP & Findings)"
                .to_string(),
        },
        NexusCommandMeta {
            id: "extensions.open".to_string(),
            command: "nexus extensions open".to_string(),
            category: "Ekstensi".to_string(),
            description: "Kelola ekstensi out-of-process JSON-RPC, izin & log eksekusi".to_string(),
        },
        NexusCommandMeta {
            id: "ai.open".to_string(),
            command: "nexus ai open".to_string(),
            category: "AI".to_string(),
            description: "Buka AI Assistant (Kontrol Konteks, Redaksi & Credential Manager)"
                .to_string(),
        },
        NexusCommandMeta {
            id: "help.show".to_string(),
            command: "nexus help".to_string(),
            category: "Bantuan".to_string(),
            description: "Tampilkan ringkasan sistem, SQLite & status milestone".to_string(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cmd_and_powershell_on_windows() {
        let profiles = detect_shell_profiles();
        assert!(profiles.len() >= 4);
        let cmd = profiles
            .iter()
            .find(|p| p.id == "cmd")
            .expect("cmd profile exists");
        assert_eq!(cmd.availability, ProfileAvailability::Available);
        let ps = profiles
            .iter()
            .find(|p| p.id == "powershell")
            .expect("powershell profile exists");
        assert_eq!(ps.availability, ProfileAvailability::Available);
    }

    #[test]
    fn registry_contains_namespaced_commands() {
        let cmds = built_in_command_registry();
        assert!(!cmds.is_empty());
        assert!(cmds.iter().all(|c| c.command.starts_with("nexus ")));
    }
}
