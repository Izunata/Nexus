use serde::Serialize;
use std::env;
use std::path::PathBuf;
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeToolInfo {
    pub id: String,
    pub name: String,
    pub installed: bool,
    pub path: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerInfo {
    pub runtime: String,
    pub available: bool,
    pub status_message: String,
    pub lines: Vec<String>,
}

fn find_exe(names: &[&str], fallback_paths: &[&str]) -> Option<PathBuf> {
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    for fb in fallback_paths {
        let p = PathBuf::from(fb);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn probe_version(exe: &PathBuf, args: &[&str]) -> String {
    let mut cmd = Command::new(exe);
    cmd.args(args);
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let combined = if !stdout.is_empty() { stdout } else { stderr };
            combined.lines().next().unwrap_or("-").trim().to_string()
        }
        Err(e) => format!("Error: {e}"),
    }
}

struct RuntimeSpec<'a> {
    id: &'a str,
    name: &'a str,
    names: &'a [&'a str],
    fallbacks: &'a [&'a str],
    ver_args: &'a [&'a str],
}

pub fn detect_runtimes() -> Vec<RuntimeToolInfo> {
    let specs = [
        RuntimeSpec {
            id: "git",
            name: "Git",
            names: &["git.exe"],
            fallbacks: &["C:\\Program Files\\Git\\cmd\\git.exe"],
            ver_args: &["--version"],
        },
        RuntimeSpec {
            id: "node",
            name: "Node.js",
            names: &["node.exe"],
            fallbacks: &["C:\\Program Files\\nodejs\\node.exe"],
            ver_args: &["--version"],
        },
        RuntimeSpec {
            id: "npm",
            name: "npm",
            names: &["npm.cmd"],
            fallbacks: &["C:\\Program Files\\nodejs\\npm.cmd"],
            ver_args: &["--version"],
        },
        RuntimeSpec {
            id: "python",
            name: "Python",
            names: &["python.exe", "py.exe"],
            fallbacks: &[],
            ver_args: &["--version"],
        },
        RuntimeSpec {
            id: "rustc",
            name: "Rust (rustc)",
            names: &["rustc.exe"],
            fallbacks: &[],
            ver_args: &["--version"],
        },
        RuntimeSpec {
            id: "cargo",
            name: "Cargo",
            names: &["cargo.exe"],
            fallbacks: &[],
            ver_args: &["--version"],
        },
        RuntimeSpec {
            id: "java",
            name: "Java",
            names: &["java.exe"],
            fallbacks: &[],
            ver_args: &["-version"],
        },
        RuntimeSpec {
            id: "dotnet",
            name: ".NET",
            names: &["dotnet.exe"],
            fallbacks: &["C:\\Program Files\\dotnet\\dotnet.exe"],
            ver_args: &["--version"],
        },
        RuntimeSpec {
            id: "ssh",
            name: "OpenSSH Client",
            names: &["ssh.exe"],
            fallbacks: &["C:\\Windows\\System32\\OpenSSH\\ssh.exe"],
            ver_args: &["-V"],
        },
        RuntimeSpec {
            id: "docker",
            name: "Docker",
            names: &["docker.exe"],
            fallbacks: &[],
            ver_args: &["--version"],
        },
        RuntimeSpec {
            id: "podman",
            name: "Podman",
            names: &["podman.exe"],
            fallbacks: &[],
            ver_args: &["--version"],
        },
    ];

    let mut result = Vec::new();
    for spec in specs {
        let mut found = find_exe(spec.names, spec.fallbacks);
        if found.is_none() && (spec.id == "rustc" || spec.id == "cargo") {
            if let Ok(profile) = env::var("USERPROFILE") {
                let candidate = PathBuf::from(profile)
                    .join(".cargo\\bin")
                    .join(spec.names[0]);
                if candidate.is_file() {
                    found = Some(candidate);
                }
            }
        }
        if let Some(exe) = found {
            let version = probe_version(&exe, spec.ver_args);
            result.push(RuntimeToolInfo {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                installed: true,
                path: exe.to_string_lossy().to_string(),
                version,
            });
        } else {
            result.push(RuntimeToolInfo {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                installed: false,
                path: "-".to_string(),
                version: "Tidak terpasang".to_string(),
            });
        }
    }
    result
}

pub fn check_containers() -> ContainerInfo {
    let (runtime, exe) = if let Some(d) = find_exe(&["docker.exe"], &[]) {
        ("docker", d)
    } else if let Some(p) = find_exe(&["podman.exe"], &[]) {
        ("podman", p)
    } else {
        return ContainerInfo {
            runtime: "none".to_string(),
            available: false,
            status_message: "Docker / Podman tidak terpasang (opsional).".to_string(),
            lines: Vec::new(),
        };
    };

    let mut cmd = Command::new(exe);
    cmd.args(["ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"]);
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    match cmd.output() {
        Ok(out) if out.status.success() => {
            let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            ContainerInfo {
                runtime: runtime.to_string(),
                available: true,
                status_message: if lines.is_empty() {
                    format!("{runtime} aktif, tidak ada container berjalan.")
                } else {
                    format!("{} container berjalan di {runtime}.", lines.len())
                },
                lines,
            }
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            ContainerInfo {
                runtime: runtime.to_string(),
                available: false,
                status_message: if err.is_empty() {
                    format!("{runtime} terpasang tetapi daemon tidak aktif.")
                } else {
                    err
                },
                lines: Vec::new(),
            }
        }
        Err(e) => ContainerInfo {
            runtime: runtime.to_string(),
            available: false,
            status_message: e.to_string(),
            lines: Vec::new(),
        },
    }
}
