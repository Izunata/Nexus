use crate::DevError;
use serde::Serialize;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitFileChange {
    pub status: String,
    pub path: String,
    pub staged: bool,
    pub unstaged: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitStatusSummary {
    pub git_installed: bool,
    pub is_repo: bool,
    pub branch: String,
    pub changes: Vec<GitFileChange>,
    pub branches: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitCommitEntry {
    pub hash: String,
    pub short_hash: String,
    pub author: String,
    pub relative_time: String,
    pub subject: String,
}

pub fn find_git_executable() -> Option<PathBuf> {
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("git.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let defaults = [
        PathBuf::from("C:\\Program Files\\Git\\cmd\\git.exe"),
        PathBuf::from("C:\\Program Files (x86)\\Git\\cmd\\git.exe"),
    ];
    defaults.into_iter().find(|p| p.is_file())
}

fn run_git(workspace_root: &str, args: &[&str]) -> Result<String, DevError> {
    let git_exe = find_git_executable().ok_or(DevError::GitMissing)?;
    if !Path::new(workspace_root).is_dir() {
        return Err(DevError::NotFound(workspace_root.to_string()));
    }
    let mut cmd = Command::new(git_exe);
    cmd.args(args).current_dir(workspace_root);
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if err.is_empty() {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        } else {
            err
        };
        Err(DevError::GitFailed(msg))
    }
}

pub fn get_status(workspace_root: &str) -> GitStatusSummary {
    if find_git_executable().is_none() {
        return GitStatusSummary {
            git_installed: false,
            is_repo: false,
            branch: String::new(),
            changes: Vec::new(),
            branches: Vec::new(),
            error: Some("Git tidak ditemukan di sistem ini.".to_string()),
        };
    }

    let is_repo_res = run_git(workspace_root, &["rev-parse", "--is-inside-work-tree"]);
    if is_repo_res.is_err() {
        return GitStatusSummary {
            git_installed: true,
            is_repo: false,
            branch: String::new(),
            changes: Vec::new(),
            branches: Vec::new(),
            error: None,
        };
    }

    let status_out = match run_git(workspace_root, &["status", "--porcelain=v1", "--branch"]) {
        Ok(s) => s,
        Err(e) => {
            return GitStatusSummary {
                git_installed: true,
                is_repo: true,
                branch: String::new(),
                changes: Vec::new(),
                branches: Vec::new(),
                error: Some(e.to_string()),
            }
        }
    };

    let mut branch = "HEAD".to_string();
    let mut changes = Vec::new();

    for line in status_out.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
            let clean = rest.split("...").next().unwrap_or(rest).trim();
            if let Some(init) = clean.strip_prefix("No commits yet on ") {
                branch = init.to_string();
            } else {
                branch = clean.to_string();
            }
            continue;
        }
        if line.len() < 4 {
            continue;
        }
        let code = &line[..2];
        let x = code.chars().next().unwrap_or(' ');
        let y = code.chars().nth(1).unwrap_or(' ');
        let raw_path = line[3..].trim();
        let path = raw_path
            .split(" -> ")
            .last()
            .unwrap_or(raw_path)
            .trim_matches('"')
            .to_string();

        let staged = x != ' ' && x != '?';
        let unstaged = y != ' ' || code == "??";

        changes.push(GitFileChange {
            status: code.to_string(),
            path,
            staged,
            unstaged,
        });
    }

    let branches_out =
        run_git(workspace_root, &["branch", "--format=%(refname:short)"]).unwrap_or_default();
    let branches: Vec<String> = branches_out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    GitStatusSummary {
        git_installed: true,
        is_repo: true,
        branch,
        changes,
        branches,
        error: None,
    }
}

pub fn get_diff(
    workspace_root: &str,
    relative_path: Option<&str>,
    staged: bool,
) -> Result<String, DevError> {
    let mut args = vec!["diff"];
    if staged {
        args.push("--cached");
    }
    if let Some(p) = relative_path.filter(|s| !s.trim().is_empty()) {
        args.push("--");
        args.push(p);
    }
    run_git(workspace_root, &args)
}

pub fn get_log(workspace_root: &str, limit: usize) -> Result<Vec<GitCommitEntry>, DevError> {
    let lim = limit.clamp(1, 50).to_string();
    let out = match run_git(
        workspace_root,
        &[
            "log",
            "-n",
            &lim,
            "--pretty=format:%H%x1f%h%x1f%an%x1f%ar%x1f%s",
        ],
    ) {
        Ok(s) => s,
        Err(DevError::GitFailed(msg)) if msg.contains("does not have any commits") => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    };

    let mut entries = Vec::new();
    for line in out.lines() {
        let parts: Vec<&str> = line.split('\x1f').collect();
        if parts.len() >= 5 {
            entries.push(GitCommitEntry {
                hash: parts[0].to_string(),
                short_hash: parts[1].to_string(),
                author: parts[2].to_string(),
                relative_time: parts[3].to_string(),
                subject: parts[4].to_string(),
            });
        }
    }
    Ok(entries)
}

pub fn stage_file(workspace_root: &str, relative_path: &str, stage: bool) -> Result<(), DevError> {
    if stage {
        run_git(workspace_root, &["add", "--", relative_path])?;
    } else {
        // Fallback between `git restore --staged` and `git reset HEAD --` for initial commits
        if run_git(
            workspace_root,
            &["restore", "--staged", "--", relative_path],
        )
        .is_err()
        {
            run_git(workspace_root, &["reset", "HEAD", "--", relative_path])?;
        }
    }
    Ok(())
}

pub fn commit(workspace_root: &str, message: &str) -> Result<String, DevError> {
    let msg = message.trim();
    if msg.is_empty() {
        return Err(DevError::InvalidInput(
            "Pesan commit wajib diisi.".to_string(),
        ));
    }
    run_git(workspace_root, &["commit", "-m", msg])
}

pub fn checkout_branch(workspace_root: &str, branch: &str) -> Result<String, DevError> {
    let b = branch.trim();
    if b.is_empty() {
        return Err(DevError::InvalidInput("Nama branch kosong.".to_string()));
    }
    run_git(workspace_root, &["checkout", b])
}

pub fn stash_action(workspace_root: &str, action: &str) -> Result<String, DevError> {
    match action {
        "push" => run_git(workspace_root, &["stash", "push"]),
        "pop" => run_git(workspace_root, &["stash", "pop"]),
        "list" => run_git(workspace_root, &["stash", "list"]),
        _ => Err(DevError::InvalidInput(format!(
            "Aksi stash tidak dikenal: {action}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn inspects_real_git_repo_status_stage_commit_log() {
        if find_git_executable().is_none() {
            return;
        }
        let tmp = env::temp_dir().join(format!("nexus_git_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create git tmp");
        let root = tmp.to_string_lossy().to_string();

        run_git(&root, &["init"]).expect("git init");
        run_git(&root, &["config", "user.name", "NEXUS Test"]).expect("git user.name");
        run_git(&root, &["config", "user.email", "test@nexus.local"]).expect("git user.email");

        fs::write(tmp.join("README.md"), b"# Test\n").expect("write readme");
        let st1 = get_status(&root);
        assert!(st1.is_repo);
        assert_eq!(st1.changes.len(), 1);
        assert_eq!(st1.changes[0].path, "README.md");

        stage_file(&root, "README.md", true).expect("stage");
        commit(&root, "Initial test commit").expect("commit");

        let log = get_log(&root, 10).expect("git log");
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].subject, "Initial test commit");

        let _ = fs::remove_dir_all(&tmp);
    }
}
