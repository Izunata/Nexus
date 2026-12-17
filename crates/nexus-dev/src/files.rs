use crate::DevError;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::fs;
use std::path::{Component, Path, PathBuf};

const MAX_EDITABLE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceEntry {
    pub name: String,
    pub relative_path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_at: String,
    pub extension: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileReadResult {
    pub relative_path: String,
    pub content: String,
    pub size_bytes: u64,
}

fn sanitize_relative_path(rel: &str) -> Result<PathBuf, DevError> {
    let trimmed = rel.trim().replace('/', "\\");
    let mut clean = PathBuf::new();
    for comp in Path::new(&trimmed).components() {
        match comp {
            Component::Normal(p) => clean.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DevError::PathOutsideWorkspace(rel.to_string()));
            }
        }
    }
    Ok(clean)
}

pub fn resolve_existing_inside_workspace(
    workspace_root: &str,
    relative_path: &str,
) -> Result<PathBuf, DevError> {
    let root = fs::canonicalize(workspace_root)
        .map_err(|_| DevError::NotFound(workspace_root.to_string()))?;
    let rel = sanitize_relative_path(relative_path)?;
    let candidate = if rel.as_os_str().is_empty() {
        root.clone()
    } else {
        root.join(rel)
    };
    let canon =
        fs::canonicalize(&candidate).map_err(|_| DevError::NotFound(relative_path.to_string()))?;
    if !canon.starts_with(&root) {
        return Err(DevError::PathOutsideWorkspace(relative_path.to_string()));
    }
    Ok(canon)
}

pub fn resolve_new_inside_workspace(
    workspace_root: &str,
    relative_path: &str,
) -> Result<PathBuf, DevError> {
    let root = fs::canonicalize(workspace_root)
        .map_err(|_| DevError::NotFound(workspace_root.to_string()))?;
    let rel = sanitize_relative_path(relative_path)?;
    if rel.as_os_str().is_empty() {
        return Err(DevError::InvalidInput("Path target kosong.".to_string()));
    }
    let candidate = root.join(&rel);
    if let Some(parent) = candidate.parent() {
        if parent.exists() {
            let parent_canon = fs::canonicalize(parent)?;
            if !parent_canon.starts_with(&root) {
                return Err(DevError::PathOutsideWorkspace(relative_path.to_string()));
            }
        }
    }
    Ok(candidate)
}

pub fn list_entries(
    workspace_root: &str,
    relative_subdir: &str,
) -> Result<Vec<WorkspaceEntry>, DevError> {
    let root_canon = fs::canonicalize(workspace_root)
        .map_err(|_| DevError::NotFound(workspace_root.to_string()))?;
    let target_dir = resolve_existing_inside_workspace(workspace_root, relative_subdir)?;
    if !target_dir.is_dir() {
        return Err(DevError::InvalidInput(
            "Target bukan sebuah folder.".to_string(),
        ));
    }

    let mut entries = Vec::new();
    for item in fs::read_dir(&target_dir)? {
        let Ok(entry) = item else { continue };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".git" {
            // Keep .git hidden from file explorer clutter; Git tab handles repo state.
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let is_dir = meta.is_dir();
        let size_bytes = if is_dir { 0 } else { meta.len() };
        let modified_at = meta
            .modified()
            .ok()
            .map(|t| {
                let dt: DateTime<Utc> = t.into();
                dt.to_rfc3339()
            })
            .unwrap_or_default();
        let extension = if is_dir {
            String::new()
        } else {
            path.extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default()
        };
        let rel_path = path
            .strip_prefix(&root_canon)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        entries.push(WorkspaceEntry {
            name,
            relative_path: rel_path,
            is_dir,
            size_bytes,
            modified_at,
            extension,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Ok(entries)
}

pub fn read_file_text(
    workspace_root: &str,
    relative_path: &str,
) -> Result<FileReadResult, DevError> {
    let target = resolve_existing_inside_workspace(workspace_root, relative_path)?;
    if !target.is_file() {
        return Err(DevError::NotFound(relative_path.to_string()));
    }
    let meta = fs::metadata(&target)?;
    if meta.len() > MAX_EDITABLE_BYTES {
        return Err(DevError::FileTooLarge(meta.len(), MAX_EDITABLE_BYTES));
    }
    let bytes = fs::read(&target)?;
    let content = String::from_utf8(bytes).map_err(|_| DevError::NotUtf8Text)?;
    Ok(FileReadResult {
        relative_path: relative_path.replace('\\', "/"),
        content,
        size_bytes: meta.len(),
    })
}

pub fn write_file_text(
    workspace_root: &str,
    relative_path: &str,
    content: &str,
) -> Result<(), DevError> {
    let target = resolve_new_inside_workspace(workspace_root, relative_path)?;
    if let Some(parent) = target.parent() {
        if !parent.exists() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&target, content.as_bytes())?;
    Ok(())
}

pub fn create_entry(
    workspace_root: &str,
    relative_path: &str,
    is_dir: bool,
) -> Result<(), DevError> {
    let target = resolve_new_inside_workspace(workspace_root, relative_path)?;
    if target.exists() {
        return Err(DevError::InvalidInput(format!(
            "Sudah ada item dengan nama tersebut: {relative_path}"
        )));
    }
    if is_dir {
        fs::create_dir_all(&target)?;
    } else {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, b"")?;
    }
    Ok(())
}

pub fn rename_entry(
    workspace_root: &str,
    old_relative_path: &str,
    new_relative_path: &str,
) -> Result<(), DevError> {
    let src = resolve_existing_inside_workspace(workspace_root, old_relative_path)?;
    let dst = resolve_new_inside_workspace(workspace_root, new_relative_path)?;
    if dst.exists() {
        return Err(DevError::InvalidInput(format!(
            "Target sudah ada: {new_relative_path}"
        )));
    }
    fs::rename(src, dst)?;
    Ok(())
}

pub fn delete_entry(workspace_root: &str, relative_path: &str) -> Result<(), DevError> {
    let root = fs::canonicalize(workspace_root)
        .map_err(|_| DevError::NotFound(workspace_root.to_string()))?;
    let target = resolve_existing_inside_workspace(workspace_root, relative_path)?;
    if target == root {
        return Err(DevError::InvalidInput(
            "Tidak boleh menghapus folder root workspace.".to_string(),
        ));
    }
    if target.is_dir() {
        fs::remove_dir_all(&target)?;
    } else {
        fs::remove_file(&target)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_path_traversal_outside_workspace() {
        let tmp = std::env::temp_dir().join(format!("nexus_files_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create tmp");
        let root = tmp.to_string_lossy().to_string();

        create_entry(&root, "hello.txt", false).expect("create file");
        write_file_text(&root, "hello.txt", "halo nexus").expect("write file");
        let read = read_file_text(&root, "hello.txt").expect("read file");
        assert_eq!(read.content, "halo nexus");

        let esc = read_file_text(&root, "..\\Windows\\System32\\drivers\\etc\\hosts");
        assert!(matches!(esc, Err(DevError::PathOutsideWorkspace(_))));

        let _ = fs::remove_dir_all(&tmp);
    }
}
