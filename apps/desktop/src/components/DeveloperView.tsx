import { useCallback, useEffect, useState } from "react";
import Editor from "@monaco-editor/react";
import {
  CheckCircle2,
  Cpu,
  Edit3,
  File,
  FilePlus2,
  Folder,
  FolderPlus,
  GitBranch,
  KeyRound,
  Lock,
  RefreshCw,
  Save,
  Server,
  Trash2,
  X,
} from "lucide-react";
import {
  ContainerInfo,
  GitCommitEntry,
  GitStatusSummary,
  nexusIpc,
  RuntimeToolInfo,
  SshProfileView,
  TerminalSessionInfo,
  WorkspaceEntry,
} from "../lib/ipc";
import { detectMonacoLanguage } from "../lib/monacoSetup";
import { useNexusStore } from "../stores/useNexusStore";

type DevSubTab = "editor" | "git" | "runtimes" | "ssh";

interface OpenEditorTab {
  relativePath: string;
  content: string;
  savedContent: string;
  sizeBytes: number;
}

interface DeveloperViewProps {
  onOpenSshTab: (session: TerminalSessionInfo) => void;
}

export function DeveloperView({ onOpenSshTab }: DeveloperViewProps) {
  const { activeWorkspaceId, workspaces, setStartupError } = useNexusStore();
  const activeWs = workspaces.find((w) => w.id === activeWorkspaceId) ?? null;

  const [subTab, setSubTab] = useState<DevSubTab>("editor");

  // File Explorer & Monaco state
  const [currentSubdir, setCurrentSubdir] = useState("");
  const [entries, setEntries] = useState<WorkspaceEntry[]>([]);
  const [openFiles, setOpenFiles] = useState<OpenEditorTab[]>([]);
  const [activeFilePath, setActiveFilePath] = useState<string | null>(null);
  const [newEntryName, setNewEntryName] = useState("");
  const [newEntryKind, setNewEntryKind] = useState<"file" | "dir" | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<WorkspaceEntry | null>(null);
  const [renameTarget, setRenameTarget] = useState<WorkspaceEntry | null>(null);
  const [renameValue, setRenameValue] = useState("");

  // Git state
  const [gitStatus, setGitStatus] = useState<GitStatusSummary | null>(null);
  const [gitLog, setGitLog] = useState<GitCommitEntry[]>([]);
  const [gitDiffText, setGitDiffText] = useState("");
  const [gitDiffTitle, setGitDiffTitle] = useState("");
  const [commitMsg, setCommitMsg] = useState("");
  const [gitNotice, setGitNotice] = useState<string | null>(null);

  // Runtimes state
  const [runtimes, setRuntimes] = useState<RuntimeToolInfo[]>([]);
  const [containers, setContainers] = useState<ContainerInfo | null>(null);

  // SSH Profiles state
  const [sshList, setSshList] = useState<SshProfileView[]>([]);
  const [sshName, setSshName] = useState("");
  const [sshHost, setSshHost] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [sshUser, setSshUser] = useState("");
  const [sshKeyPath, setSshKeyPath] = useState("");
  const [sshSecret, setSshSecret] = useState("");
  const [sshNotes, setSshNotes] = useState("");

  const loadDirectory = useCallback(
    async (subdir: string) => {
      if (!activeWorkspaceId) return;
      try {
        const list = await nexusIpc.listWorkspaceEntries(
          activeWorkspaceId,
          subdir
        );
        setCurrentSubdir(subdir);
        setEntries(list);
      } catch (err) {
        setStartupError(`Gagal membaca folder workspace: ${String(err)}`);
      }
    },
    [activeWorkspaceId, setStartupError]
  );

  const loadGit = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const st = await nexusIpc.gitGetStatus(activeWorkspaceId);
      setGitStatus(st);
      if (st.isRepo) {
        const log = await nexusIpc.gitGetLog(activeWorkspaceId, 20);
        setGitLog(log);
      } else {
        setGitLog([]);
      }
    } catch (err) {
      setStartupError(`Gagal memeriksa Git: ${String(err)}`);
    }
  }, [activeWorkspaceId, setStartupError]);

  const loadRuntimes = useCallback(async () => {
    try {
      const [rts, cnt] = await Promise.all([
        nexusIpc.detectRuntimes(),
        nexusIpc.checkContainers(),
      ]);
      setRuntimes(rts);
      setContainers(cnt);
    } catch (err) {
      setStartupError(String(err));
    }
  }, [setStartupError]);

  const loadSshProfiles = useCallback(async () => {
    try {
      const list = await nexusIpc.listSshProfiles();
      setSshList(list);
    } catch (err) {
      setStartupError(String(err));
    }
  }, [setStartupError]);

  useEffect(() => {
    setCurrentSubdir("");
    setOpenFiles([]);
    setActiveFilePath(null);
    if (activeWorkspaceId) {
      void loadDirectory("");
      if (subTab === "git") void loadGit();
    }
  }, [activeWorkspaceId]);

  useEffect(() => {
    if (subTab === "git") void loadGit();
    if (subTab === "runtimes") void loadRuntimes();
    if (subTab === "ssh") void loadSshProfiles();
  }, [loadGit, loadRuntimes, loadSshProfiles, subTab]);

  const openFileInEditor = async (relPath: string) => {
    if (!activeWorkspaceId) return;
    const existing = openFiles.find((f) => f.relativePath === relPath);
    if (existing) {
      setActiveFilePath(relPath);
      return;
    }
    try {
      const res = await nexusIpc.readWorkspaceFile(activeWorkspaceId, relPath);
      setOpenFiles((prev) => [
        ...prev,
        {
          relativePath: res.relativePath,
          content: res.content,
          savedContent: res.content,
          sizeBytes: res.sizeBytes,
        },
      ]);
      setActiveFilePath(res.relativePath);
    } catch (err) {
      setStartupError(`Tidak dapat membuka file: ${String(err)}`);
    }
  };

  const activeFile =
    openFiles.find((f) => f.relativePath === activeFilePath) ?? null;

  const saveActiveFile = useCallback(async () => {
    if (!activeWorkspaceId || !activeFile) return;
    try {
      await nexusIpc.writeWorkspaceFile(
        activeWorkspaceId,
        activeFile.relativePath,
        activeFile.content
      );
      setOpenFiles((prev) =>
        prev.map((f) =>
          f.relativePath === activeFile.relativePath
            ? { ...f, savedContent: f.content }
            : f
        )
      );
      setStartupError(null);
    } catch (err) {
      setStartupError(`Gagal menyimpan file: ${String(err)}`);
    }
  }, [activeFile, activeWorkspaceId, setStartupError]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (subTab === "editor" && e.ctrlKey && e.key.toLowerCase() === "s") {
        e.preventDefault();
        void saveActiveFile();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [saveActiveFile, subTab]);

  const handleCreateEntry = async () => {
    if (!activeWorkspaceId || !newEntryKind || !newEntryName.trim()) return;
    const rel = currentSubdir
      ? `${currentSubdir}/${newEntryName.trim()}`
      : newEntryName.trim();
    try {
      await nexusIpc.createWorkspaceEntry(
        activeWorkspaceId,
        rel,
        newEntryKind === "dir"
      );
      setNewEntryName("");
      setNewEntryKind(null);
      await loadDirectory(currentSubdir);
      if (newEntryKind === "file") {
        await openFileInEditor(rel);
      }
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const handleConfirmDelete = async () => {
    if (!activeWorkspaceId || !deleteTarget) return;
    try {
      await nexusIpc.deleteWorkspaceEntry(
        activeWorkspaceId,
        deleteTarget.relativePath
      );
      setOpenFiles((prev) =>
        prev.filter((f) => f.relativePath !== deleteTarget.relativePath)
      );
      if (activeFilePath === deleteTarget.relativePath) {
        setActiveFilePath(null);
      }
      setDeleteTarget(null);
      await loadDirectory(currentSubdir);
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const handleConfirmRename = async () => {
    if (!activeWorkspaceId || !renameTarget || !renameValue.trim()) return;
    const parts = renameTarget.relativePath.split("/");
    parts[parts.length - 1] = renameValue.trim();
    const newRel = parts.join("/");
    try {
      await nexusIpc.renameWorkspaceEntry(
        activeWorkspaceId,
        renameTarget.relativePath,
        newRel
      );
      setRenameTarget(null);
      setRenameValue("");
      await loadDirectory(currentSubdir);
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const goParentDir = () => {
    if (!currentSubdir) return;
    const parts = currentSubdir.split("/").filter(Boolean);
    parts.pop();
    void loadDirectory(parts.join("/"));
  };

  const handleCreateSsh = async () => {
    try {
      await nexusIpc.createSshProfile(
        sshName,
        sshHost,
        parseInt(sshPort, 10) || 22,
        sshUser,
        sshKeyPath.trim() ? "key_file" : "password_or_agent",
        sshKeyPath,
        sshNotes,
        sshSecret.trim() ? sshSecret : null
      );
      setSshName("");
      setSshHost("");
      setSshPort("22");
      setSshUser("");
      setSshKeyPath("");
      setSshSecret("");
      setSshNotes("");
      await loadSshProfiles();
    } catch (err) {
      setStartupError(String(err));
    }
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 bg-zinc-900/50 px-5 py-2.5">
        <div className="flex items-center gap-2">
          <button
            onClick={() => setSubTab("editor")}
            className={`rounded-md px-3 py-1.5 text-xs font-medium ${
              subTab === "editor"
                ? "bg-sky-500 text-zinc-950"
                : "bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
            }`}
          >
            File Explorer & Monaco Editor
          </button>
          <button
            onClick={() => setSubTab("git")}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium ${
              subTab === "git"
                ? "bg-sky-500 text-zinc-950"
                : "bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
            }`}
          >
            <GitBranch className="h-3.5 w-3.5" />
            Git
          </button>
          <button
            onClick={() => setSubTab("runtimes")}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium ${
              subTab === "runtimes"
                ? "bg-sky-500 text-zinc-950"
                : "bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
            }`}
          >
            <Cpu className="h-3.5 w-3.5" />
            Runtimes & Containers
          </button>
          <button
            onClick={() => setSubTab("ssh")}
            className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium ${
              subTab === "ssh"
                ? "bg-sky-500 text-zinc-950"
                : "bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
            }`}
          >
            <Server className="h-3.5 w-3.5" />
            Profil SSH
          </button>
        </div>

        <div className="truncate font-mono text-[11px] text-zinc-400">
          Workspace: {activeWs?.rootPath ?? "-"}
        </div>
      </div>

      {/* 1. File Explorer & Monaco Editor */}
      {subTab === "editor" && (
        <div className="flex min-h-0 flex-1 overflow-hidden">
          {/* File Explorer Sidebar */}
          <div className="flex w-72 shrink-0 flex-col border-r border-zinc-800 bg-zinc-900/40">
            <div className="flex items-center justify-between border-b border-zinc-800 px-3 py-2">
              <div className="truncate font-mono text-xs text-zinc-300">
                /{currentSubdir}
              </div>
              <div className="flex items-center gap-1">
                {currentSubdir && (
                  <button
                    onClick={goParentDir}
                    className="rounded px-1.5 py-0.5 text-xs text-zinc-400 hover:bg-zinc-800"
                    title="Folder induk"
                  >
                    ..
                  </button>
                )}
                <button
                  onClick={() => setNewEntryKind("file")}
                  className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                  title="File baru"
                >
                  <FilePlus2 className="h-3.5 w-3.5" />
                </button>
                <button
                  onClick={() => setNewEntryKind("dir")}
                  className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                  title="Folder baru"
                >
                  <FolderPlus className="h-3.5 w-3.5" />
                </button>
                <button
                  onClick={() => void loadDirectory(currentSubdir)}
                  className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                  title="Refresh"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            {newEntryKind && (
              <div className="flex items-center gap-1 border-b border-zinc-800 bg-zinc-950 p-2">
                <input
                  autoFocus
                  value={newEntryName}
                  onChange={(e) => setNewEntryName(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void handleCreateEntry();
                    if (e.key === "Escape") setNewEntryKind(null);
                  }}
                  placeholder={
                    newEntryKind === "dir" ? "Nama folder..." : "Nama file..."
                  }
                  className="min-w-0 flex-1 rounded border border-zinc-700 bg-zinc-900 px-2 py-1 text-xs text-zinc-100 outline-none"
                />
                <button
                  onClick={() => void handleCreateEntry()}
                  className="rounded bg-sky-500 px-2 py-1 text-xs font-semibold text-zinc-950"
                >
                  Buat
                </button>
              </div>
            )}

            <div className="min-h-0 flex-1 overflow-y-auto p-1.5">
              {entries.length === 0 ? (
                <div className="p-4 text-center text-xs text-zinc-500">
                  Folder kosong.
                </div>
              ) : (
                entries.map((entry) => (
                  <div
                    key={entry.relativePath}
                    className={`group flex items-center justify-between rounded px-2 py-1.5 text-xs ${
                      activeFilePath === entry.relativePath
                        ? "bg-zinc-800 text-sky-300"
                        : "text-zinc-300 hover:bg-zinc-800/60"
                    }`}
                  >
                    <button
                      onClick={() => {
                        if (entry.isDir) {
                          void loadDirectory(entry.relativePath);
                        } else {
                          void openFileInEditor(entry.relativePath);
                        }
                      }}
                      className="flex min-w-0 flex-1 items-center gap-2 text-left"
                    >
                      {entry.isDir ? (
                        <Folder className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                      ) : (
                        <File className="h-3.5 w-3.5 shrink-0 text-zinc-400" />
                      )}
                      <span className="truncate">{entry.name}</span>
                    </button>

                    <div className="hidden shrink-0 items-center gap-1 group-hover:flex">
                      <button
                        onClick={() => {
                          setRenameTarget(entry);
                          setRenameValue(entry.name);
                        }}
                        className="rounded p-0.5 text-zinc-400 hover:text-zinc-100"
                        title="Ganti nama"
                      >
                        <Edit3 className="h-3 w-3" />
                      </button>
                      <button
                        onClick={() => setDeleteTarget(entry)}
                        className="rounded p-0.5 text-zinc-400 hover:text-red-400"
                        title="Hapus"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Monaco Editor Pane */}
          <div className="flex min-w-0 flex-1 flex-col bg-zinc-950">
            <div className="flex items-center justify-between border-b border-zinc-800 bg-zinc-900/40 px-2 py-1">
              <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
                {openFiles.map((f) => {
                  const dirty = f.content !== f.savedContent;
                  const active = f.relativePath === activeFilePath;
                  return (
                    <div
                      key={f.relativePath}
                      onClick={() => setActiveFilePath(f.relativePath)}
                      className={`flex cursor-pointer items-center gap-2 rounded px-2.5 py-1 text-xs ${
                        active
                          ? "bg-zinc-800 text-zinc-100"
                          : "text-zinc-400 hover:bg-zinc-800/50"
                      }`}
                    >
                      <span className="max-w-44 truncate">
                        {f.relativePath.split("/").pop()}
                        {dirty ? " *" : ""}
                      </span>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setOpenFiles((prev) =>
                            prev.filter((x) => x.relativePath !== f.relativePath)
                          );
                          if (activeFilePath === f.relativePath) {
                            setActiveFilePath(null);
                          }
                        }}
                        className="text-zinc-500 hover:text-zinc-200"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </div>
                  );
                })}
              </div>

              {activeFile && (
                <button
                  onClick={() => void saveActiveFile()}
                  disabled={activeFile.content === activeFile.savedContent}
                  className="flex items-center gap-1 rounded bg-sky-500 px-2.5 py-1 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:bg-zinc-800 disabled:text-zinc-500"
                >
                  <Save className="h-3.5 w-3.5" />
                  Simpan (Ctrl+S)
                </button>
              )}
            </div>

            <div className="min-h-0 flex-1">
              {activeFile ? (
                <Editor
                  height="100%"
                  theme="vs-dark"
                  path={activeFile.relativePath}
                  language={detectMonacoLanguage(activeFile.relativePath)}
                  value={activeFile.content}
                  onChange={(val) => {
                    const next = val ?? "";
                    setOpenFiles((prev) =>
                      prev.map((f) =>
                        f.relativePath === activeFile.relativePath
                          ? { ...f, content: next }
                          : f
                      )
                    );
                  }}
                  options={{
                    fontSize: 13,
                    minimap: { enabled: false },
                    automaticLayout: true,
                    wordWrap: "on",
                    scrollBeyondLastLine: false,
                  }}
                />
              ) : (
                <div className="flex h-full items-center justify-center text-xs text-zinc-500">
                  Pilih file dari File Explorer untuk membukanya di Monaco Editor.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* 2. Git Panel */}
      {subTab === "git" && (
        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-5">
          {!gitStatus ? (
            <div className="text-xs text-zinc-400">Memeriksa repositori Git...</div>
          ) : !gitStatus.gitInstalled ? (
            <div className="rounded-lg border border-amber-800/60 bg-amber-950/30 p-4 text-xs text-amber-200">
              Git tidak ditemukan di sistem. Pasang Git for Windows agar panel ini aktif.
            </div>
          ) : !gitStatus.isRepo ? (
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-6 text-center text-xs text-zinc-400">
              Folder workspace saat ini ({activeWs?.rootPath}) belum merupakan repositori Git (`git init`).
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-900/60 p-3">
                <div className="flex items-center gap-3">
                  <span className="flex items-center gap-1.5 text-xs font-semibold text-sky-400">
                    <GitBranch className="h-4 w-4" />
                    Branch: {gitStatus.branch}
                  </span>
                  {gitStatus.branches.length > 0 && (
                    <select
                      value={gitStatus.branch}
                      onChange={(e) => {
                        if (!activeWorkspaceId) return;
                        void nexusIpc
                          .gitCheckoutBranch(activeWorkspaceId, e.target.value)
                          .then((msg) => {
                            setGitNotice(msg || `Pindah ke ${e.target.value}`);
                            return loadGit();
                          })
                          .catch((err) => setStartupError(String(err)));
                      }}
                      className="rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-200"
                    >
                      {gitStatus.branches.map((b) => (
                        <option key={b} value={b}>
                          {b}
                        </option>
                      ))}
                    </select>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => {
                      if (!activeWorkspaceId) return;
                      void nexusIpc
                        .gitStash(activeWorkspaceId, "push")
                        .then((msg) => {
                          setGitNotice(msg || "Perubahan di-stash.");
                          return loadGit();
                        })
                        .catch((err) => setStartupError(String(err)));
                    }}
                    className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
                  >
                    Stash Push
                  </button>
                  <button
                    onClick={() => {
                      if (!activeWorkspaceId) return;
                      void nexusIpc
                        .gitStash(activeWorkspaceId, "pop")
                        .then((msg) => {
                          setGitNotice(msg || "Stash dipulihkan.");
                          return loadGit();
                        })
                        .catch((err) => setStartupError(String(err)));
                    }}
                    className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
                  >
                    Stash Pop
                  </button>
                  <button
                    onClick={() => void loadGit()}
                    className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
                  >
                    <RefreshCw className="h-3 w-3" />
                    Refresh
                  </button>
                </div>
              </div>

              {gitNotice && (
                <div className="rounded border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300">
                  {gitNotice}
                </div>
              )}

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                {/* Changes & Commit */}
                <div className="space-y-3 rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
                  <h3 className="text-xs font-semibold text-zinc-200">
                    Perubahan ({gitStatus.changes.length})
                  </h3>
                  <div className="max-h-60 space-y-1.5 overflow-y-auto">
                    {gitStatus.changes.length === 0 ? (
                      <div className="text-xs text-zinc-500">
                        Working tree bersih.
                      </div>
                    ) : (
                      gitStatus.changes.map((c) => (
                        <div
                          key={c.path}
                          className="flex items-center justify-between gap-2 rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs"
                        >
                          <button
                            onClick={() => {
                              if (!activeWorkspaceId) return;
                              void nexusIpc
                                .gitGetDiff(
                                  activeWorkspaceId,
                                  c.path,
                                  c.staged && !c.unstaged
                                )
                                .then((d) => {
                                  setGitDiffTitle(c.path);
                                  setGitDiffText(
                                    d || "(File baru / tidak ada diff)"
                                  );
                                })
                                .catch((err) => setStartupError(String(err)));
                            }}
                            className="flex min-w-0 flex-1 items-center gap-2 text-left"
                          >
                            <span className="font-mono text-amber-400">
                              {c.status}
                            </span>
                            <span className="truncate font-mono text-zinc-200">
                              {c.path}
                            </span>
                          </button>
                          <button
                            onClick={() => {
                              if (!activeWorkspaceId) return;
                              void nexusIpc
                                .gitStageFile(
                                  activeWorkspaceId,
                                  c.path,
                                  !c.staged
                                )
                                .then(loadGit)
                                .catch((err) => setStartupError(String(err)));
                            }}
                            className="rounded border border-zinc-700 px-2 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-800"
                          >
                            {c.staged ? "Unstage" : "Stage"}
                          </button>
                        </div>
                      ))
                    )}
                  </div>

                  <div className="flex gap-2 border-t border-zinc-800 pt-3">
                    <input
                      value={commitMsg}
                      onChange={(e) => setCommitMsg(e.target.value)}
                      placeholder="Pesan commit..."
                      className="flex-1 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
                    />
                    <button
                      onClick={() => {
                        if (!activeWorkspaceId || !commitMsg.trim()) return;
                        void nexusIpc
                          .gitCommit(activeWorkspaceId, commitMsg)
                          .then((res) => {
                            setCommitMsg("");
                            setGitNotice(res);
                            return loadGit();
                          })
                          .catch((err) => setStartupError(String(err)));
                      }}
                      className="rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
                    >
                      Commit
                    </button>
                  </div>
                </div>

                {/* Diff & Log */}
                <div className="space-y-3 rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
                  <h3 className="text-xs font-semibold text-zinc-200">
                    Diff {gitDiffTitle ? `(${gitDiffTitle})` : ""}
                  </h3>
                  <pre className="max-h-48 overflow-auto rounded border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-[11px] text-zinc-300">
                    {gitDiffText ||
                      "Klik salah satu file perubahan untuk melihat diff."}
                  </pre>

                  <h3 className="text-xs font-semibold text-zinc-200">
                    Commit Terbaru
                  </h3>
                  <div className="max-h-44 space-y-1.5 overflow-y-auto">
                    {gitLog.map((entry) => (
                      <div
                        key={entry.hash}
                        className="rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1.5 text-xs"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-sky-400">
                            {entry.shortHash}
                          </span>
                          <span className="text-[11px] text-zinc-500">
                            {entry.author} · {entry.relativeTime}
                          </span>
                        </div>
                        <div className="mt-0.5 text-zinc-200">
                          {entry.subject}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* 3. Runtimes & Containers */}
      {subTab === "runtimes" && (
        <div className="space-y-5 overflow-y-auto p-6">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-zinc-100">
                Deteksi Runtime & Lingkungan Developer
              </h2>
              <p className="text-xs text-zinc-400">
                Diperiksa langsung dari sistem Windows tanpa angka simulasi.
              </p>
            </div>
            <button
              onClick={() => void loadRuntimes()}
              className="flex items-center gap-1.5 rounded border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Pindai Ulang
            </button>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            {runtimes.map((rt) => (
              <div
                key={rt.id}
                className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-3.5"
              >
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-zinc-100">
                    {rt.name}
                  </span>
                  <span
                    className={`rounded px-2 py-0.5 text-[10px] font-medium ${
                      rt.installed
                        ? "bg-emerald-950/70 text-emerald-400"
                        : "bg-zinc-800 text-zinc-400"
                    }`}
                  >
                    {rt.installed ? "Terpasang" : "Tidak Ada"}
                  </span>
                </div>
                <div className="mt-1 font-mono text-xs text-sky-300">
                  {rt.version}
                </div>
                <div className="mt-1 truncate font-mono text-[11px] text-zinc-500">
                  {rt.path}
                </div>
              </div>
            ))}
          </div>

          <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
            <h3 className="text-sm font-semibold text-zinc-200">
              Status Docker / Podman (Opsional)
            </h3>
            <p className="mt-1 text-xs text-zinc-400">
              {containers?.statusMessage ?? "Memeriksa..."}
            </p>
            {containers && containers.lines.length > 0 && (
              <pre className="mt-2 rounded bg-zinc-950 p-3 font-mono text-xs text-zinc-200">
                {containers.lines.join("\n")}
              </pre>
            )}
          </div>
        </div>
      )}

      {/* 4. SSH Profiles & Windows Credential Manager */}
      {subTab === "ssh" && (
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-6 overflow-y-auto p-6 lg:grid-cols-2">
          <div className="space-y-3 rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-sky-400" />
              <h2 className="text-sm font-semibold text-zinc-100">
                Tambah Profil SSH
              </h2>
            </div>
            <p className="text-xs text-zinc-400">
              Metadata profil disimpan di SQLite; kata sandi/passphrase opsional disimpan aman di{" "}
              <strong>Windows Credential Manager</strong> (tidak pernah ditulis ke SQLite).
            </p>

            <input
              value={sshName}
              onChange={(e) => setSshName(e.target.value)}
              placeholder="Nama profil (mis: Lab Ubuntu VM)"
              className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
            />
            <div className="grid grid-cols-3 gap-2">
              <input
                value={sshHost}
                onChange={(e) => setSshHost(e.target.value)}
                placeholder="Host / IP"
                className="col-span-2 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
              />
              <input
                value={sshPort}
                onChange={(e) => setSshPort(e.target.value)}
                placeholder="Port"
                className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
              />
            </div>
            <input
              value={sshUser}
              onChange={(e) => setSshUser(e.target.value)}
              placeholder="Username SSH"
              className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
            />
            <input
              value={sshKeyPath}
              onChange={(e) => setSshKeyPath(e.target.value)}
              placeholder="Path Private Key (opsional, mis: C:\Users\muham\.ssh\id_ed25519)"
              className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 outline-none"
            />
            <input
              type="password"
              value={sshSecret}
              onChange={(e) => setSshSecret(e.target.value)}
              placeholder="Password / Passphrase tersimpan di OS Vault (opsional)"
              className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
            />
            <input
              value={sshNotes}
              onChange={(e) => setSshNotes(e.target.value)}
              placeholder="Catatan (opsional)"
              className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
            />
            <button
              onClick={() => void handleCreateSsh()}
              disabled={!sshName.trim() || !sshHost.trim() || !sshUser.trim()}
              className="rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
            >
              Simpan Profil SSH
            </button>
          </div>

          <div className="space-y-3">
            <h2 className="text-sm font-semibold text-zinc-100">
              Daftar Profil SSH ({sshList.length})
            </h2>
            {sshList.length === 0 ? (
              <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-6 text-center text-xs text-zinc-400">
                Belum ada profil SSH tersimpan.
              </div>
            ) : (
              sshList.map((prof) => (
                <div
                  key={prof.id}
                  className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-4"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="text-sm font-semibold text-zinc-100">
                        {prof.name}
                      </div>
                      <div className="mt-1 font-mono text-xs text-sky-300">
                        {prof.username}@{prof.host}:{prof.port}
                      </div>
                      {prof.keyPath && (
                        <div className="mt-1 font-mono text-[11px] text-zinc-400">
                          Key: {prof.keyPath}
                        </div>
                      )}
                      <div className="mt-1.5 flex items-center gap-1.5 text-[11px]">
                        {prof.hasStoredSecret ? (
                          <span className="flex items-center gap-1 text-emerald-400">
                            <CheckCircle2 className="h-3 w-3" />
                            Rahasia tersimpan di Windows Credential Manager
                          </span>
                        ) : (
                          <span className="flex items-center gap-1 text-zinc-500">
                            <Lock className="h-3 w-3" />
                            Tanpa rahasia di OS Vault (SSH Agent / interaktif)
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <button
                        onClick={() => {
                          void nexusIpc
                            .launchSshSession(
                              prof.id,
                              activeWorkspaceId,
                              100,
                              28
                            )
                            .then((sess) => onOpenSshTab(sess))
                            .catch((err) => setStartupError(String(err)));
                        }}
                        className="rounded bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-500"
                      >
                        Buka Terminal
                      </button>
                      <button
                        onClick={() => {
                          if (!window.confirm(`Hapus profil SSH "${prof.name}"?`))
                            return;
                          void nexusIpc
                            .deleteSshProfile(prof.id)
                            .then(loadSshProfiles)
                            .catch((err) => setStartupError(String(err)));
                        }}
                        className="rounded p-1.5 text-zinc-500 hover:bg-zinc-800 hover:text-red-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Confirm Delete Modal */}
      {deleteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-lg border border-zinc-700 bg-zinc-900 p-5 shadow-2xl">
            <h3 className="text-sm font-semibold text-zinc-100">
              Konfirmasi Hapus {deleteTarget.isDir ? "Folder" : "File"}
            </h3>
            <p className="mt-2 text-xs text-zinc-400">
              Apakah kamu yakin ingin menghapus{" "}
              <span className="font-mono text-red-300">
                {deleteTarget.relativePath}
              </span>
              ? Tindakan ini tidak dapat dibatalkan.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                onClick={() => setDeleteTarget(null)}
                className="rounded border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300"
              >
                Batal
              </button>
              <button
                onClick={() => void handleConfirmDelete()}
                className="rounded bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-500"
              >
                Ya, Hapus
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Rename Modal */}
      {renameTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-lg border border-zinc-700 bg-zinc-900 p-5 shadow-2xl">
            <h3 className="text-sm font-semibold text-zinc-100">Ganti Nama</h3>
            <input
              autoFocus
              value={renameValue}
              onChange={(e) => setRenameValue(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void handleConfirmRename();
                if (e.key === "Escape") setRenameTarget(null);
              }}
              className="mt-3 w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
            />
            <div className="mt-4 flex justify-end gap-2">
              <button
                onClick={() => setRenameTarget(null)}
                className="rounded border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300"
              >
                Batal
              </button>
              <button
                onClick={() => void handleConfirmRename()}
                className="rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950"
              >
                Simpan
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
