import { useState } from "react";
import { CheckCircle2, Code2, FolderGit2, Plus, Send, Trash2 } from "lucide-react";
import { nexusIpc } from "../lib/ipc";
import { useNexusStore } from "../stores/useNexusStore";

interface WorkspacesViewProps {
  onRefreshAll: () => Promise<void>;
  onSendSnippetToTerminal: (template: string) => void;
}

export function WorkspacesView({
  onRefreshAll,
  onSendSnippetToTerminal,
}: WorkspacesViewProps) {
  const {
    workspaces,
    activeWorkspaceId,
    snippets,
    setActiveWorkspaceId,
    setStartupError,
  } = useNexusStore();

  const [wsName, setWsName] = useState("");
  const [wsPath, setWsPath] = useState("");
  const [wsDesc, setWsDesc] = useState("");

  const [snipName, setSnipName] = useState("");
  const [snipCmd, setSnipCmd] = useState("");
  const [snipShell, setSnipShell] = useState("powershell");
  const [snipTags, setSnipTags] = useState("");

  const handleSelectWorkspace = async (id: string) => {
    try {
      await nexusIpc.setActiveWorkspaceId(id);
      setActiveWorkspaceId(id);
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const handleCreateWorkspace = async () => {
    try {
      const ws = await nexusIpc.createWorkspace(wsName, wsPath, wsDesc);
      await nexusIpc.setActiveWorkspaceId(ws.id);
      setActiveWorkspaceId(ws.id);
      setWsName("");
      setWsPath("");
      setWsDesc("");
      await onRefreshAll();
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const handleDeleteWorkspace = async (id: string, name: string) => {
    if (!window.confirm(`Hapus workspace "${name}"?`)) return;
    try {
      await nexusIpc.deleteWorkspace(id);
      await onRefreshAll();
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const handleCreateSnippet = async () => {
    try {
      const tags = snipTags
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      await nexusIpc.createSnippet(snipName, snipCmd, snipShell, tags);
      setSnipName("");
      setSnipCmd("");
      setSnipTags("");
      await onRefreshAll();
    } catch (err) {
      setStartupError(String(err));
    }
  };

  return (
    <div className="grid min-h-0 flex-1 grid-cols-1 gap-6 overflow-y-auto p-6 lg:grid-cols-2">
      {/* Workspaces Column */}
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <FolderGit2 className="h-5 w-5 text-sky-400" />
          <div>
            <h1 className="text-base font-semibold text-zinc-100">
              Workspaces Lokal
            </h1>
            <p className="text-xs text-zinc-400">
              Workspace aktif menjadi direktori awal terminal dan cakupan riwayat.
            </p>
          </div>
        </div>

        <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="text-xs font-semibold text-zinc-300">
            Tambah Workspace Baru
          </div>
          <input
            value={wsName}
            onChange={(e) => setWsName(e.target.value)}
            placeholder="Nama proyek (mis: Lab Jaringan)"
            className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
          />
          <input
            value={wsPath}
            onChange={(e) => setWsPath(e.target.value)}
            placeholder="Path folder nyata di Windows (mis: C:\Users\muham\Documents)"
            className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 outline-none"
          />
          <div className="flex gap-2">
            <input
              value={wsDesc}
              onChange={(e) => setWsDesc(e.target.value)}
              placeholder="Deskripsi singkat (opsional)"
              className="flex-1 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
            />
            <button
              onClick={() => void handleCreateWorkspace()}
              disabled={!wsName.trim() || !wsPath.trim()}
              className="flex items-center gap-1 rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
            >
              <Plus className="h-3.5 w-3.5" />
              Buat
            </button>
          </div>
        </div>

        <div className="space-y-2.5">
          {workspaces.map((ws) => {
            const active = ws.id === activeWorkspaceId;
            return (
              <div
                key={ws.id}
                className={`rounded-lg border p-3.5 ${
                  active
                    ? "border-sky-500/50 bg-zinc-900"
                    : "border-zinc-800 bg-zinc-900/60"
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      {active && (
                        <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                      )}
                      <span className="text-sm font-semibold text-zinc-100">
                        {ws.name}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-xs text-zinc-400">
                      {ws.rootPath}
                    </div>
                    {ws.description && (
                      <div className="mt-1 text-xs text-zinc-500">
                        {ws.description}
                      </div>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5">
                    {!active && (
                      <button
                        onClick={() => void handleSelectWorkspace(ws.id)}
                        className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
                      >
                        Aktifkan
                      </button>
                    )}
                    {workspaces.length > 1 && (
                      <button
                        onClick={() => void handleDeleteWorkspace(ws.id, ws.name)}
                        className="rounded p-1.5 text-zinc-500 hover:bg-zinc-800 hover:text-red-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Snippets Column */}
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <Code2 className="h-5 w-5 text-sky-400" />
          <div>
            <h1 className="text-base font-semibold text-zinc-100">
              Snippet Perintah Cepat
            </h1>
            <p className="text-xs text-zinc-400">
              Simpan template perintah yang sering dipakai untuk dikirim ke terminal aktif.
            </p>
          </div>
        </div>

        <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="grid grid-cols-2 gap-2">
            <input
              value={snipName}
              onChange={(e) => setSnipName(e.target.value)}
              placeholder="Nama snippet (mis: Cek Git Status)"
              className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
            />
            <select
              value={snipShell}
              onChange={(e) => setSnipShell(e.target.value)}
              className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 outline-none"
            >
              <option value="powershell">PowerShell</option>
              <option value="cmd">CMD</option>
              <option value="git-bash">Git Bash</option>
            </select>
          </div>
          <input
            value={snipCmd}
            onChange={(e) => setSnipCmd(e.target.value)}
            placeholder="Perintah (mis: git status --short)"
            className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 outline-none"
          />
          <div className="flex gap-2">
            <input
              value={snipTags}
              onChange={(e) => setSnipTags(e.target.value)}
              placeholder="Tag dipisah koma (mis: git, dev)"
              className="flex-1 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
            />
            <button
              onClick={() => void handleCreateSnippet()}
              disabled={!snipName.trim() || !snipCmd.trim()}
              className="flex items-center gap-1 rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
            >
              <Plus className="h-3.5 w-3.5" />
              Simpan
            </button>
          </div>
        </div>

        <div className="space-y-2.5">
          {snippets.length === 0 ? (
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-6 text-center text-xs text-zinc-400">
              Belum ada snippet tersimpan.
            </div>
          ) : (
            snippets.map((s) => (
              <div
                key={s.id}
                className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-3.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-semibold text-zinc-100">
                      {s.name}
                    </div>
                    <div className="mt-1 break-all font-mono text-xs text-sky-300">
                      {s.commandTemplate}
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[10px] text-zinc-400">
                      <span className="rounded border border-zinc-700 bg-zinc-950 px-1.5 py-0.5">
                        {s.shellProfile}
                      </span>
                      {s.tags.map((tag) => (
                        <span
                          key={tag}
                          className="rounded bg-zinc-800 px-1.5 py-0.5 text-zinc-300"
                        >
                          #{tag}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    <button
                      onClick={() => onSendSnippetToTerminal(s.commandTemplate)}
                      className="flex items-center gap-1 rounded bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-500"
                    >
                      <Send className="h-3 w-3" />
                      Kirim
                    </button>
                    <button
                      onClick={() =>
                        void nexusIpc.deleteSnippet(s.id).then(onRefreshAll)
                      }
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
    </div>
  );
}
