import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FolderOpen,
  Play,
  Plus,
  Puzzle,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  ExtensionLogRecord,
  ExtensionManifest,
  ExtensionRecord,
  ExtensionRunResult,
  nexusIpc,
} from "../lib/ipc";
import { useNexusStore } from "../stores/useNexusStore";

function safeParseJson<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function ExtensionsView() {
  const { activeWorkspaceId } = useNexusStore();

  const [extensions, setExtensions] = useState<ExtensionRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string>("");
  const [logs, setLogs] = useState<ExtensionLogRecord[]>([]);

  const [folderInput, setFolderInput] = useState<string>("");
  const [permDraft, setPermDraft] = useState<string[]>([]);
  const [selectedCmdId, setSelectedCmdId] = useState<string>("");
  const [cmdInput, setCmdInput] = useState<string>("");
  const [running, setRunning] = useState<boolean>(false);
  const [lastResult, setLastResult] = useState<ExtensionRunResult | null>(null);

  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const selectedExt = useMemo(
    () => extensions.find((e) => e.id === selectedId) ?? null,
    [extensions, selectedId]
  );

  const selectedManifest = useMemo<ExtensionManifest | null>(() => {
    if (!selectedExt) return null;
    return safeParseJson<ExtensionManifest | null>(
      selectedExt.manifestJson,
      null
    );
  }, [selectedExt]);

  const loadExtensions = useCallback(async () => {
    try {
      const list = await nexusIpc.listExtensions();
      setExtensions(list);
      setSelectedId((prev) => {
        if (prev && list.some((e) => e.id === prev)) return prev;
        return list[0]?.id ?? "";
      });
    } catch (err) {
      setErrorMsg(`Gagal memuat ekstensi: ${String(err)}`);
    }
  }, []);

  const loadLogs = useCallback(async (extId: string) => {
    try {
      const l = await nexusIpc.listExtensionLogs(extId || null);
      setLogs(l);
    } catch {
      setLogs([]);
    }
  }, []);

  useEffect(() => {
    void loadExtensions();
  }, [loadExtensions]);

  useEffect(() => {
    if (selectedExt) {
      const reqPerms = safeParseJson<string[]>(selectedExt.permissionsJson, []);
      const granted = safeParseJson<string[]>(
        selectedExt.grantedPermissionsJson,
        []
      );
      setPermDraft(
        granted.length > 0
          ? granted
          : reqPerms.filter((p) => p !== "secrets_access")
      );
      const man = safeParseJson<ExtensionManifest | null>(
        selectedExt.manifestJson,
        null
      );
      setSelectedCmdId(man?.commands[0]?.id ?? "");
      setLastResult(null);
      void loadLogs(selectedExt.id);
    } else {
      void loadLogs("");
    }
  }, [loadLogs, selectedExt]);

  const handleInstallSample = async () => {
    setErrorMsg(null);
    try {
      const rec = await nexusIpc.installSampleExtension();
      setStatusMsg(
        `Contoh ekstensi '${rec.name}' dibuat sebagai NONAKTIF & BELUM DIPERCAYA. Tinjau izin lalu aktifkan.`
      );
      await loadExtensions();
      setSelectedId(rec.id);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleInstallFromFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!folderInput.trim()) return;
    setErrorMsg(null);
    try {
      const rec = await nexusIpc.installExtensionFromFolder(folderInput);
      setFolderInput("");
      setStatusMsg(
        `Ekstensi '${rec.name}' dipasang (nonaktif sampai izin disetujui).`
      );
      await loadExtensions();
      setSelectedId(rec.id);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleToggleApprove = async (enable: boolean) => {
    if (!selectedExt) return;
    setErrorMsg(null);
    try {
      const updated = await nexusIpc.approveExtension(
        selectedExt.id,
        enable,
        enable ? permDraft : []
      );
      setStatusMsg(
        updated.enabled
          ? `Ekstensi '${updated.id}' diaktifkan dengan ${permDraft.length} izin.`
          : `Ekstensi '${updated.id}' dinonaktifkan.`
      );
      await loadExtensions();
      await loadLogs(updated.id);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleRemove = async (id: string) => {
    try {
      await nexusIpc.removeExtension(id);
      setStatusMsg(`Ekstensi '${id}' dihapus.`);
      await loadExtensions();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleExecute = async () => {
    if (!selectedExt || !selectedCmdId) return;
    setRunning(true);
    setErrorMsg(null);
    try {
      const res = await nexusIpc.executeExtensionCommand(
        selectedExt.id,
        selectedCmdId,
        cmdInput,
        activeWorkspaceId
      );
      setLastResult(res);
      await loadLogs(selectedExt.id);
    } catch (err) {
      setErrorMsg(String(err));
      await loadLogs(selectedExt.id);
    } finally {
      setRunning(false);
    }
  };

  const requestedPerms = selectedManifest?.permissions ?? [];

  return (
    <section className="flex min-h-0 flex-1 flex-col bg-zinc-950">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-zinc-900/60 px-4 py-2.5">
        <div className="flex items-center gap-3">
          <Puzzle className="h-4 w-4 text-sky-400" />
          <div>
            <h1 className="text-sm font-semibold text-zinc-100">
              Extension Host (Out-of-Process JSON-RPC & Kontrak Izin Eksplisit)
            </h1>
            <p className="text-[11px] text-zinc-400">
              Ekstensi berjalan terpisah via stdin/stdout JSON-RPC (bukan OS/Wasm sandbox), tidak menginjeksi JS ke WebView, dan nonaktif secara default.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => void handleInstallSample()}
            className="flex items-center gap-1.5 rounded bg-sky-500 px-3 py-1 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
          >
            <Plus className="h-3.5 w-3.5" />
            Buat Contoh Ekstensi Lokal
          </button>
          <button
            onClick={() => void loadExtensions()}
            className="rounded border border-zinc-700 bg-zinc-900 p-1.5 text-zinc-200 hover:bg-zinc-800"
            title="Refresh"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {statusMsg && (
        <div className="flex items-center justify-between border-b border-emerald-900/50 bg-emerald-950/30 px-4 py-1.5 text-xs text-emerald-300">
          <span>{statusMsg}</span>
          <button onClick={() => setStatusMsg(null)}>Tutup</button>
        </div>
      )}

      {errorMsg && (
        <div className="flex items-center justify-between border-b border-red-900/50 bg-red-950/40 px-4 py-1.5 text-xs text-red-200">
          <span>{errorMsg}</span>
          <button onClick={() => setErrorMsg(null)}>Tutup</button>
        </div>
      )}

      <div className="flex min-h-0 flex-1">
        {/* Left List */}
        <aside className="flex w-80 shrink-0 flex-col border-r border-zinc-800 bg-zinc-900/30">
          <form
            onSubmit={(e) => void handleInstallFromFolder(e)}
            className="space-y-1.5 border-b border-zinc-800 p-3"
          >
            <div className="flex items-center gap-1.5 text-[11px] font-medium text-zinc-300">
              <FolderOpen className="h-3.5 w-3.5 text-sky-400" />
              Instal dari Folder (`nexus-extension.json`)
            </div>
            <input
              value={folderInput}
              onChange={(e) => setFolderInput(e.target.value)}
              placeholder="Path folder ekstensi lokal..."
              className="w-full rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100"
            />
            <button
              type="submit"
              className="w-full rounded border border-zinc-700 bg-zinc-900 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
            >
              Validasi & Pasang (Untrusted)
            </button>
          </form>

          <div className="min-h-0 flex-1 space-y-1.5 overflow-y-auto p-2.5">
            {extensions.length === 0 ? (
              <div className="p-4 text-center text-xs text-zinc-500">
                Belum ada ekstensi terpasang. Klik &quot;Buat Contoh Ekstensi Lokal&quot; untuk mencoba ekstensi JSON-RPC Python offline.
              </div>
            ) : (
              extensions.map((ext) => (
                <div
                  key={ext.id}
                  onClick={() => setSelectedId(ext.id)}
                  className={`cursor-pointer rounded-md border p-2.5 transition ${
                    ext.id === selectedId
                      ? "border-sky-500/70 bg-zinc-800/90"
                      : "border-zinc-800 bg-zinc-900/50 hover:bg-zinc-800/40"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-semibold text-zinc-100">
                      {ext.name}
                    </span>
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleRemove(ext.id);
                      }}
                      className="text-zinc-500 hover:text-red-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  <div className="mt-0.5 font-mono text-[10px] text-zinc-400">
                    {ext.id} · v{ext.version}
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    <span
                      className={`rounded px-1.5 py-0 text-[10px] ${
                        ext.enabled
                          ? "bg-emerald-950/70 text-emerald-300"
                          : "bg-zinc-800 text-zinc-400"
                      }`}
                    >
                      {ext.enabled ? "Aktif (Disetujui)" : "Nonaktif (Untrusted)"}
                    </span>
                    <span
                      className={`rounded px-1.5 py-0 text-[10px] ${
                        ext.integrityStatus === "verified_sha256"
                          ? "bg-sky-950/70 text-sky-300"
                          : "bg-amber-950/70 text-amber-300"
                      }`}
                    >
                      {ext.integrityStatus}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </aside>

        {/* Right Detail / Runner / Logs */}
        <div className="flex min-w-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
          {!selectedExt || !selectedManifest ? (
            <div className="flex flex-1 items-center justify-center rounded-lg border border-dashed border-zinc-800 text-xs text-zinc-500">
              Pilih ekstensi dari daftar kiri untuk memeriksa manifest, izin, menjalankan perintah, atau melihat log.
            </div>
          ) : (
            <>
              {/* Permissions & Trust Controls */}
              <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-4 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      {selectedExt.enabled ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                      ) : (
                        <AlertTriangle className="h-4 w-4 text-amber-400" />
                      )}
                      <h2 className="text-sm font-semibold text-zinc-100">
                        {selectedExt.name} ({selectedExt.id})
                      </h2>
                    </div>
                    <p className="mt-1 text-zinc-400">
                      {selectedExt.description}
                    </p>
                    <div className="mt-1 font-mono text-[11px] text-zinc-500">
                      Runtime: {selectedManifest.runtime} · Entry:{" "}
                      {selectedManifest.entryPoint} · Folder:{" "}
                      {selectedExt.installDir}
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    {selectedExt.enabled ? (
                      <button
                        onClick={() => void handleToggleApprove(false)}
                        className="rounded border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
                      >
                        Nonaktifkan & Cabut Trust
                      </button>
                    ) : (
                      <button
                        onClick={() => void handleToggleApprove(true)}
                        className="flex items-center gap-1 rounded bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-emerald-400"
                      >
                        <ShieldCheck className="h-3.5 w-3.5" />
                        Setujui Izin & Aktifkan
                      </button>
                    )}
                  </div>
                </div>

                <div className="mt-3 border-t border-zinc-800 pt-3">
                  <div className="mb-1.5 font-semibold text-zinc-300">
                    Izin yang Diminta Manifest ({requestedPerms.length})
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {requestedPerms.map((p) => {
                      const isSecret = p === "secrets_access";
                      const checked = permDraft.includes(p);
                      return (
                        <label
                          key={p}
                          className={`flex items-center gap-1.5 rounded border px-2.5 py-1 ${
                            isSecret
                              ? "border-red-800/70 bg-red-950/30 text-red-200"
                              : "border-zinc-700 bg-zinc-950 text-zinc-200"
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={selectedExt.enabled}
                            onChange={() =>
                              setPermDraft((prev) =>
                                prev.includes(p)
                                  ? prev.filter((x) => x !== p)
                                  : [...prev, p]
                              )
                            }
                            className="accent-sky-500"
                          />
                          <span>{p}</span>
                          {isSecret && (
                            <span className="text-[10px] text-red-400">
                              (Deny by default)
                            </span>
                          )}
                        </label>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Command Runner */}
              <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 text-xs">
                <div className="mb-2 flex items-center gap-2 font-semibold text-zinc-200">
                  <ShieldAlert className="h-4 w-4 text-sky-400" />
                  Eksekusi Perintah Ekstensi (JSON-RPC Out-of-Process)
                </div>

                <div className="flex flex-wrap gap-2">
                  <select
                    value={selectedCmdId}
                    onChange={(e) => setSelectedCmdId(e.target.value)}
                    className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
                  >
                    {selectedManifest.commands.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.title} ({c.id})
                      </option>
                    ))}
                  </select>
                  <button
                    onClick={() => void handleExecute()}
                    disabled={!selectedExt.enabled || running || !selectedCmdId}
                    className="flex items-center gap-1 rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
                  >
                    <Play className="h-3.5 w-3.5" />
                    {running ? "Menjalankan..." : "Jalankan Command"}
                  </button>
                </div>

                <textarea
                  rows={3}
                  value={cmdInput}
                  onChange={(e) => setCmdInput(e.target.value)}
                  placeholder='Input parameter (misal: {"hello": "nexus"} atau teks yang akan di-hash SHA-256)...'
                  className="mt-2 w-full rounded border border-zinc-700 bg-zinc-950 p-2 font-mono text-xs text-zinc-100"
                />

                {lastResult && (
                  <div className="mt-2 space-y-1">
                    <div className="text-[11px] text-zinc-400">
                      Status:{" "}
                      <strong
                        className={
                          lastResult.success ? "text-emerald-400" : "text-red-400"
                        }
                      >
                        {lastResult.success ? "Sukses" : "Gagal"}
                      </strong>{" "}
                      · {lastResult.durationMs} ms
                    </div>
                    <pre className="select-text overflow-auto rounded bg-zinc-950 p-2.5 font-mono text-xs text-zinc-200 whitespace-pre-wrap">
                      {lastResult.outputText}
                    </pre>
                  </div>
                )}
              </div>

              {/* Logs */}
              <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 text-xs">
                <div className="mb-2 font-semibold text-zinc-200">
                  Log Ekstensi ({logs.length})
                </div>
                <div className="max-h-48 space-y-1 overflow-y-auto font-mono text-[11px]">
                  {logs.map((l) => (
                    <div
                      key={l.id}
                      className="rounded border border-zinc-800/80 bg-zinc-950 px-2 py-1"
                    >
                      <span className="text-zinc-500">{l.createdAt}</span>{" "}
                      <span
                        className={
                          l.level === "error"
                            ? "text-red-400"
                            : l.level === "warn"
                            ? "text-amber-300"
                            : "text-sky-300"
                        }
                      >
                        [{l.level}]
                      </span>{" "}
                      <span className="text-zinc-200">{l.messageRedacted}</span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </section>
  );
}
