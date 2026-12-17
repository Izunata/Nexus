import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Bookmark,
  CheckSquare,
  Download,
  Flag,
  GitCompare,
  Play,
  RefreshCw,
  Search,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { CheckpointRecord, CommandRecord, nexusIpc } from "../lib/ipc";
import { useNexusStore } from "../stores/useNexusStore";

interface HistoryViewProps {
  onReplayInTerminal: (command: string, cwd: string) => void;
}

export function HistoryView({ onReplayInTerminal }: HistoryViewProps) {
  const { activeWorkspaceId, workspaces, setStartupError } = useNexusStore();

  const [records, setRecords] = useState<CommandRecord[]>([]);
  const [checkpoints, setCheckpoints] = useState<CheckpointRecord[]>([]);
  const [search, setSearch] = useState("");
  const [sourceFilter, setSourceFilter] = useState("");
  const [stateFilter, setStateFilter] = useState("");
  const [bookmarkedOnly, setBookmarkedOnly] = useState(false);
  const [workspaceOnly, setWorkspaceOnly] = useState(true);
  const [loading, setLoading] = useState(false);

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [cpTitle, setCpTitle] = useState("");
  const [cpNotes, setCpNotes] = useState("");
  const [editingNoteId, setEditingNoteId] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState("");

  const [replayTarget, setReplayTarget] = useState<CommandRecord | null>(null);
  const [compareOpen, setCompareOpen] = useState(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    setLoading(true);
    try {
      const wsFilter = workspaceOnly ? activeWorkspaceId : null;
      const [recs, cps] = await Promise.all([
        nexusIpc.searchCommandHistory({
          search: search.trim() ? search.trim() : null,
          workspaceId: wsFilter,
          source: sourceFilter || null,
          state: stateFilter || null,
          bookmarkedOnly,
          limit: 150,
        }),
        nexusIpc.listCheckpoints(wsFilter),
      ]);
      setRecords(recs);
      setCheckpoints(cps);
    } catch (err) {
      setStartupError(`Gagal memuat riwayat: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  }, [
    activeWorkspaceId,
    bookmarkedOnly,
    search,
    setStartupError,
    sourceFilter,
    stateFilter,
    workspaceOnly,
  ]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void nexusIpc
      .onHistoryUpdated(() => {
        void loadHistory();
      })
      .then((fn) => {
        unlisten = fn;
      });
    return () => {
      unlisten?.();
    };
  }, [loadHistory]);

  const toggleSelected = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const selectedRecords = useMemo(
    () => records.filter((r) => selectedIds.includes(r.id)),
    [records, selectedIds]
  );

  const handleToggleBookmark = async (id: string) => {
    try {
      await nexusIpc.toggleHistoryBookmark(id);
      await loadHistory();
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const handleSaveNote = async (id: string) => {
    try {
      await nexusIpc.updateHistoryNote(id, noteDraft);
      setEditingNoteId(null);
      await loadHistory();
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const handleCreateCheckpoint = async () => {
    if (!cpTitle.trim()) return;
    try {
      await nexusIpc.createCheckpoint(
        activeWorkspaceId,
        cpTitle.trim(),
        cpNotes.trim(),
        selectedIds
      );
      setCpTitle("");
      setCpNotes("");
      setSelectedIds([]);
      await loadHistory();
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const handleExportReport = async () => {
    try {
      const wsFilter = workspaceOnly ? activeWorkspaceId : null;
      const filePath = await nexusIpc.exportSessionReport(wsFilter);
      setExportNotice(`Laporan berhasil disimpan ke: ${filePath}`);
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const activeWsName =
    workspaces.find((w) => w.id === activeWorkspaceId)?.name ?? "Semua";

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Header & Filters */}
      <div className="border-b border-zinc-800 bg-zinc-900/50 px-6 py-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold text-zinc-100">
              Riwayat Eksekusi & Checkpoints
            </h1>
            <p className="text-xs text-zinc-400">
              Tercatat otomatis dari PowerShell Hook & Task Runner (rahasia disensor otomatis).
            </p>
          </div>
          <div className="flex items-center gap-2">
            {selectedRecords.length === 2 && (
              <button
                onClick={() => setCompareOpen(true)}
                className="flex items-center gap-1.5 rounded-md border border-sky-500/40 bg-sky-950/50 px-3 py-1.5 text-xs font-medium text-sky-300 hover:bg-sky-900/60"
              >
                <GitCompare className="h-3.5 w-3.5" />
                Bandingkan 2 Run
              </button>
            )}
            <button
              onClick={() => void handleExportReport()}
              className="flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
            >
              <Download className="h-3.5 w-3.5" />
              Ekspor Laporan (.md)
            </button>
            <button
              onClick={() => void loadHistory()}
              className="flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>
        </div>

        {exportNotice && (
          <div className="mt-3 flex items-center justify-between rounded-md border border-emerald-800/60 bg-emerald-950/40 px-3 py-1.5 text-xs text-emerald-200">
            <span>{exportNotice}</span>
            <button onClick={() => setExportNotice(null)}>
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <div className="flex min-w-64 flex-1 items-center gap-2 rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5">
            <Search className="h-3.5 w-3.5 text-zinc-400" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Cari perintah, folder, atau catatan (FTS5)..."
              className="w-full bg-transparent text-xs text-zinc-100 placeholder-zinc-500 outline-none"
            />
          </div>

          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 outline-none"
          >
            <option value="">Semua Sumber</option>
            <option value="powershell_integration">PowerShell Hook</option>
            <option value="task_runner">Task Runner</option>
          </select>

          <select
            value={stateFilter}
            onChange={(e) => setStateFilter(e.target.value)}
            className="rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 outline-none"
          >
            <option value="">Semua Status</option>
            <option value="succeeded">Berhasil</option>
            <option value="failed">Gagal</option>
            <option value="cancelled">Dibatalkan</option>
            <option value="running">Berjalan</option>
          </select>

          <button
            onClick={() => setBookmarkedOnly((b) => !b)}
            className={`flex items-center gap-1 rounded-md border px-2.5 py-1.5 text-xs ${
              bookmarkedOnly
                ? "border-amber-500/50 bg-amber-950/40 text-amber-300"
                : "border-zinc-700 bg-zinc-950 text-zinc-400"
            }`}
          >
            <Bookmark className="h-3.5 w-3.5" />
            Bookmark
          </button>

          <button
            onClick={() => setWorkspaceOnly((w) => !w)}
            className={`rounded-md border px-2.5 py-1.5 text-xs ${
              workspaceOnly
                ? "border-sky-500/50 bg-sky-950/40 text-sky-300"
                : "border-zinc-700 bg-zinc-950 text-zinc-400"
            }`}
          >
            Workspace: {workspaceOnly ? activeWsName : "Semua"}
          </button>
        </div>
      </div>

      {/* Main Split: Timeline List (Left) + Checkpoints (Right) */}
      <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-hidden p-4 lg:flex-row">
        {/* Records List */}
        <div className="min-h-0 flex-1 overflow-y-auto pr-1">
          {records.length === 0 ? (
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-8 text-center text-xs text-zinc-400">
              Belum ada riwayat perintah yang cocok. Jalankan perintah di PowerShell Terminal atau Task Runner untuk mulai mencatat secara otomatis.
            </div>
          ) : (
            <div className="space-y-2.5">
              {records.map((rec) => {
                const isSelected = selectedIds.includes(rec.id);
                return (
                  <div
                    key={rec.id}
                    className={`rounded-lg border p-3 ${
                      isSelected
                        ? "border-sky-500/50 bg-zinc-900"
                        : "border-zinc-800 bg-zinc-900/60"
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 flex-1 items-start gap-2.5">
                        <button
                          onClick={() => toggleSelected(rec.id)}
                          className="mt-0.5 text-zinc-400 hover:text-sky-400"
                          title="Pilih untuk Checkpoint atau Bandingkan 2 Run"
                        >
                          {isSelected ? (
                            <CheckSquare className="h-4 w-4 text-sky-400" />
                          ) : (
                            <Square className="h-4 w-4" />
                          )}
                        </button>

                        <div className="min-w-0 flex-1">
                          <div className="break-all font-mono text-xs font-semibold text-zinc-100">
                            {rec.commandTextRedacted}
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-zinc-400">
                            <span
                              className={`rounded px-1.5 py-0.5 font-medium ${
                                rec.state === "succeeded"
                                  ? "bg-emerald-950/70 text-emerald-400"
                                  : rec.state === "failed"
                                  ? "bg-red-950/70 text-red-400"
                                  : rec.state === "cancelled"
                                  ? "bg-amber-950/70 text-amber-400"
                                  : "bg-sky-950/70 text-sky-400"
                              }`}
                            >
                              {rec.state}
                            </span>
                            <span className="rounded border border-zinc-700 bg-zinc-950 px-1.5 py-0.5 text-zinc-400">
                              {rec.source}
                            </span>
                            <span>exit: {rec.exitCode ?? "-"}</span>
                            <span>
                              {rec.durationMs !== null ? `${rec.durationMs} ms` : "-"}
                            </span>
                            <span className="truncate">{rec.cwd}</span>
                            <span>{new Date(rec.startedAt).toLocaleString()}</span>
                          </div>

                          {rec.note && editingNoteId !== rec.id && (
                            <div className="mt-1.5 text-xs text-sky-300">
                              Catatan: {rec.note}
                            </div>
                          )}

                          {editingNoteId === rec.id && (
                            <div className="mt-2 flex items-center gap-2">
                              <input
                                autoFocus
                                value={noteDraft}
                                onChange={(e) => setNoteDraft(e.target.value)}
                                onKeyDown={(e) => {
                                  if (e.key === "Enter") void handleSaveNote(rec.id);
                                  if (e.key === "Escape") setEditingNoteId(null);
                                }}
                                placeholder="Tambah label / catatan untuk langkah ini..."
                                className="flex-1 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100 outline-none"
                              />
                              <button
                                onClick={() => void handleSaveNote(rec.id)}
                                className="rounded bg-sky-500 px-2 py-1 text-xs font-semibold text-zinc-950"
                              >
                                Simpan
                              </button>
                            </div>
                          )}
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-1">
                        <button
                          onClick={() => void handleToggleBookmark(rec.id)}
                          className={`rounded p-1.5 hover:bg-zinc-800 ${
                            rec.bookmarked ? "text-amber-400" : "text-zinc-500"
                          }`}
                          title="Bookmark"
                        >
                          <Bookmark className="h-3.5 w-3.5" />
                        </button>
                        <button
                          onClick={() => {
                            setEditingNoteId(rec.id);
                            setNoteDraft(rec.note);
                          }}
                          className="rounded px-2 py-1 text-[11px] text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
                        >
                          Catatan
                        </button>
                        <button
                          onClick={() => setReplayTarget(rec)}
                          className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-800"
                          title="Jalankan ulang dengan konfirmasi"
                        >
                          <Play className="h-3 w-3 text-emerald-400" />
                          Ulangi
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Panel: Checkpoints */}
        <div className="flex w-full shrink-0 flex-col rounded-lg border border-zinc-800 bg-zinc-900/60 p-4 lg:w-80">
          <div className="mb-3 flex items-center gap-2">
            <Flag className="h-4 w-4 text-sky-400" />
            <h2 className="text-sm font-semibold text-zinc-100">
              Checkpoint Progres
            </h2>
          </div>

          <div className="space-y-2 border-b border-zinc-800 pb-3">
            <input
              value={cpTitle}
              onChange={(e) => setCpTitle(e.target.value)}
              placeholder="Judul tahap (mis: Dependensi terpasang)"
              className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
            />
            <textarea
              rows={2}
              value={cpNotes}
              onChange={(e) => setCpNotes(e.target.value)}
              placeholder="Catatan ringkas progres (opsional)"
              className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
            />
            <div className="flex items-center justify-between text-[11px] text-zinc-400">
              <span>{selectedIds.length} perintah ditautkan</span>
              <button
                onClick={() => void handleCreateCheckpoint()}
                disabled={!cpTitle.trim()}
                className="rounded bg-sky-500 px-3 py-1 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
              >
                Simpan Checkpoint
              </button>
            </div>
          </div>

          <div className="mt-3 min-h-0 flex-1 space-y-2 overflow-y-auto">
            {checkpoints.length === 0 ? (
              <div className="py-4 text-center text-xs text-zinc-500">
                Belum ada checkpoint. Tandai pencapaianmu saat coding atau pengujian.
              </div>
            ) : (
              checkpoints.map((cp) => (
                <div
                  key={cp.id}
                  className="rounded-md border border-zinc-800 bg-zinc-950/70 p-2.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="text-xs font-semibold text-zinc-100">
                      {cp.title}
                    </div>
                    <button
                      onClick={() =>
                        void nexusIpc.deleteCheckpoint(cp.id).then(loadHistory)
                      }
                      className="text-zinc-500 hover:text-red-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  {cp.notes && (
                    <div className="mt-1 text-xs text-zinc-400">{cp.notes}</div>
                  )}
                  <div className="mt-1.5 flex items-center justify-between text-[10px] text-zinc-500">
                    <span>{cp.relatedRecordIds.length} tautan perintah</span>
                    <span>{new Date(cp.createdAt).toLocaleString()}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Replay Confirmation Modal */}
      {replayTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg rounded-lg border border-zinc-700 bg-zinc-900 p-5 shadow-2xl">
            <h3 className="text-sm font-semibold text-zinc-100">
              Konfirmasi Jalankan Ulang Perintah
            </h3>
            <p className="mt-1 text-xs text-zinc-400">
              Pastikan perintah dan direktori kerja di bawah sudah sesuai sebelum dikirim ke terminal aktif:
            </p>
            <div className="mt-3 rounded border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-sky-300">
              {replayTarget.commandTextRedacted}
            </div>
            <div className="mt-2 text-xs text-zinc-400">
              Folder kerja: <span className="text-zinc-200">{replayTarget.cwd}</span>
            </div>
            <div className="mt-4 flex justify-end gap-2">
              <button
                onClick={() => setReplayTarget(null)}
                className="rounded border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800"
              >
                Batal
              </button>
              <button
                onClick={() => {
                  onReplayInTerminal(replayTarget.commandTextRedacted, replayTarget.cwd);
                  setReplayTarget(null);
                }}
                className="rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
              >
                Kirim ke Terminal
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Compare 2 Runs Modal */}
      {compareOpen && selectedRecords.length === 2 && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-3xl rounded-lg border border-zinc-700 bg-zinc-900 p-5 shadow-2xl">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-zinc-100">
                Perbandingan 2 Eksekusi
              </h3>
              <button onClick={() => setCompareOpen(false)}>
                <X className="h-4 w-4 text-zinc-400" />
              </button>
            </div>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {selectedRecords.map((r, i) => (
                <div
                  key={r.id}
                  className="rounded border border-zinc-800 bg-zinc-950 p-3 text-xs"
                >
                  <div className="mb-2 font-semibold text-sky-400">
                    Run #{i + 1}
                  </div>
                  <div className="font-mono text-zinc-100">
                    {r.commandTextRedacted}
                  </div>
                  <div className="mt-2 space-y-1 text-zinc-400">
                    <div>Status: {r.state}</div>
                    <div>Exit Code: {r.exitCode ?? "-"}</div>
                    <div>Durasi: {r.durationMs ?? "-"} ms</div>
                    <div>Sumber: {r.source}</div>
                    <div>CWD: {r.cwd}</div>
                    <div>Waktu: {new Date(r.startedAt).toLocaleString()}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
