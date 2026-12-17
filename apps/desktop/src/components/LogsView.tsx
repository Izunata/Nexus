import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Bookmark,
  Download,
  Pause,
  Play,
  Plus,
  RefreshCw,
  ScrollText,
  Search,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import {
  ApprovedLogSource,
  LogBookmark,
  LogLineItem,
  LogSourceSummary,
  nexusIpc,
} from "../lib/ipc";

type SeverityFilter = "all" | "error" | "warn" | "info" | "debug";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function severityBadgeClass(sev: string): string {
  switch (sev) {
    case "error":
      return "border-red-800/70 bg-red-950/70 text-red-300";
    case "warn":
      return "border-amber-800/70 bg-amber-950/70 text-amber-300";
    case "debug":
      return "border-zinc-700 bg-zinc-900 text-zinc-400";
    default:
      return "border-sky-900/70 bg-sky-950/50 text-sky-300";
  }
}

export function LogsView() {
  const [mode, setMode] = useState<"files" | "winevent">("files");
  const [sources, setSources] = useState<LogSourceSummary[]>([]);
  const [approvedList, setApprovedList] = useState<ApprovedLogSource[]>([]);
  const [selectedPath, setSelectedPath] = useState<string>("");
  const [lines, setLines] = useState<LogLineItem[]>([]);
  const [offset, setOffset] = useState<number>(0);
  const [totalBytes, setTotalBytes] = useState<number>(0);

  const [liveTail, setLiveTail] = useState<boolean>(true);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [isSearchMode, setIsSearchMode] = useState<boolean>(false);

  const [newLogPath, setNewLogPath] = useState<string>("");
  const [newLogName, setNewLogName] = useState<string>("");
  const [bookmarks, setBookmarks] = useState<LogBookmark[]>([]);
  const [bookmarkLine, setBookmarkLine] = useState<LogLineItem | null>(null);
  const [bookmarkNote, setBookmarkNote] = useState<string>("");

  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(false);

  // Windows Event Log state
  const [eventChannel, setEventChannel] = useState<"Application" | "System">(
    "Application"
  );
  const [eventCount, setEventCount] = useState<number>(20);
  const [eventOutput, setEventOutput] = useState<string>("");
  const [eventLoading, setEventLoading] = useState<boolean>(false);

  const logBottomRef = useRef<HTMLDivElement | null>(null);
  const offsetRef = useRef<number>(0);
  const lineCountRef = useRef<number>(0);

  const loadSources = useCallback(async () => {
    try {
      const [list, approved] = await Promise.all([
        nexusIpc.listLogSources(),
        nexusIpc.listApprovedLogSources(),
      ]);
      setSources(list);
      setApprovedList(approved);
      setSelectedPath((prev) => {
        if (prev && list.some((s) => s.path === prev)) return prev;
        return list[0]?.path ?? "";
      });
    } catch (err) {
      setErrorMsg(`Gagal memuat sumber log: ${String(err)}`);
    }
  }, []);

  const loadBookmarks = useCallback(async (srcPath: string) => {
    if (!srcPath) {
      setBookmarks([]);
      return;
    }
    try {
      const list = await nexusIpc.listLogBookmarks(srcPath);
      setBookmarks(list);
    } catch {
      setBookmarks([]);
    }
  }, []);

  const loadTail = useCallback(
    async (path: string) => {
      if (!path) {
        setLines([]);
        setOffset(0);
        setTotalBytes(0);
        return;
      }
      setLoading(true);
      setErrorMsg(null);
      try {
        const res = await nexusIpc.tailLogFile(path, 250);
        setLines(res.lines);
        setOffset(res.endOffset);
        setTotalBytes(res.totalBytes);
        offsetRef.current = res.endOffset;
        lineCountRef.current = res.lines.length;
        setIsSearchMode(false);
        await loadBookmarks(path);
      } catch (err) {
        setErrorMsg(`Gagal membaca tail log: ${String(err)}`);
      } finally {
        setLoading(false);
      }
    },
    [loadBookmarks]
  );

  useEffect(() => {
    void loadSources();
  }, [loadSources]);

  useEffect(() => {
    if (selectedPath) {
      void loadTail(selectedPath);
    }
  }, [loadTail, selectedPath]);

  useEffect(() => {
    if (mode !== "files" || !selectedPath || !liveTail || isSearchMode) {
      return;
    }
    const timer = window.setInterval(async () => {
      try {
        const poll = await nexusIpc.pollLogFile(
          selectedPath,
          offsetRef.current,
          lineCountRef.current
        );
        setTotalBytes(poll.totalBytes);
        if (poll.newOffset < offsetRef.current) {
          await loadTail(selectedPath);
          return;
        }
        if (poll.lines.length > 0) {
          offsetRef.current = poll.newOffset;
          lineCountRef.current += poll.lines.length;
          setOffset(poll.newOffset);
          setLines((prev) => [...prev, ...poll.lines].slice(-800));
          logBottomRef.current?.scrollIntoView({ behavior: "smooth" });
        } else if (poll.newOffset !== offsetRef.current) {
          offsetRef.current = poll.newOffset;
          setOffset(poll.newOffset);
        }
      } catch {
        // File might be temporarily locked or rotated
      }
    }, 1500);
    return () => window.clearInterval(timer);
  }, [isSearchMode, liveTail, loadTail, mode, selectedPath]);

  const handleSearch = async () => {
    if (!selectedPath) return;
    if (!searchQuery.trim() && severityFilter === "all") {
      await loadTail(selectedPath);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const matches = await nexusIpc.searchLogFile(
        selectedPath,
        searchQuery.trim(),
        severityFilter === "all" ? null : severityFilter,
        400
      );
      setLines(matches);
      setIsSearchMode(true);
      setStatusMsg(`Ditemukan ${matches.length} baris yang cocok.`);
    } catch (err) {
      setErrorMsg(`Pencarian gagal: ${String(err)}`);
    } finally {
      setLoading(false);
    }
  };

  const handleApproveFile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newLogPath.trim()) return;
    setErrorMsg(null);
    try {
      const added = await nexusIpc.approveLogFile(
        newLogName.trim() || null,
        newLogPath.trim(),
        "file"
      );
      setNewLogPath("");
      setNewLogName("");
      setStatusMsg(`Sumber log disetujui: ${added.name}`);
      await loadSources();
      setSelectedPath(added.path);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleRemoveApproved = async (id: string) => {
    try {
      await nexusIpc.removeApprovedLogSource(id);
      await loadSources();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleCleanupLogs = async () => {
    setErrorMsg(null);
    try {
      const removed = await nexusIpc.cleanupNexusLogs(7);
      setStatusMsg(
        `Retensi selesai: ${removed} file transkrip/output NEXUS (>7 hari) dihapus.`
      );
      await loadSources();
    } catch (err) {
      setErrorMsg(`Cleanup gagal: ${String(err)}`);
    }
  };

  const visibleLines = useMemo(() => {
    return lines.filter((item) => {
      if (severityFilter !== "all" && item.severity !== severityFilter) {
        return false;
      }
      if (!isSearchMode && searchQuery.trim()) {
        return item.text
          .toLowerCase()
          .includes(searchQuery.trim().toLowerCase());
      }
      return true;
    });
  }, [isSearchMode, lines, searchQuery, severityFilter]);

  const handleExportFiltered = async () => {
    if (visibleLines.length === 0) return;
    try {
      const savedPath = await nexusIpc.exportFilteredLog(visibleLines);
      setStatusMsg(`Berhasil ekspor ${visibleLines.length} baris ke: ${savedPath}`);
    } catch (err) {
      setErrorMsg(`Ekspor gagal: ${String(err)}`);
    }
  };

  const handleSaveBookmark = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!bookmarkLine || !selectedPath) return;
    try {
      await nexusIpc.addLogBookmark(
        selectedPath,
        bookmarkLine.lineNumber,
        bookmarkLine.text.slice(0, 180),
        bookmarkNote.trim()
      );
      setBookmarkLine(null);
      setBookmarkNote("");
      await loadBookmarks(selectedPath);
    } catch (err) {
      setErrorMsg(`Gagal menyimpan bookmark: ${String(err)}`);
    }
  };

  const handleLoadWindowsEvents = async () => {
    setEventLoading(true);
    setErrorMsg(null);
    try {
      const txt = await nexusIpc.readWindowsEventLog(eventChannel, eventCount);
      setEventOutput(txt);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setEventLoading(false);
    }
  };

  return (
    <section className="flex min-h-0 flex-1 flex-col bg-zinc-950">
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-zinc-900/60 px-4 py-2.5">
        <div className="flex items-center gap-3">
          <ScrollText className="h-4 w-4 text-sky-400" />
          <div>
            <h1 className="text-sm font-semibold text-zinc-100">
              Logs Center — Live Tail, Filter & Event Viewer
            </h1>
            <p className="text-[11px] text-zinc-400">
              Membaca transkrip/task NEXUS, log workspace, sumber file disetujui & Event Log read-only (dengan redaksi rahasia otomatis).
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setMode("files")}
            className={`rounded-md px-3 py-1 text-xs font-medium ${
              mode === "files"
                ? "bg-sky-500 text-zinc-950"
                : "border border-zinc-700 bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
            }`}
          >
            Log File & Streaming
          </button>
          <button
            onClick={() => setMode("winevent")}
            className={`rounded-md px-3 py-1 text-xs font-medium ${
              mode === "winevent"
                ? "bg-sky-500 text-zinc-950"
                : "border border-zinc-700 bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
            }`}
          >
            Windows Event Log (Read-Only)
          </button>
        </div>
      </div>

      {statusMsg && (
        <div className="flex items-center justify-between border-b border-emerald-900/50 bg-emerald-950/30 px-4 py-1.5 text-xs text-emerald-300">
          <span>{statusMsg}</span>
          <button
            onClick={() => setStatusMsg(null)}
            className="text-emerald-400 hover:text-emerald-200"
          >
            Tutup
          </button>
        </div>
      )}

      {errorMsg && (
        <div className="flex items-center justify-between border-b border-red-900/50 bg-red-950/40 px-4 py-1.5 text-xs text-red-200">
          <span>{errorMsg}</span>
          <button
            onClick={() => setErrorMsg(null)}
            className="text-red-300 hover:text-red-100"
          >
            Tutup
          </button>
        </div>
      )}

      {mode === "files" ? (
        <div className="flex min-h-0 flex-1">
          {/* Left sidebar: Log Sources */}
          <aside className="flex w-80 shrink-0 flex-col border-r border-zinc-800 bg-zinc-900/30">
            <div className="flex items-center justify-between border-b border-zinc-800 px-3 py-2">
              <span className="text-xs font-semibold text-zinc-200">
                Sumber Log ({sources.length})
              </span>
              <div className="flex items-center gap-1">
                <button
                  onClick={() => void handleCleanupLogs()}
                  title="Hapus log internal NEXUS (>7 hari)"
                  className="rounded border border-zinc-700 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-300 hover:bg-zinc-800"
                >
                  Cleanup 7h
                </button>
                <button
                  onClick={() => void loadSources()}
                  className="rounded border border-zinc-700 bg-zinc-900 p-1 text-zinc-300 hover:bg-zinc-800"
                  title="Refresh daftar sumber"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            <form
              onSubmit={(e) => void handleApproveFile(e)}
              className="space-y-1.5 border-b border-zinc-800 p-2.5"
            >
              <div className="text-[11px] font-medium text-zinc-400">
                Setujui File Log Eksternal
              </div>
              <input
                value={newLogPath}
                onChange={(e) => setNewLogPath(e.target.value)}
                placeholder="Path lengkap file .log / .txt..."
                className="w-full rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100 outline-none focus:border-sky-500"
              />
              <div className="flex gap-1.5">
                <input
                  value={newLogName}
                  onChange={(e) => setNewLogName(e.target.value)}
                  placeholder="Label (opsional)"
                  className="min-w-0 flex-1 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100 outline-none focus:border-sky-500"
                />
                <button
                  type="submit"
                  className="flex items-center gap-1 rounded bg-sky-500 px-2.5 py-1 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
                >
                  <Plus className="h-3 w-3" />
                  Tambah
                </button>
              </div>
            </form>

            <div className="min-h-0 flex-1 space-y-1 overflow-y-auto p-2">
              {sources.length === 0 ? (
                <div className="p-3 text-center text-xs text-zinc-500">
                  Belum ada log lokal. Aktifkan rekaman transkrip terminal, jalankan Task Runner, atau tambahkan file log di atas.
                </div>
              ) : (
                sources.map((src) => {
                  const active = src.path === selectedPath;
                  const approvedEntry = approvedList.find(
                    (a) => a.path === src.path || a.id === src.id
                  );
                  return (
                    <div
                      key={`${src.id}-${src.path}`}
                      onClick={() => setSelectedPath(src.path)}
                      className={`group cursor-pointer rounded-md border p-2 transition ${
                        active
                          ? "border-sky-500/60 bg-zinc-800/90"
                          : "border-zinc-800/70 bg-zinc-900/40 hover:bg-zinc-800/40"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="truncate text-xs font-medium text-zinc-200">
                          {src.name}
                        </span>
                        {approvedEntry && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleRemoveApproved(approvedEntry.id);
                            }}
                            title="Hapus persetujuan file"
                            className="text-zinc-500 hover:text-red-400"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                      <div className="mt-0.5 truncate font-mono text-[10px] text-zinc-500">
                        {src.path}
                      </div>
                      <div className="mt-1 flex items-center justify-between text-[10px] text-zinc-400">
                        <span>{formatBytes(src.sizeBytes)}</span>
                        <span>{src.kind}</span>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </aside>

          {/* Right pane: Log Stream & Bookmarks */}
          <div className="flex min-w-0 flex-1 flex-col">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 bg-zinc-900/40 px-3 py-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  onClick={() => setLiveTail((v) => !v)}
                  disabled={!selectedPath}
                  className={`flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium disabled:opacity-40 ${
                    liveTail && !isSearchMode
                      ? "bg-emerald-500/20 text-emerald-300 border border-emerald-700/60"
                      : "border border-zinc-700 bg-zinc-900 text-zinc-300"
                  }`}
                >
                  {liveTail && !isSearchMode ? (
                    <>
                      <Pause className="h-3.5 w-3.5" />
                      Live Tail Aktif
                    </>
                  ) : (
                    <>
                      <Play className="h-3.5 w-3.5" />
                      Live Tail Jeda
                    </>
                  )}
                </button>

                {(["all", "error", "warn", "info", "debug"] as SeverityFilter[]).map(
                  (sev) => (
                    <button
                      key={sev}
                      onClick={() => setSeverityFilter(sev)}
                      className={`rounded px-2 py-1 text-[11px] uppercase ${
                        severityFilter === sev
                          ? "bg-sky-500 font-semibold text-zinc-950"
                          : "border border-zinc-700 bg-zinc-900 text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      {sev === "all" ? "Semua" : sev}
                    </button>
                  )
                )}
              </div>

              <div className="flex items-center gap-1.5">
                <input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      void handleSearch();
                    }
                  }}
                  placeholder="Cari teks / filter stream..."
                  className="w-52 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100 outline-none focus:border-sky-500"
                />
                <button
                  onClick={() => void handleSearch()}
                  disabled={!selectedPath || loading}
                  className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
                >
                  <Search className="h-3.5 w-3.5" />
                  Cari Stream
                </button>
                {isSearchMode && (
                  <button
                    onClick={() => {
                      setSearchQuery("");
                      void loadTail(selectedPath);
                    }}
                    className="rounded border border-zinc-700 bg-zinc-900 px-2 py-1 text-xs text-zinc-300 hover:bg-zinc-800"
                  >
                    Reset Tail
                  </button>
                )}
                <button
                  onClick={() => void handleExportFiltered()}
                  disabled={visibleLines.length === 0}
                  className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
                  title="Ekspor baris yang tampil ke %LOCALAPPDATA%\NEXUS\exports"
                >
                  <Download className="h-3.5 w-3.5" />
                  Ekspor
                </button>
              </div>
            </div>

            {selectedPath && (
              <div className="flex items-center justify-between border-b border-zinc-800/80 bg-zinc-950 px-3 py-1 font-mono text-[11px] text-zinc-400">
                <span className="truncate">{selectedPath}</span>
                <span className="shrink-0">
                  {visibleLines.length} baris ditampilkan · Offset {offset} /{" "}
                  {formatBytes(totalBytes)}
                </span>
              </div>
            )}

            <div className="min-h-0 flex-1 overflow-y-auto p-3 font-mono text-xs">
              {loading ? (
                <div className="py-8 text-center text-zinc-400">Memuat log...</div>
              ) : visibleLines.length === 0 ? (
                <div className="py-8 text-center text-zinc-500">
                  Tidak ada baris log yang cocok atau pilih file log dari panel kiri.
                </div>
              ) : (
                <div className="space-y-0.5">
                  {visibleLines.map((item, idx) => (
                    <div
                      key={`${item.lineNumber}-${idx}`}
                      className="group flex items-start gap-2 rounded px-1.5 py-0.5 hover:bg-zinc-900/80"
                    >
                      <span className="w-10 shrink-0 select-none text-right text-[10px] text-zinc-600">
                        L{item.lineNumber}
                      </span>
                      <span
                        className={`shrink-0 rounded border px-1.5 py-0 text-[10px] uppercase ${severityBadgeClass(
                          item.severity
                        )}`}
                      >
                        {item.severity}
                      </span>
                      <span className="min-w-0 flex-1 select-text whitespace-pre-wrap break-all text-zinc-200">
                        {item.text}
                      </span>
                      <button
                        onClick={() => setBookmarkLine(item)}
                        title="Bookmark baris ini"
                        className="shrink-0 opacity-0 transition group-hover:opacity-100 text-zinc-400 hover:text-amber-300"
                      >
                        <Bookmark className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                  <div ref={logBottomRef} />
                </div>
              )}
            </div>

            {bookmarkLine && (
              <form
                onSubmit={(e) => void handleSaveBookmark(e)}
                className="flex flex-wrap items-center gap-2 border-t border-amber-800/50 bg-amber-950/20 px-3 py-2 text-xs"
              >
                <span className="text-amber-300">
                  Bookmark Baris L{bookmarkLine.lineNumber}:
                </span>
                <input
                  autoFocus
                  value={bookmarkNote}
                  onChange={(e) => setBookmarkNote(e.target.value)}
                  placeholder="Catatan investigasi..."
                  className="min-w-0 flex-1 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100 outline-none"
                />
                <button
                  type="submit"
                  className="rounded bg-amber-500 px-2.5 py-1 text-xs font-semibold text-zinc-950 hover:bg-amber-400"
                >
                  Simpan Bookmark
                </button>
                <button
                  type="button"
                  onClick={() => setBookmarkLine(null)}
                  className="rounded border border-zinc-700 px-2 py-1 text-zinc-300"
                >
                  Batal
                </button>
              </form>
            )}

            {bookmarks.length > 0 && (
              <div className="max-h-36 overflow-y-auto border-t border-zinc-800 bg-zinc-900/40 px-3 py-2">
                <div className="mb-1 text-[11px] font-semibold text-zinc-300">
                  Bookmark File Ini ({bookmarks.length})
                </div>
                <div className="space-y-1">
                  {bookmarks.map((bm) => (
                    <div
                      key={bm.id}
                      className="flex items-center justify-between gap-2 rounded border border-zinc-800 bg-zinc-950/70 px-2 py-1 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <span className="font-mono text-amber-300">
                          L{bm.lineNumber}
                        </span>{" "}
                        {bm.note && (
                          <span className="font-medium text-zinc-200">
                            [{bm.note}]{" "}
                          </span>
                        )}
                        <span className="truncate font-mono text-zinc-400">
                          {bm.linePreview}
                        </span>
                      </div>
                      <button
                        onClick={() =>
                          void nexusIpc
                            .deleteLogBookmark(bm.id)
                            .then(() => loadBookmarks(selectedPath))
                        }
                        className="text-zinc-500 hover:text-red-400"
                        title="Hapus bookmark"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      ) : (
        /* Windows Event Log Read-Only Viewer */
        <div className="flex min-h-0 flex-1 flex-col p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-zinc-800 bg-zinc-900/50 p-3">
            <div className="flex items-center gap-2 text-xs text-zinc-300">
              <ShieldAlert className="h-4 w-4 text-sky-400" />
              <span>
                Mode Read-Only Non-Admin: hanya channel{" "}
                <strong className="text-zinc-100">Application</strong> dan{" "}
                <strong className="text-zinc-100">System</strong> via{" "}
                <code>wevtutil.exe qe</code> (tidak dijalankan otomatis sebelum diklik).
              </span>
            </div>

            <div className="flex items-center gap-2">
              <select
                value={eventChannel}
                onChange={(e) =>
                  setEventChannel(e.target.value as "Application" | "System")
                }
                className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200"
              >
                <option value="Application">Application</option>
                <option value="System">System</option>
              </select>
              <select
                value={eventCount}
                onChange={(e) => setEventCount(Number(e.target.value))}
                className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200"
              >
                <option value={15}>15 Event Terbaru</option>
                <option value={25}>25 Event Terbaru</option>
                <option value={50}>50 Event Terbaru</option>
              </select>
              <button
                onClick={() => void handleLoadWindowsEvents()}
                disabled={eventLoading}
                className="flex items-center gap-1.5 rounded bg-sky-500 px-3 py-1 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-50"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${eventLoading ? "animate-spin" : ""}`}
                />
                Muat Event Log
              </button>
            </div>
          </div>

          <pre className="min-h-0 flex-1 select-text overflow-auto rounded-lg border border-zinc-800 bg-zinc-900/40 p-3 font-mono text-xs text-zinc-200 whitespace-pre-wrap">
            {eventOutput ||
              "Klik 'Muat Event Log' untuk mengambil event Windows terbaru pada channel yang dipilih."}
          </pre>
        </div>
      )}
    </section>
  );
}
