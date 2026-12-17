import { useCallback, useEffect, useMemo, useState } from "react";
import { Play, RefreshCw, Square, Terminal } from "lucide-react";
import { nexusIpc, TaskRecord } from "../lib/ipc";
import { useNexusStore } from "../stores/useNexusStore";

function tokenizeArgs(raw: string): string[] {
  const args: string[] = [];
  let cur = "";
  let inQuotes: '"' | "'" | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if ((ch === '"' || ch === "'") && inQuotes === null) {
      inQuotes = ch;
    } else if (ch === inQuotes) {
      inQuotes = null;
    } else if (/\s/.test(ch) && inQuotes === null) {
      if (cur.length > 0) {
        args.push(cur);
        cur = "";
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) args.push(cur);
  return args;
}

export function TasksView() {
  const { activeWorkspaceId, workspaces, setStartupError } = useNexusStore();
  const activeWs = workspaces.find((w) => w.id === activeWorkspaceId) ?? null;

  const [executable, setExecutable] = useState("powershell.exe");
  const [argsInput, setArgsInput] = useState("-NoProfile -Command \"Get-Date\"");
  const [cwdInput, setCwdInput] = useState("");

  const [tasks, setTasks] = useState<TaskRecord[]>([]);
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [liveOutputs, setLiveOutputs] = useState<Record<string, string[]>>({});
  const [loadedLogText, setLoadedLogText] = useState("");

  useEffect(() => {
    if (activeWs && !cwdInput) {
      setCwdInput(activeWs.rootPath);
    }
  }, [activeWs, cwdInput]);

  const parsedArgs = useMemo(() => tokenizeArgs(argsInput), [argsInput]);

  const refreshTasks = useCallback(async () => {
    try {
      const list = await nexusIpc.listTasks(activeWorkspaceId);
      setTasks(list);
      if (!selectedTaskId && list.length > 0) {
        setSelectedTaskId(list[0].id);
      }
    } catch (err) {
      setStartupError(`Gagal memuat daftar task: ${String(err)}`);
    }
  }, [activeWorkspaceId, selectedTaskId, setStartupError]);

  useEffect(() => {
    void refreshTasks();
  }, [refreshTasks]);

  useEffect(() => {
    let unlistenOut: (() => void) | undefined;
    let unlistenStatus: (() => void) | undefined;

    void nexusIpc
      .onTaskOutput((ev) => {
        setLiveOutputs((prev) => {
          const existing = prev[ev.taskId] ?? [];
          const next = [...existing, `[${ev.stream}] ${ev.line}`];
          if (next.length > 500) next.splice(0, next.length - 500);
          return { ...prev, [ev.taskId]: next };
        });
      })
      .then((fn) => {
        unlistenOut = fn;
      });

    void nexusIpc
      .onTaskStatus(() => {
        void refreshTasks();
      })
      .then((fn) => {
        unlistenStatus = fn;
      });

    return () => {
      unlistenOut?.();
      unlistenStatus?.();
    };
  }, [refreshTasks]);

  useEffect(() => {
    if (!selectedTaskId) {
      setLoadedLogText("");
      return;
    }
    const task = tasks.find((t) => t.id === selectedTaskId);
    if (!task || task.state === "running") {
      setLoadedLogText("");
      return;
    }
    void nexusIpc
      .readTaskOutput(selectedTaskId)
      .then((txt) => setLoadedLogText(txt))
      .catch(() => setLoadedLogText(""));
  }, [selectedTaskId, tasks]);

  const handleStartTask = async () => {
    if (!executable.trim()) return;
    try {
      const task = await nexusIpc.startTask({
        workspaceId: activeWorkspaceId,
        executable: executable.trim(),
        args: parsedArgs,
        cwd: cwdInput.trim() || null,
      });
      setSelectedTaskId(task.id);
      setLiveOutputs((prev) => ({ ...prev, [task.id]: [] }));
      await refreshTasks();
    } catch (err) {
      setStartupError(`Gagal menjalankan task: ${String(err)}`);
    }
  };

  const handleCancelTask = async (taskId: string) => {
    if (
      !window.confirm(
        "Hentikan paksa task ini beserta seluruh proses anaknya (Windows Job Object)?"
      )
    ) {
      return;
    }
    try {
      await nexusIpc.cancelTask(taskId);
      await refreshTasks();
    } catch (err) {
      setStartupError(String(err));
    }
  };

  const selectedTask = tasks.find((t) => t.id === selectedTaskId) ?? null;
  const displayOutput = selectedTask
    ? selectedTask.state === "running" || (liveOutputs[selectedTask.id]?.length ?? 0) > 0
      ? (liveOutputs[selectedTask.id] ?? []).join("\n")
      : loadedLogText
    : "";

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {/* Task Runner Form */}
      <div className="border-b border-zinc-800 bg-zinc-900/50 px-6 py-4">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h1 className="text-lg font-semibold text-zinc-100">
              Task Runner Terstruktur (Windows Job Object)
            </h1>
            <p className="text-xs text-zinc-400">
              Menjalankan executable + array argumen tanpa shell concatenation; aman dihentikan bersih.
            </p>
          </div>
          <button
            onClick={() => void refreshTasks()}
            className="flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>

        <div className="grid grid-cols-1 gap-2 md:grid-cols-12">
          <input
            value={executable}
            onChange={(e) => setExecutable(e.target.value)}
            placeholder="Executable (mis: git, ping, python)"
            className="rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none md:col-span-3"
          />
          <input
            value={argsInput}
            onChange={(e) => setArgsInput(e.target.value)}
            placeholder="Argumen (mis: -n 4 8.8.8.8)"
            className="rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100 outline-none md:col-span-4"
          />
          <input
            value={cwdInput}
            onChange={(e) => setCwdInput(e.target.value)}
            placeholder="Working directory (opsional)"
            className="rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none md:col-span-3"
          />
          <button
            onClick={() => void handleStartTask()}
            className="flex items-center justify-center gap-1.5 rounded-md bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 md:col-span-2"
          >
            <Play className="h-3.5 w-3.5" />
            Jalankan Task
          </button>
        </div>

        <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-zinc-400">
          <span>Argumen terurai ({parsedArgs.length}):</span>
          {parsedArgs.map((a, idx) => (
            <span
              key={idx}
              className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5 font-mono text-zinc-300"
            >
              {a}
            </span>
          ))}
        </div>
      </div>

      {/* Task List & Output Stream */}
      <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-hidden p-4 lg:flex-row">
        <div className="min-h-0 w-full space-y-2 overflow-y-auto lg:w-96">
          {tasks.length === 0 ? (
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-6 text-center text-xs text-zinc-400">
              Belum ada task yang dijalankan pada workspace ini.
            </div>
          ) : (
            tasks.map((t) => (
              <div
                key={t.id}
                onClick={() => setSelectedTaskId(t.id)}
                className={`cursor-pointer rounded-lg border p-3 ${
                  selectedTaskId === t.id
                    ? "border-sky-500/50 bg-zinc-900"
                    : "border-zinc-800 bg-zinc-900/60 hover:bg-zinc-900"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-xs font-semibold text-zinc-100">
                    {t.executable} {t.args.join(" ")}
                  </span>
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium ${
                      t.state === "running"
                        ? "bg-sky-950/70 text-sky-400"
                        : t.state === "succeeded"
                        ? "bg-emerald-950/70 text-emerald-400"
                        : t.state === "cancelled"
                        ? "bg-amber-950/70 text-amber-400"
                        : "bg-red-950/70 text-red-400"
                    }`}
                  >
                    {t.state}
                  </span>
                </div>
                <div className="mt-1 flex items-center justify-between text-[11px] text-zinc-400">
                  <span>
                    PID: {t.pid ?? "-"} | Exit: {t.exitCode ?? "-"}
                  </span>
                  {t.state === "running" && (
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleCancelTask(t.id);
                      }}
                      className="flex items-center gap-1 rounded bg-red-950 px-2 py-0.5 text-[11px] text-red-300 hover:bg-red-900"
                    >
                      <Square className="h-3 w-3" />
                      Hentikan
                    </button>
                  )}
                </div>
              </div>
            ))
          )}
        </div>

        <div className="flex min-h-0 flex-1 flex-col rounded-lg border border-zinc-800 bg-zinc-950">
          <div className="flex items-center justify-between border-b border-zinc-800 px-3 py-2 text-xs text-zinc-400">
            <span className="flex items-center gap-1.5">
              <Terminal className="h-3.5 w-3.5 text-sky-400" />
              Output Task (Tersensor Rahasia Otomatis)
            </span>
            {selectedTask && (
              <span className="truncate font-mono text-[11px]">
                {selectedTask.cwd}
              </span>
            )}
          </div>
          <pre className="min-h-0 flex-1 overflow-auto p-3 font-mono text-xs text-zinc-200 whitespace-pre-wrap">
            {displayOutput ||
              (selectedTask
                ? "(Tidak ada output teks yang dihasilkan)"
                : "Pilih task di sebelah kiri untuk melihat output.")}
          </pre>
        </div>
      </div>
    </div>
  );
}
