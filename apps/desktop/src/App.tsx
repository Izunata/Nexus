import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Code2,
  Command,
  Eraser,
  FileText,
  FolderGit2,
  History,
  LayoutDashboard,
  ListChecks,
  Network,
  Plus,
  Puzzle,
  RefreshCw,
  ScrollText,
  Search,
  Settings2,
  ShieldCheck,
  SquareTerminal,
  X,
  ZapOff,
} from "lucide-react";
import { nexusIpc, ShellProfile, SystemDiagnosticsView } from "./lib/ipc";
import { useNexusStore } from "./stores/useNexusStore";
import { TerminalPane } from "./components/TerminalPane";
import { CommandPalette } from "./components/CommandPalette";
import { HistoryView } from "./components/HistoryView";
import { TasksView } from "./components/TasksView";
import { WorkspacesView } from "./components/WorkspacesView";
import { DeveloperView } from "./components/DeveloperView";
import { LogsView } from "./components/LogsView";
import { NetworkView } from "./components/NetworkView";
import { SecurityView } from "./components/SecurityView";
import { ExtensionsView } from "./components/ExtensionsView";
import { AiAssistantView } from "./components/AiAssistantView";

type PaneActions = {
  writeOutput: (data: string) => void;
  clear: () => void;
  findNext: (query: string) => void;
  focus: () => void;
};

export function App() {
  const {
    activeView,
    environment,
    profiles,
    workspaces,
    activeWorkspaceId,
    snippets,
    storeStats,
    tabs,
    activeTabId,
    startupError,
    setActiveView,
    setEnvironment,
    setProfiles,
    setCommands,
    setWorkspaces,
    setActiveWorkspaceId,
    setSnippets,
    setStoreStats,
    setPaletteOpen,
    setStartupError,
    addTab,
    updateTabInfo,
    markTabExited,
    removeTab,
    setActiveTab,
  } = useNexusStore();

  const [selectedProfileId, setSelectedProfileId] = useState("powershell");
  const [customCwd, setCustomCwd] = useState("");
  const [searchText, setSearchText] = useState("");
  const [showSearch, setShowSearch] = useState(false);
  const [sysDiag, setSysDiag] = useState<SystemDiagnosticsView | null>(null);
  const [diagNote, setDiagNote] = useState<string | null>(null);

  const paneActionsRef = useRef<Map<string, PaneActions>>(new Map());
  const pendingOutputRef = useRef<Map<string, string[]>>(new Map());
  const didAutoLaunchRef = useRef(false);

  const registerPaneActions = useCallback(
    (sessionId: string, actions: PaneActions) => {
      paneActionsRef.current.set(sessionId, actions);
      const buffered = pendingOutputRef.current.get(sessionId);
      if (buffered && buffered.length > 0) {
        for (const chunk of buffered) {
          actions.writeOutput(chunk);
        }
        pendingOutputRef.current.delete(sessionId);
      }
    },
    []
  );

  const unregisterPaneActions = useCallback((sessionId: string) => {
    paneActionsRef.current.delete(sessionId);
  }, []);

  const refreshMetadata = useCallback(async () => {
    try {
      const [env, profs, cmds, wsList, activeWs, snips, stats, diag] =
        await Promise.all([
          nexusIpc.getEnvironmentInfo(),
          nexusIpc.listShellProfiles(),
          nexusIpc.listNexusCommands(),
          nexusIpc.listWorkspaces(),
          nexusIpc.getActiveWorkspaceId(),
          nexusIpc.listSnippets(),
          nexusIpc.getStoreStats(),
          nexusIpc.runSystemDiagnostics(),
        ]);

      setEnvironment(env);
      setProfiles(profs);
      setCommands(cmds);
      setWorkspaces(wsList);
      setSnippets(snips);
      setStoreStats(stats);
      setSysDiag(diag);

      const resolvedWsId =
        activeWs && wsList.some((w) => w.id === activeWs)
          ? activeWs
          : wsList[0]?.id ?? null;
      setActiveWorkspaceId(resolvedWsId);
      setStartupError(null);

      const recommended =
        profs.find((p) => p.recommended && p.availability === "available") ??
        profs.find((p) => p.availability === "available");
      if (recommended) {
        setSelectedProfileId(recommended.id);
      }
      return { profs, wsList, resolvedWsId };
    } catch (err) {
      setStartupError(String(err));
      return {
        profs: [] as ShellProfile[],
        wsList: [],
        resolvedWsId: null as string | null,
      };
    }
  }, [
    setActiveWorkspaceId,
    setCommands,
    setEnvironment,
    setProfiles,
    setSnippets,
    setStartupError,
    setStoreStats,
    setWorkspaces,
  ]);

  const launchTerminalTab = useCallback(
    async (
      profileId: string,
      overrideCwd?: string | null,
      overrideWsId?: string | null
    ) => {
      try {
        const wsId =
          overrideWsId !== undefined ? overrideWsId : activeWorkspaceId;
        const activeWs = workspaces.find((w) => w.id === wsId) ?? null;
        const cwd =
          overrideCwd !== undefined
            ? overrideCwd
            : customCwd.trim()
            ? customCwd.trim()
            : activeWs?.rootPath ?? null;

        const session = await nexusIpc.createTerminalSession(
          profileId,
          cwd,
          wsId,
          100,
          28,
          false,
          true
        );
        addTab(session);
        setStartupError(null);
        return session;
      } catch (err) {
        setStartupError(`Gagal membuka terminal: ${String(err)}`);
        return null;
      }
    },
    [activeWorkspaceId, addTab, customCwd, setStartupError, workspaces]
  );

  const handleCloseTab = useCallback(
    async (sessionId: string) => {
      const tab = tabs.find((t) => t.sessionId === sessionId);
      if (tab && tab.status === "running") {
        try {
          await nexusIpc.closeTerminalSession(sessionId);
        } catch {
          // Session may have just exited
        }
      }
      pendingOutputRef.current.delete(sessionId);
      removeTab(sessionId);
    },
    [removeTab, tabs]
  );

  const handleToggleTranscript = async (
    sessionId: string,
    currentlyEnabled: boolean
  ) => {
    try {
      const updated = await nexusIpc.toggleSessionTranscript(
        sessionId,
        !currentlyEnabled
      );
      updateTabInfo(updated);
    } catch (err) {
      setStartupError(`Gagal mengubah rekaman transkrip: ${String(err)}`);
    }
  };

  const sendCommandToActiveTerminal = useCallback(
    async (text: string, cwdForNewTab?: string) => {
      const runningActive = tabs.find(
        (t) => t.sessionId === activeTabId && t.status === "running"
      );
      if (runningActive) {
        setActiveView("terminal");
        await nexusIpc.writeTerminalInput(runningActive.sessionId, text);
        paneActionsRef.current.get(runningActive.sessionId)?.focus();
      } else {
        const created = await launchTerminalTab(
          selectedProfileId,
          cwdForNewTab ?? null
        );
        if (created) {
          setTimeout(() => {
            void nexusIpc.writeTerminalInput(created.sessionId, text);
          }, 400);
        }
      }
    },
    [activeTabId, launchTerminalTab, selectedProfileId, setActiveView, tabs]
  );

  const handleRunNexusAction = useCallback(
    (commandId: string) => {
      if (commandId === "terminal.new") {
        void launchTerminalTab(selectedProfileId);
      } else if (commandId === "terminal.interrupt" && activeTabId) {
        void nexusIpc.sendTerminalInterrupt(activeTabId);
      } else if (commandId === "terminal.clear" && activeTabId) {
        paneActionsRef.current.get(activeTabId)?.clear();
      } else if (commandId === "profiles.refresh") {
        void refreshMetadata();
      } else if (commandId === "history.open") {
        setActiveView("history");
      } else if (commandId === "tasks.open") {
        setActiveView("tasks");
      } else if (commandId === "workspaces.open") {
        setActiveView("workspaces");
      } else if (commandId === "dev.open") {
        setActiveView("dev");
      } else if (commandId === "logs.open") {
        setActiveView("logs");
      } else if (commandId === "network.open") {
        setActiveView("network");
      } else if (commandId === "security.open") {
        setActiveView("security");
      } else if (commandId === "extensions.open") {
        setActiveView("extensions");
      } else if (commandId === "ai.open") {
        setActiveView("ai");
      } else if (commandId === "help.show") {
        setActiveView("dashboard");
      }
    },
    [activeTabId, launchTerminalTab, refreshMetadata, selectedProfileId, setActiveView]
  );

  useEffect(() => {
    let unlistenOut: (() => void) | undefined;
    let unlistenExit: (() => void) | undefined;
    let unlistenHistory: (() => void) | undefined;
    let mounted = true;

    async function boot() {
      unlistenOut = await nexusIpc.onTerminalOutput((ev) => {
        const actions = paneActionsRef.current.get(ev.sessionId);
        if (actions) {
          actions.writeOutput(ev.data);
        } else {
          const list = pendingOutputRef.current.get(ev.sessionId) ?? [];
          list.push(ev.data);
          pendingOutputRef.current.set(ev.sessionId, list);
        }
      });

      unlistenExit = await nexusIpc.onTerminalExit((ev) => {
        markTabExited(ev.sessionId, ev.exitCode, ev.reason);
        const actions = paneActionsRef.current.get(ev.sessionId);
        if (actions) {
          actions.writeOutput(
            `\r\n\x1b[90m[NEXUS: ${ev.reason} (exit code: ${
              ev.exitCode ?? "-"
            })]\x1b[0m\r\n`
          );
        }
      });

      unlistenHistory = await nexusIpc.onHistoryUpdated(() => {
        void nexusIpc.getStoreStats().then(setStoreStats).catch(() => {});
      });

      const { profs, wsList, resolvedWsId } = await refreshMetadata();
      if (!mounted) return;
      const defaultProf =
        profs.find((p) => p.recommended && p.availability === "available") ??
        profs.find((p) => p.availability === "available");
      if (defaultProf && !didAutoLaunchRef.current) {
        didAutoLaunchRef.current = true;
        const activeWs = wsList.find((w) => w.id === resolvedWsId) ?? null;
        void launchTerminalTab(
          defaultProf.id,
          activeWs?.rootPath ?? null,
          resolvedWsId
        );
      }
    }

    void boot();

    return () => {
      mounted = false;
      unlistenOut?.();
      unlistenExit?.();
      unlistenHistory?.();
    };
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "p") {
        e.preventDefault();
        setPaletteOpen(true);
      } else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "t") {
        e.preventDefault();
        void launchTerminalTab(selectedProfileId);
      } else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "f") {
        e.preventDefault();
        setShowSearch((prev) => !prev);
      } else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "l") {
        e.preventDefault();
        setActiveView("logs");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [launchTerminalTab, selectedProfileId, setActiveView, setPaletteOpen]);

  const activeTab = tabs.find((t) => t.sessionId === activeTabId) ?? null;

  return (
    <div className="flex h-screen w-screen bg-zinc-950 text-zinc-100">
      {/* Sidebar */}
      <aside className="flex w-60 shrink-0 flex-col border-r border-zinc-800 bg-zinc-900/70">
        <div className="border-b border-zinc-800 px-4 py-3.5">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-sky-400" />
            <span className="text-base font-semibold tracking-wide text-zinc-100">
              NEXUS
            </span>
            <span className="rounded border border-zinc-700 bg-zinc-950 px-1.5 py-0.5 text-[10px] text-zinc-400">
              M3
            </span>
          </div>
          <p className="mt-1 text-[11px] text-zinc-400">
            ConPTY · SQLite · Monaco · Git
          </p>
        </div>

        {/* Active Workspace Switcher */}
        <div className="border-b border-zinc-800 px-3 py-2.5">
          <div className="mb-1 text-[10px] font-medium uppercase tracking-wider text-zinc-500">
            Workspace Aktif
          </div>
          <select
            value={activeWorkspaceId ?? ""}
            onChange={(e) => {
              const id = e.target.value;
              setActiveWorkspaceId(id);
              void nexusIpc.setActiveWorkspaceId(id);
            }}
            className="w-full rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-200 outline-none"
          >
            {workspaces.map((w) => (
              <option key={w.id} value={w.id}>
                {w.name}
              </option>
            ))}
          </select>
        </div>

        <nav className="flex-1 space-y-1 p-2">
          <button
            onClick={() => setActiveView("terminal")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "terminal"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <SquareTerminal className="h-4 w-4" />
            <span>Terminal ({tabs.length})</span>
          </button>

          <button
            onClick={() => setActiveView("dev")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "dev"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <Code2 className="h-4 w-4" />
            <span>Editor, Git & SSH</span>
          </button>

          <button
            onClick={() => setActiveView("history")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "history"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <History className="h-4 w-4" />
            <span>Riwayat & Checkpoints</span>
          </button>

          <button
            onClick={() => setActiveView("tasks")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "tasks"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <ListChecks className="h-4 w-4" />
            <span>Task Runner</span>
          </button>

          <button
            onClick={() => setActiveView("workspaces")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "workspaces"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <FolderGit2 className="h-4 w-4" />
            <span>Workspace & Snippets</span>
          </button>

          <button
            onClick={() => setActiveView("logs")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "logs"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <ScrollText className="h-4 w-4" />
            <span>Logs Center</span>
          </button>

          <button
            onClick={() => setActiveView("network")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "network"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <Network className="h-4 w-4" />
            <span>Network & TShark</span>
          </button>

          <button
            onClick={() => setActiveView("security")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "security"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <ShieldCheck className="h-4 w-4" />
            <span>Security Lab</span>
          </button>

          <button
            onClick={() => setActiveView("extensions")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "extensions"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <Puzzle className="h-4 w-4" />
            <span>Ekstensi</span>
          </button>

          <button
            onClick={() => setActiveView("ai")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "ai"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <Bot className="h-4 w-4" />
            <span>AI Assistant</span>
          </button>

          <button
            onClick={() => setActiveView("dashboard")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "dashboard"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <LayoutDashboard className="h-4 w-4" />
            <span>Ringkasan & Status</span>
          </button>

          <button
            onClick={() => setActiveView("profiles")}
            className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium ${
              activeView === "profiles"
                ? "bg-zinc-800 text-sky-400"
                : "text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-200"
            }`}
          >
            <Settings2 className="h-4 w-4" />
            <span>Profil Shell</span>
          </button>
        </nav>

        <div className="border-t border-zinc-800 p-3">
          <button
            onClick={() => setPaletteOpen(true)}
            className="flex w-full items-center justify-between rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-300 hover:border-zinc-600"
          >
            <span className="flex items-center gap-1.5">
              <Command className="h-3.5 w-3.5 text-sky-400" />
              Command Palette
            </span>
            <kbd className="text-[10px] text-zinc-500">Ctrl+Shift+P</kbd>
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex min-w-0 flex-1 flex-col">
        {startupError && (
          <div className="flex items-center justify-between border-b border-red-900/60 bg-red-950/50 px-4 py-2 text-xs text-red-200">
            <span className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0 text-red-400" />
              {startupError}
            </span>
            <button
              onClick={() => setStartupError(null)}
              className="rounded p-0.5 hover:bg-red-900/50"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* Terminal View */}
        <section
          className="flex min-h-0 flex-1 flex-col"
          style={{ display: activeView === "terminal" ? "flex" : "none" }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 bg-zinc-900/50 px-3 py-1.5">
            <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
              {tabs.map((tab) => {
                const isActive = tab.sessionId === activeTabId;
                return (
                  <div
                    key={tab.sessionId}
                    onClick={() => setActiveTab(tab.sessionId)}
                    className={`flex cursor-pointer items-center gap-2 rounded-md border px-2.5 py-1 text-xs ${
                      isActive
                        ? "border-sky-500/40 bg-zinc-800 text-zinc-100"
                        : "border-transparent bg-zinc-900 text-zinc-400 hover:bg-zinc-800/50"
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        tab.status === "running"
                          ? "bg-emerald-400"
                          : "bg-zinc-500"
                      }`}
                    />
                    <span className="max-w-36 truncate font-medium">
                      {tab.profileName}
                    </span>
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleCloseTab(tab.sessionId);
                      }}
                      className="rounded p-0.5 text-zinc-500 hover:bg-zinc-700 hover:text-zinc-200"
                      title="Tutup sesi"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </div>
                );
              })}
            </div>

            <div className="flex items-center gap-1.5">
              {snippets.length > 0 && activeTab?.status === "running" && (
                <select
                  defaultValue=""
                  onChange={(e) => {
                    if (e.target.value) {
                      void sendCommandToActiveTerminal(e.target.value);
                      e.target.value = "";
                    }
                  }}
                  className="max-w-32 rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-300 outline-none"
                >
                  <option value="">Snippet...</option>
                  {snippets.map((s) => (
                    <option key={s.id} value={s.commandTemplate}>
                      {s.name}
                    </option>
                  ))}
                </select>
              )}

              <select
                value={selectedProfileId}
                onChange={(e) => setSelectedProfileId(e.target.value)}
                className="rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-200 outline-none"
              >
                {profiles.map((p) => (
                  <option
                    key={p.id}
                    value={p.id}
                    disabled={p.availability !== "available"}
                  >
                    {p.name}
                    {p.availability !== "available" ? " (Tidak tersedia)" : ""}
                  </option>
                ))}
              </select>

              <button
                onClick={() => void launchTerminalTab(selectedProfileId)}
                className="flex items-center gap-1 rounded-md bg-sky-500 px-2.5 py-1 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
                title="Tab terminal baru (Ctrl+Shift+T)"
              >
                <Plus className="h-3.5 w-3.5" />
                Tab Baru
              </button>

              {activeTab && (
                <>
                  <button
                    onClick={() =>
                      void handleToggleTranscript(
                        activeTab.sessionId,
                        activeTab.transcriptEnabled
                      )
                    }
                    disabled={activeTab.status !== "running"}
                    className={`flex items-center gap-1 rounded-md border px-2 py-1 text-xs disabled:opacity-40 ${
                      activeTab.transcriptEnabled
                        ? "border-emerald-500/50 bg-emerald-950/50 text-emerald-300"
                        : "border-zinc-700 bg-zinc-950 text-zinc-400 hover:bg-zinc-800"
                    }`}
                    title="Aktifkan/matikan rekaman transkrip sesi (rahasia disensor)"
                  >
                    <FileText className="h-3.5 w-3.5" />
                    {activeTab.transcriptEnabled ? "Rekam: ON" : "Rekam: OFF"}
                  </button>

                  <button
                    onClick={() => setShowSearch((s) => !s)}
                    className="rounded-md border border-zinc-700 bg-zinc-950 p-1.5 text-zinc-300 hover:bg-zinc-800"
                    title="Cari di terminal (Ctrl+Shift+F)"
                  >
                    <Search className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() =>
                      paneActionsRef.current.get(activeTab.sessionId)?.clear()
                    }
                    className="rounded-md border border-zinc-700 bg-zinc-950 p-1.5 text-zinc-300 hover:bg-zinc-800"
                    title="Bersihkan layar"
                  >
                    <Eraser className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() =>
                      void nexusIpc.sendTerminalInterrupt(activeTab.sessionId)
                    }
                    disabled={activeTab.status !== "running"}
                    className="flex items-center gap-1 rounded-md border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-amber-300 hover:bg-zinc-800 disabled:opacity-40"
                    title="Kirim sinyal Ctrl+C"
                  >
                    <ZapOff className="h-3.5 w-3.5" />
                    Ctrl+C
                  </button>
                </>
              )}
            </div>
          </div>

          {showSearch && activeTab && (
            <div className="flex items-center gap-2 border-b border-zinc-800 bg-zinc-900 px-3 py-1.5">
              <Search className="h-3.5 w-3.5 text-zinc-400" />
              <input
                autoFocus
                value={searchText}
                onChange={(e) => setSearchText(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    paneActionsRef.current
                      .get(activeTab.sessionId)
                      ?.findNext(searchText);
                  }
                }}
                placeholder="Cari teks dalam output terminal lalu tekan Enter..."
                className="w-72 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100 outline-none"
              />
              <button
                onClick={() =>
                  paneActionsRef.current
                    .get(activeTab.sessionId)
                    ?.findNext(searchText)
                }
                className="rounded bg-zinc-800 px-2 py-1 text-xs text-zinc-200 hover:bg-zinc-700"
              >
                Cari
              </button>
              <button
                onClick={() => setShowSearch(false)}
                className="text-xs text-zinc-400 hover:text-zinc-200"
              >
                Tutup
              </button>
            </div>
          )}

          <div className="relative min-h-0 flex-1 bg-zinc-950">
            {tabs.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center gap-3 text-center">
                <SquareTerminal className="h-10 w-10 text-zinc-600" />
                <div className="text-sm text-zinc-300">
                  Belum ada sesi terminal yang terbuka.
                </div>
                <button
                  onClick={() => void launchTerminalTab(selectedProfileId)}
                  className="rounded-md bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
                >
                  Buka Terminal Baru
                </button>
              </div>
            ) : (
              tabs.map((tab) => (
                <TerminalPane
                  key={tab.sessionId}
                  sessionId={tab.sessionId}
                  active={tab.sessionId === activeTabId}
                  isExited={tab.status === "exited"}
                  onRegisterActions={registerPaneActions}
                  onUnregisterActions={unregisterPaneActions}
                />
              ))
            )}
          </div>

          {activeTab && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-zinc-800 bg-zinc-900/60 px-3 py-1 text-[11px] text-zinc-400">
              <span className="truncate">
                Shell: <strong className="text-zinc-200">{activeTab.profileName}</strong>{" "}
                | Folder awal: <span className="text-zinc-300">{activeTab.cwd}</span>
              </span>
              <span className="flex items-center gap-3">
                <span>
                  Pelacakan:{" "}
                  <strong className="text-zinc-300">
                    {activeTab.trackingMode === "powershell_integration"
                      ? "PowerShell Hook (Perintah Tercatat)"
                      : "Sesi & Transkrip Opsional (Tanpa Hook Per-Perintah)"}
                  </strong>
                </span>
                <strong
                  className={
                    activeTab.status === "running"
                      ? "text-emerald-400"
                      : "text-zinc-400"
                  }
                >
                  {activeTab.status === "running" ? "Aktif (ConPTY)" : "Selesai"}
                </strong>
              </span>
            </div>
          )}
        </section>

        {activeView === "dev" && (
          <DeveloperView
            onOpenSshTab={(session) => {
              addTab(session);
            }}
          />
        )}

        {activeView === "history" && (
          <HistoryView
            onReplayInTerminal={(cmd, cwd) => {
              void sendCommandToActiveTerminal(cmd + "\r", cwd);
            }}
          />
        )}

        {activeView === "tasks" && <TasksView />}

        {activeView === "workspaces" && (
          <WorkspacesView
            onRefreshAll={async () => {
              await refreshMetadata();
            }}
            onSendSnippetToTerminal={(tmpl) => {
              void sendCommandToActiveTerminal(tmpl);
            }}
          />
        )}

        {activeView === "logs" && <LogsView />}

        {activeView === "network" && <NetworkView />}

        {activeView === "security" && <SecurityView />}

        {activeView === "extensions" && <ExtensionsView />}

        {activeView === "ai" && (
          <AiAssistantView
            onStageCommandInTerminal={(cmd) => {
              void sendCommandToActiveTerminal(cmd);
            }}
          />
        )}

        {/* Dashboard View */}
        {activeView === "dashboard" && (
          <section className="flex-1 overflow-y-auto p-6">
            <div className="mb-5 flex items-center justify-between">
              <div>
                <h1 className="text-lg font-semibold text-zinc-100">
                  Ringkasan Sistem & Database Lokal
                </h1>
                <p className="text-xs text-zinc-400">
                  Milestone 1–2: Terminal ConPTY, SQLite History, Task Runner & Checkpoints.
                </p>
              </div>
              <button
                onClick={() => void refreshMetadata()}
                className="flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Pindai Ulang
              </button>
            </div>

            <div className="mb-6 grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
                <div className="text-xs text-zinc-400">Sistem Operasi</div>
                <div className="mt-1 text-sm font-semibold text-zinc-100">
                  {environment
                    ? `${environment.osName} (${environment.arch})`
                    : "Memuat..."}
                </div>
                <div className="mt-1 truncate text-xs text-zinc-500">
                  Home: {environment?.userHome ?? "-"}
                </div>
              </div>

              <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
                <div className="text-xs text-zinc-400">Rekaman SQLite Lokal</div>
                <div className="mt-1 text-sm font-semibold text-zinc-100">
                  {storeStats
                    ? `${storeStats.commandCount} perintah · ${storeStats.taskCount} task · ${storeStats.checkpointCount} checkpoint`
                    : "Memuat..."}
                </div>
                <div className="mt-1 truncate font-mono text-[11px] text-zinc-500">
                  {storeStats?.dbPath ?? "-"}
                </div>
              </div>

              <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
                <div className="text-xs text-zinc-400">Sesi & Profil Shell</div>
                <div className="mt-1 text-sm font-semibold text-zinc-100">
                  {tabs.filter((t) => t.status === "running").length} tab aktif ·{" "}
                  {profiles.filter((p) => p.availability === "available").length}/
                  {profiles.length} profil
                </div>
                <div className="mt-1 text-xs text-zinc-500">
                  {storeStats?.workspaceCount ?? 0} workspace ·{" "}
                  {storeStats?.snippetCount ?? 0} snippet
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
              <h2 className="mb-3 text-sm font-semibold text-zinc-200">
                Status Implementasi Milestone NEXUS
              </h2>
              <div className="space-y-2 text-xs text-zinc-400">
                <div className="flex items-center justify-between border-b border-zinc-800/70 pb-2">
                  <span>Milestone 1 — Terminal Interaktif ConPTY + xterm.js</span>
                  <span className="rounded bg-emerald-950/70 px-2 py-0.5 text-emerald-400">
                    Aktif
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-zinc-800/70 pb-2">
                  <span>
                    Milestone 2 — SQLite Migrations, PowerShell Hook, Task Runner & Checkpoints
                  </span>
                  <span className="rounded bg-emerald-950/70 px-2 py-0.5 text-emerald-400">
                    Aktif
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-zinc-800/70 pb-2">
                  <span>
                    Milestone 3 — File Explorer, Monaco Editor, Git, Runtimes & Profil SSH
                  </span>
                  <span className="rounded bg-emerald-950/70 px-2 py-0.5 text-emerald-400">
                    Aktif
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-zinc-800/70 pb-2">
                  <span>Milestone 4 — Logs Center & Network/TShark</span>
                  <span className="rounded bg-emerald-950/70 px-2 py-0.5 text-emerald-400">
                    Aktif
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-zinc-800/70 pb-2">
                  <span>Milestone 5 — Authorized Security Lab Workspace</span>
                  <span className="rounded bg-emerald-950/70 px-2 py-0.5 text-emerald-400">
                    Aktif
                  </span>
                </div>
                <div className="flex items-center justify-between border-b border-zinc-800/70 pb-2">
                  <span>Milestone 6 — Extensions & AI Assistant</span>
                  <span className="rounded bg-emerald-950/70 px-2 py-0.5 text-emerald-400">
                    Aktif
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span>
                    Milestone 7 — Hardening, Upgrade Tests & Windows Release
                  </span>
                  <span className="rounded bg-emerald-950/70 px-2 py-0.5 text-emerald-400">
                    Aktif
                  </span>
                </div>
              </div>
            </div>

            {sysDiag && (
              <div className="mt-5 rounded-lg border border-zinc-800 bg-zinc-900/60 p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-zinc-200">
                    Diagnostik Storage, Integritas SQLite & Keamanan
                  </h2>
                  <button
                    onClick={() =>
                      void nexusIpc.clearTempCache().then(async (cnt) => {
                        setDiagNote(`Dibersihkan ${cnt} file sementara.`);
                        await refreshMetadata();
                      })
                    }
                    className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
                  >
                    Bersihkan Cache Temp ({Math.round(sysDiag.tmpBytes / 1024)} KB)
                  </button>
                </div>
                {diagNote && (
                  <div className="mb-2 text-xs text-emerald-400">{diagNote}</div>
                )}
                <div className="grid grid-cols-1 gap-3 text-xs md:grid-cols-3">
                  <div className="rounded border border-zinc-800 bg-zinc-950/70 p-2.5">
                    <div className="text-zinc-400">Skema & Integritas</div>
                    <div className="mt-1 font-semibold text-zinc-100">
                      Migrasi v{sysDiag.schemaVersion} ·{" "}
                      <span
                        className={
                          sysDiag.integrityOk
                            ? "text-emerald-400"
                            : "text-red-400"
                        }
                      >
                        {sysDiag.integrityOk ? "Integritas OK" : sysDiag.integrityMessage}
                      </span>
                    </div>
                  </div>
                  <div className="rounded border border-zinc-800 bg-zinc-950/70 p-2.5">
                    <div className="text-zinc-400">Ukuran Data Lokal</div>
                    <div className="mt-1 font-mono text-zinc-200">
                      DB {Math.round(sysDiag.dbSizeBytes / 1024)} KB · Capture{" "}
                      {Math.round(sysDiag.capturesBytes / 1024)} KB · Export{" "}
                      {Math.round(sysDiag.exportsBytes / 1024)} KB
                    </div>
                  </div>
                  <div className="rounded border border-zinc-800 bg-zinc-950/70 p-2.5">
                    <div className="text-zinc-400">Least Privilege & CSP</div>
                    <div className="mt-1 font-semibold text-zinc-100">
                      {sysDiag.elevated
                        ? "Elevated (Administrator)"
                        : "Non-Admin (Standard User)"}
                      {" · "}
                      {sysDiag.cspActive ? "CSP Aktif" : "-"}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </section>
        )}

        {/* Profiles View */}
        {activeView === "profiles" && (
          <section className="flex-1 overflow-y-auto p-6">
            <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h1 className="text-lg font-semibold text-zinc-100">
                  Deteksi & Diagnostik Profil Shell
                </h1>
                <p className="text-xs text-zinc-400">
                  Setiap biner diperiksa langsung di sistem Windows tanpa asumsi path palsu.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <input
                  value={customCwd}
                  onChange={(e) => setCustomCwd(e.target.value)}
                  placeholder="Direktori awal kustom (opsional)"
                  className="w-64 rounded-md border border-zinc-700 bg-zinc-900 px-2.5 py-1.5 text-xs text-zinc-100 outline-none"
                />
                <button
                  onClick={() => void refreshMetadata()}
                  className="flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Refresh
                </button>
              </div>
            </div>

            <div className="space-y-3">
              {profiles.map((p) => (
                <div
                  key={p.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-zinc-800 bg-zinc-900/60 p-4"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      {p.availability === "available" ? (
                        <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                      ) : (
                        <AlertTriangle className="h-4 w-4 text-amber-400" />
                      )}
                      <span className="text-sm font-semibold text-zinc-100">
                        {p.name}
                      </span>
                      <span className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-[11px] text-zinc-400">
                        {p.availability === "available"
                          ? "Siap"
                          : p.availability === "requires_setup"
                          ? "Perlu Setup"
                          : "Tidak Terpasang"}
                      </span>
                    </div>
                    <div className="font-mono text-xs text-zinc-400">
                      {p.executablePath}
                    </div>
                    <div className="text-xs text-zinc-500">{p.statusDetail}</div>
                  </div>

                  <button
                    disabled={p.availability !== "available"}
                    onClick={() => void launchTerminalTab(p.id)}
                    className="rounded-md bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:cursor-not-allowed disabled:bg-zinc-800 disabled:text-zinc-500"
                  >
                    Buka di Terminal
                  </button>
                </div>
              ))}
            </div>
          </section>
        )}
      </main>

      <CommandPalette
        onLaunchProfile={(id) => void launchTerminalTab(id)}
        onRunNexusAction={handleRunNexusAction}
      />
    </div>
  );
}

export default App;
