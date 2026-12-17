import { create } from "zustand";
import {
  EnvironmentSummary,
  NexusCommandMeta,
  ShellProfile,
  SnippetRecord,
  StoreStats,
  TerminalSessionInfo,
  Workspace,
} from "../lib/ipc";

export type ActiveNavView =
  | "terminal"
  | "dev"
  | "history"
  | "tasks"
  | "workspaces"
  | "logs"
  | "network"
  | "security"
  | "extensions"
  | "ai"
  | "dashboard"
  | "profiles";

export interface TerminalTab extends TerminalSessionInfo {
  status: "running" | "exited";
  exitCode: number | null;
  exitReason?: string;
}

interface NexusState {
  activeView: ActiveNavView;
  environment: EnvironmentSummary | null;
  profiles: ShellProfile[];
  commands: NexusCommandMeta[];
  workspaces: Workspace[];
  activeWorkspaceId: string | null;
  snippets: SnippetRecord[];
  storeStats: StoreStats | null;
  tabs: TerminalTab[];
  activeTabId: string | null;
  paletteOpen: boolean;
  startupError: string | null;

  setActiveView: (view: ActiveNavView) => void;
  setEnvironment: (env: EnvironmentSummary) => void;
  setProfiles: (profiles: ShellProfile[]) => void;
  setCommands: (commands: NexusCommandMeta[]) => void;
  setWorkspaces: (workspaces: Workspace[]) => void;
  setActiveWorkspaceId: (id: string | null) => void;
  setSnippets: (snippets: SnippetRecord[]) => void;
  setStoreStats: (stats: StoreStats) => void;
  setPaletteOpen: (open: boolean) => void;
  setStartupError: (err: string | null) => void;

  addTab: (session: TerminalSessionInfo) => void;
  updateTabInfo: (info: TerminalSessionInfo) => void;
  markTabExited: (
    sessionId: string,
    exitCode: number | null,
    reason: string
  ) => void;
  removeTab: (sessionId: string) => void;
  setActiveTab: (sessionId: string) => void;
}

export const useNexusStore = create<NexusState>((set) => ({
  activeView: "terminal",
  environment: null,
  profiles: [],
  commands: [],
  workspaces: [],
  activeWorkspaceId: null,
  snippets: [],
  storeStats: null,
  tabs: [],
  activeTabId: null,
  paletteOpen: false,
  startupError: null,

  setActiveView: (activeView) => set({ activeView }),
  setEnvironment: (environment) => set({ environment }),
  setProfiles: (profiles) => set({ profiles }),
  setCommands: (commands) => set({ commands }),
  setWorkspaces: (workspaces) => set({ workspaces }),
  setActiveWorkspaceId: (activeWorkspaceId) => set({ activeWorkspaceId }),
  setSnippets: (snippets) => set({ snippets }),
  setStoreStats: (storeStats) => set({ storeStats }),
  setPaletteOpen: (paletteOpen) => set({ paletteOpen }),
  setStartupError: (startupError) => set({ startupError }),

  addTab: (session) =>
    set((state) => ({
      tabs: [
        ...state.tabs,
        {
          ...session,
          status: "running",
          exitCode: null,
        },
      ],
      activeTabId: session.sessionId,
      activeView: "terminal",
    })),

  updateTabInfo: (info) =>
    set((state) => ({
      tabs: state.tabs.map((t) =>
        t.sessionId === info.sessionId ? { ...t, ...info } : t
      ),
    })),

  markTabExited: (sessionId, exitCode, reason) =>
    set((state) => ({
      tabs: state.tabs.map((t) =>
        t.sessionId === sessionId
          ? { ...t, status: "exited", exitCode, exitReason: reason }
          : t
      ),
    })),

  removeTab: (sessionId) =>
    set((state) => {
      const remaining = state.tabs.filter((t) => t.sessionId !== sessionId);
      let nextActive = state.activeTabId;
      if (state.activeTabId === sessionId) {
        nextActive =
          remaining.length > 0 ? remaining[remaining.length - 1].sessionId : null;
      }
      return {
        tabs: remaining,
        activeTabId: nextActive,
      };
    }),

  setActiveTab: (activeTabId) => set({ activeTabId, activeView: "terminal" }),
}));
