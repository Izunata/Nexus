import { useEffect, useRef } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { nexusIpc } from "../lib/ipc";

interface TerminalPaneProps {
  sessionId: string;
  active: boolean;
  isExited: boolean;
  onRegisterActions?: (
    sessionId: string,
    actions: {
      writeOutput: (data: string) => void;
      clear: () => void;
      findNext: (query: string) => void;
      focus: () => void;
    }
  ) => void;
  onUnregisterActions?: (sessionId: string) => void;
}

export function TerminalPane({
  sessionId,
  active,
  isExited,
  onRegisterActions,
  onUnregisterActions,
}: TerminalPaneProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const searchRef = useRef<SearchAddon | null>(null);
  const exitedRef = useRef(isExited);
  exitedRef.current = isExited;

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13.5,
      fontFamily: '"Cascadia Mono", Consolas, "Courier New", monospace',
      scrollback: 5000,
      convertEol: false,
      theme: {
        background: "#09090b",
        foreground: "#e4e4e7",
        cursor: "#38bdf8",
        selectionBackground: "rgba(56, 189, 248, 0.25)",
        black: "#18181b",
        red: "#ef4444",
        green: "#22c55e",
        yellow: "#eab308",
        blue: "#3b82f6",
        magenta: "#a855f7",
        cyan: "#06b6d4",
        white: "#f4f4f5",
        brightBlack: "#52525b",
        brightRed: "#f87171",
        brightGreen: "#4ade80",
        brightYellow: "#facc15",
        brightBlue: "#60a5fa",
        brightMagenta: "#c084fc",
        brightCyan: "#22d3ee",
        brightWhite: "#ffffff",
      },
    });

    const fit = new FitAddon();
    const search = new SearchAddon();
    const links = new WebLinksAddon();

    term.loadAddon(fit);
    term.loadAddon(search);
    term.loadAddon(links);
    term.open(el);

    termRef.current = term;
    fitRef.current = fit;
    searchRef.current = search;

    const syncResize = () => {
      if (!el.offsetWidth || !el.offsetHeight) return;
      try {
        fit.fit();
        if (!exitedRef.current) {
          void nexusIpc.resizeTerminalSession(sessionId, term.cols, term.rows);
        }
      } catch {
        // Ignore fit race during rapid layout teardown
      }
    };

    requestAnimationFrame(syncResize);

    const dataDisp = term.onData((data) => {
      if (!exitedRef.current) {
        void nexusIpc.writeTerminalInput(sessionId, data);
      }
    });

    const observer = new ResizeObserver(() => {
      syncResize();
    });
    observer.observe(el);

    onRegisterActions?.(sessionId, {
      writeOutput: (data: string) => term.write(data),
      clear: () => term.clear(),
      findNext: (query: string) => {
        if (query) search.findNext(query);
      },
      focus: () => term.focus(),
    });

    return () => {
      onUnregisterActions?.(sessionId);
      observer.disconnect();
      dataDisp.dispose();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
      searchRef.current = null;
    };
  }, [sessionId]);

  useEffect(() => {
    if (active && fitRef.current && termRef.current) {
      requestAnimationFrame(() => {
        try {
          fitRef.current?.fit();
          const t = termRef.current;
          if (t && !exitedRef.current) {
            void nexusIpc.resizeTerminalSession(sessionId, t.cols, t.rows);
          }
          t?.focus();
        } catch {
          // Ignore layout race
        }
      });
    }
  }, [active, sessionId]);

  return (
    <div
      ref={containerRef}
      className="h-full w-full p-2"
      style={{ display: active ? "block" : "none" }}
    />
  );
}
