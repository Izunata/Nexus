import { useEffect, useMemo, useState } from "react";
import { Command, Terminal, X } from "lucide-react";
import { useNexusStore } from "../stores/useNexusStore";

interface CommandPaletteProps {
  onLaunchProfile: (profileId: string) => void;
  onRunNexusAction: (commandId: string) => void;
}

export function CommandPalette({
  onLaunchProfile,
  onRunNexusAction,
}: CommandPaletteProps) {
  const { paletteOpen, setPaletteOpen, commands, profiles } = useNexusStore();
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (paletteOpen) {
      setQuery("");
    }
  }, [paletteOpen]);

  const items = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list: Array<{
      id: string;
      title: string;
      subtitle: string;
      tag: string;
      action: () => void;
    }> = [];

    for (const cmd of commands) {
      list.push({
        id: cmd.id,
        title: cmd.command,
        subtitle: cmd.description,
        tag: cmd.category,
        action: () => onRunNexusAction(cmd.id),
      });
    }

    for (const p of profiles) {
      if (p.availability === "available") {
        list.push({
          id: `launch.${p.id}`,
          title: `Buka Tab: ${p.name}`,
          subtitle: p.executablePath,
          tag: "Shell",
          action: () => onLaunchProfile(p.id),
        });
      }
    }

    if (!q) return list;
    return list.filter(
      (i) =>
        i.title.toLowerCase().includes(q) ||
        i.subtitle.toLowerCase().includes(q) ||
        i.tag.toLowerCase().includes(q)
    );
  }, [commands, profiles, query, onLaunchProfile, onRunNexusAction]);

  if (!paletteOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/65 pt-20"
      onClick={() => setPaletteOpen(false)}
    >
      <div
        className="w-full max-w-xl rounded-lg border border-zinc-700 bg-zinc-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 border-b border-zinc-800 px-3 py-2.5">
          <Command className="h-4 w-4 text-sky-400" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") setPaletteOpen(false);
              if (e.key === "Enter" && items.length > 0) {
                items[0].action();
                setPaletteOpen(false);
              }
            }}
            placeholder="Ketik perintah NEXUS atau pilih profil shell..."
            className="w-full bg-transparent text-sm text-zinc-100 placeholder-zinc-500 outline-none"
          />
          <button
            onClick={() => setPaletteOpen(false)}
            className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-80 overflow-y-auto p-1.5">
          {items.length === 0 ? (
            <div className="px-3 py-6 text-center text-xs text-zinc-500">
              Tidak ada perintah yang cocok.
            </div>
          ) : (
            items.map((item) => (
              <button
                key={item.id}
                onClick={() => {
                  item.action();
                  setPaletteOpen(false);
                }}
                className="flex w-full items-center justify-between rounded-md px-3 py-2 text-left hover:bg-zinc-800"
              >
                <div className="flex items-center gap-2.5">
                  <Terminal className="h-3.5 w-3.5 text-zinc-400" />
                  <div>
                    <div className="text-sm font-medium text-zinc-100">
                      {item.title}
                    </div>
                    <div className="text-xs text-zinc-400">{item.subtitle}</div>
                  </div>
                </div>
                <span className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-[11px] text-zinc-400">
                  {item.tag}
                </span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
