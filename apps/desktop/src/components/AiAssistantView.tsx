import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Bot,
  Copy,
  Eye,
  KeyRound,
  Plus,
  RefreshCw,
  Send,
  ShieldAlert,
  Sparkles,
  Terminal,
  Trash2,
} from "lucide-react";
import {
  AiChatResponse,
  AiContextItem,
  AiContextPreview,
  AiProviderView,
  AiUsageRecord,
  nexusIpc,
} from "../lib/ipc";
import { useNexusStore } from "../stores/useNexusStore";

interface AiAssistantViewProps {
  onStageCommandInTerminal: (cmd: string) => void;
}

const TASK_PRESETS = [
  "Jelaskan Perintah Shell",
  "Analisis Cuplikan Log",
  "Ringkas Output Task",
  "Jelaskan Temuan / PCAP",
  "Draft Catatan Remediasi",
];

export function AiAssistantView({
  onStageCommandInTerminal,
}: AiAssistantViewProps) {
  const { activeWorkspaceId } = useNexusStore();

  const [subTab, setSubTab] = useState<"assistant" | "providers" | "usage">(
    "assistant"
  );
  const [aiEnabled, setAiEnabled] = useState<boolean>(true);
  const [providers, setProviders] = useState<AiProviderView[]>([]);
  const [selectedProviderId, setSelectedProviderId] = useState<string>("");
  const [usageLogs, setUsageLogs] = useState<AiUsageRecord[]>([]);

  // Curated explicit context items
  const [taskKind, setTaskKind] = useState<string>(TASK_PRESETS[0]);
  const [userPrompt, setUserPrompt] = useState<string>("");
  const [contextItems, setContextItems] = useState<AiContextItem[]>([]);
  const [manualKind, setManualKind] = useState<string>("custom_snippet");
  const [manualLabel, setManualLabel] = useState<string>("Cuplikan pilihan");
  const [manualContent, setManualContent] = useState<string>("");

  const [preview, setPreview] = useState<AiContextPreview | null>(null);
  const [sending, setSending] = useState<boolean>(false);
  const [response, setResponse] = useState<AiChatResponse | null>(null);
  const [toolOutputs, setToolOutputs] = useState<Record<string, string>>({});

  // New provider form
  const [provName, setProvName] = useState<string>("OpenAI Compatible");
  const [provKind, setProvKind] = useState<string>("openai_compatible");
  const [provUrl, setProvUrl] = useState<string>("https://api.openai.com/v1");
  const [provModel, setProvModel] = useState<string>("gpt-4o-mini");
  const [provKey, setProvKey] = useState<string>("");
  const [provDefault, setProvDefault] = useState<boolean>(true);

  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [en, provs, usage] = await Promise.all([
        nexusIpc.getAiEnabled(),
        nexusIpc.listAiProviders(),
        nexusIpc.listAiUsage(),
      ]);
      setAiEnabled(en);
      setProviders(provs);
      setUsageLogs(usage);
      setSelectedProviderId((prev) => {
        if (prev && provs.some((p) => p.id === prev)) return prev;
        return provs.find((p) => p.isDefault)?.id ?? provs[0]?.id ?? "";
      });
    } catch (err) {
      setErrorMsg(`Gagal memuat AI Assistant: ${String(err)}`);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleToggleEnabled = async () => {
    try {
      const next = await nexusIpc.setAiEnabled(!aiEnabled);
      setAiEnabled(next);
      setStatusMsg(
        next
          ? "AI Assistant diaktifkan kembali."
          : "AI Assistant dinonaktifkan (kill-switch aktif)."
      );
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const applyProviderPreset = (kind: string) => {
    setProvKind(kind);
    if (kind === "openai_compatible") {
      setProvName("OpenAI / Compatible");
      setProvUrl("https://api.openai.com/v1");
      setProvModel("gpt-4o-mini");
    } else if (kind === "anthropic") {
      setProvName("Anthropic Claude");
      setProvUrl("https://api.anthropic.com");
      setProvModel("claude-3-5-haiku-latest");
    } else if (kind === "gemini") {
      setProvName("Google Gemini");
      setProvUrl("https://generativelanguage.googleapis.com");
      setProvModel("gemini-2.5-flash");
    } else if (kind === "ollama_local") {
      setProvName("Ollama Lokal (127.0.0.1)");
      setProvUrl("http://127.0.0.1:11434");
      setProvModel("llama3.2");
    }
  };

  const handleCreateProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    try {
      const created = await nexusIpc.createAiProvider(
        {
          name: provName,
          providerKind: provKind,
          baseUrl: provUrl,
          modelId: provModel,
          isDefault: provDefault,
        },
        provKey.trim() || null
      );
      setProvKey("");
      setStatusMsg(
        `Provider '${created.name}' tersimpan (API key di Windows Credential Manager).`
      );
      await loadData();
      setSelectedProviderId(created.id);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleAddLatestCommand = async () => {
    try {
      const recs = await nexusIpc.searchCommandHistory({
        search: null,
        workspaceId: activeWorkspaceId,
        source: null,
        state: null,
        bookmarkedOnly: false,
        limit: 1,
      });
      if (recs.length === 0) {
        setStatusMsg("Belum ada riwayat perintah yang bisa disisipkan.");
        return;
      }
      const r = recs[0];
      setContextItems((prev) => [
        ...prev,
        {
          kind: "command_record",
          label: `Perintah terakhir (${r.state}, exit ${r.exitCode ?? "-"})`,
          content: `cwd: ${r.cwd}\ncmd: ${r.commandTextRedacted}`,
        },
      ]);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleAddLatestTaskOutput = async () => {
    try {
      const tasks = await nexusIpc.listTasks(activeWorkspaceId);
      if (tasks.length === 0) {
        setStatusMsg("Belum ada task runner terbaru.");
        return;
      }
      const t = tasks[0];
      const out = await nexusIpc.readTaskOutput(t.id);
      setContextItems((prev) => [
        ...prev,
        {
          kind: "task_output",
          label: `Task: ${t.executable} (${t.state})`,
          content: out.slice(-3000),
        },
      ]);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleAddLatestFinding = async () => {
    try {
      const findings = await nexusIpc.listSecurityFindings(null);
      if (findings.length === 0) {
        setStatusMsg("Belum ada temuan keamanan tersimpan.");
        return;
      }
      const f = findings[0];
      setContextItems((prev) => [
        ...prev,
        {
          kind: "security_finding",
          label: `Finding [${f.severity}]: ${f.title}`,
          content: `Asset: ${f.affectedAsset}\nEvidence: ${f.evidence}\nNotes: ${f.reproductionNotes}`,
        },
      ]);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleAddManualContext = () => {
    if (!manualContent.trim()) return;
    setContextItems((prev) => [
      ...prev,
      {
        kind: manualKind,
        label: manualLabel.trim() || "Cuplikan pengguna",
        content: manualContent.trim(),
      },
    ]);
    setManualContent("");
  };

  const handlePreviewContext = async () => {
    try {
      const prev = await nexusIpc.previewAiContext(
        taskKind,
        userPrompt,
        contextItems
      );
      setPreview(prev);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleSend = async () => {
    if (!selectedProviderId || !userPrompt.trim()) return;
    setSending(true);
    setErrorMsg(null);
    setToolOutputs({});
    try {
      const res = await nexusIpc.sendAiPrompt({
        providerId: selectedProviderId,
        taskKind,
        userPrompt,
        contextItems,
      });
      setResponse(res);
      await loadData();
    } catch (err) {
      setErrorMsg(String(err));
      await loadData();
    } finally {
      setSending(false);
    }
  };

  const handleRunApprovedTool = async (tool: string, arg: string, idx: number) => {
    setErrorMsg(null);
    try {
      const result = await nexusIpc.executeAiApprovedTool(
        tool,
        arg,
        activeWorkspaceId,
        true
      );
      setToolOutputs((prev) => ({ ...prev, [`${tool}-${idx}`]: result }));
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  return (
    <section className="flex min-h-0 flex-1 flex-col bg-zinc-950">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-zinc-900/60 px-4 py-2.5">
        <div className="flex items-center gap-3">
          <Bot className="h-4 w-4 text-sky-400" />
          <div>
            <h1 className="text-sm font-semibold text-zinc-100">
              AI Assistant — Konteks Terpilih, Redaksi Rahasia & Proposal Aman
            </h1>
            <p className="text-[11px] text-zinc-400">
              Hanya mengirim konteks yang Anda pilih · Rahasia disensor sebelum dikirim · Saran perintah tidak pernah otomatis dijalankan.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setSubTab("assistant")}
            className={`rounded-md px-2.5 py-1 text-xs ${
              subTab === "assistant"
                ? "bg-sky-500 font-semibold text-zinc-950"
                : "border border-zinc-700 bg-zinc-900 text-zinc-300"
            }`}
          >
            Asisten
          </button>
          <button
            onClick={() => setSubTab("providers")}
            className={`rounded-md px-2.5 py-1 text-xs ${
              subTab === "providers"
                ? "bg-sky-500 font-semibold text-zinc-950"
                : "border border-zinc-700 bg-zinc-900 text-zinc-300"
            }`}
          >
            Providers ({providers.length})
          </button>
          <button
            onClick={() => setSubTab("usage")}
            className={`rounded-md px-2.5 py-1 text-xs ${
              subTab === "usage"
                ? "bg-sky-500 font-semibold text-zinc-950"
                : "border border-zinc-700 bg-zinc-900 text-zinc-300"
            }`}
          >
            Penggunaan ({usageLogs.length})
          </button>

          <button
            onClick={() => void handleToggleEnabled()}
            className={`rounded-md border px-2.5 py-1 text-xs font-medium ${
              aiEnabled
                ? "border-emerald-700 bg-emerald-950/60 text-emerald-300"
                : "border-red-800 bg-red-950/60 text-red-300"
            }`}
          >
            {aiEnabled ? "AI: Aktif" : "AI: Dinonaktifkan"}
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

      {subTab === "assistant" && (
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 overflow-y-auto p-4 lg:grid-cols-2">
          {/* Left: Context Selector & Prompt */}
          <div className="space-y-3">
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3.5 text-xs">
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-zinc-100">
                  1. Pilih Konteks yang Akan Dikirim ({contextItems.length})
                </span>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() => void handleAddLatestCommand()}
                    className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-[11px] text-zinc-200 hover:bg-zinc-800"
                  >
                    + Perintah Terakhir
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleAddLatestTaskOutput()}
                    className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-[11px] text-zinc-200 hover:bg-zinc-800"
                  >
                    + Output Task
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleAddLatestFinding()}
                    className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-[11px] text-zinc-200 hover:bg-zinc-800"
                  >
                    + Security Finding
                  </button>
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex gap-1.5">
                  <select
                    value={manualKind}
                    onChange={(e) => setManualKind(e.target.value)}
                    className="rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-[11px] text-zinc-200"
                  >
                    <option value="custom_snippet">Teks / Kode Pilihan</option>
                    <option value="log_lines">Cuplikan Log</option>
                    <option value="pcap_summary">Ringkasan PCAP</option>
                    <option value="terminal_selection">Seleksi Terminal</option>
                  </select>
                  <input
                    value={manualLabel}
                    onChange={(e) => setManualLabel(e.target.value)}
                    placeholder="Label konteks..."
                    className="min-w-0 flex-1 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-[11px] text-zinc-100"
                  />
                  <button
                    type="button"
                    onClick={handleAddManualContext}
                    className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-200 hover:bg-zinc-800"
                  >
                    <Plus className="h-3 w-3" />
                    Sisipkan
                  </button>
                </div>
                <textarea
                  rows={3}
                  value={manualContent}
                  onChange={(e) => setManualContent(e.target.value)}
                  placeholder="Tempel hanya cuplikan log, output error, atau ringkasan PCAP tertentu..."
                  className="w-full rounded border border-zinc-700 bg-zinc-950 p-2 font-mono text-[11px] text-zinc-100"
                />
              </div>

              {contextItems.length > 0 && (
                <div className="mt-2 space-y-1">
                  {contextItems.map((c, idx) => (
                    <div
                      key={`${c.label}-${idx}`}
                      className="flex items-center justify-between gap-2 rounded border border-zinc-800 bg-zinc-950/70 px-2.5 py-1"
                    >
                      <span className="truncate text-[11px] text-zinc-300">
                        [{c.kind}] {c.label} ({c.content.length} chars)
                      </span>
                      <button
                        onClick={() =>
                          setContextItems((prev) =>
                            prev.filter((_, i) => i !== idx)
                          )
                        }
                        className="text-zinc-500 hover:text-red-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3.5 text-xs space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-zinc-100">
                  2. Tugas & Pertanyaan
                </span>
                <select
                  value={selectedProviderId}
                  onChange={(e) => setSelectedProviderId(e.target.value)}
                  className="max-w-56 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100"
                >
                  <option value="">-- Pilih AI Provider --</option>
                  {providers.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.modelId})
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex flex-wrap gap-1">
                {TASK_PRESETS.map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => setTaskKind(p)}
                    className={`rounded px-2 py-0.5 text-[11px] ${
                      taskKind === p
                        ? "bg-sky-500 font-semibold text-zinc-950"
                        : "border border-zinc-700 bg-zinc-950 text-zinc-300"
                    }`}
                  >
                    {p}
                  </button>
                ))}
              </div>

              <textarea
                rows={4}
                value={userPrompt}
                onChange={(e) => setUserPrompt(e.target.value)}
                placeholder="Tulis pertanyaan atau instruksi analisis..."
                className="w-full rounded border border-zinc-700 bg-zinc-950 p-2.5 text-xs text-zinc-100 outline-none focus:border-sky-500"
              />

              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => void handlePreviewContext()}
                  className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
                >
                  <Eye className="h-3.5 w-3.5" />
                  Pratinjau Konteks Tersensor
                </button>
                <button
                  type="button"
                  onClick={() => void handleSend()}
                  disabled={
                    !aiEnabled || !selectedProviderId || !userPrompt.trim() || sending
                  }
                  className="flex items-center gap-1.5 rounded bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
                >
                  <Send className="h-3.5 w-3.5" />
                  {sending ? "Mengirim..." : "Kirim ke Provider"}
                </button>
              </div>
            </div>

            {preview && (
              <div className="rounded-lg border border-sky-900/60 bg-zinc-900/50 p-3 text-xs">
                <div className="mb-1 flex items-center justify-between text-sky-300">
                  <span>
                    Pratinjau Tepat Data yang Akan Dikirim ({preview.totalChars}{" "}
                    chars · ~{preview.estimatedInputTokens} token)
                  </span>
                  <button onClick={() => setPreview(null)}>Tutup</button>
                </div>
                <pre className="max-h-44 overflow-auto rounded bg-zinc-950 p-2 font-mono text-[11px] text-zinc-300 whitespace-pre-wrap">
                  {preview.assembledPrompt}
                </pre>
              </div>
            )}
          </div>

          {/* Right: Response & Proposed Actions */}
          <div className="space-y-3">
            {!response ? (
              <div className="flex h-full min-h-[280px] flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-zinc-800 p-6 text-center text-xs text-zinc-500">
                <Sparkles className="h-8 w-8 text-zinc-600" />
                <div>
                  Konfigurasikan AI Provider (OpenAI-compatible, Anthropic, Gemini, atau Ollama lokal) di tab{" "}
                  <strong>Providers</strong>, pilih konteks di kiri, dan pratinjau payload sebelum mengirim.
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-4 text-xs">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 pb-2">
                    <span className="font-semibold text-sky-300">
                      SARAN AI (Tidak Dieksekusi Otomatis) — {response.providerName} /{" "}
                      {response.modelId}
                    </span>
                    <span className="font-mono text-[11px] text-zinc-400">
                      In: {response.inputTokens} tok · Out:{" "}
                      {response.outputTokens} tok
                      {response.redactionsApplied && " · Rahasia Disensor"}
                    </span>
                  </div>
                  <div className="select-text whitespace-pre-wrap leading-relaxed text-zinc-200">
                    {response.replyMarkdown}
                  </div>
                </div>

                {response.proposedCommands.length > 0 && (
                  <div className="rounded-lg border border-amber-800/60 bg-amber-950/20 p-3.5 text-xs">
                    <div className="mb-2 flex items-center gap-1.5 font-semibold text-amber-300">
                      <AlertTriangle className="h-4 w-4" />
                      Usulan Perintah (Proposal — Review Sebelum Eksekusi)
                    </div>
                    <div className="space-y-2">
                      {response.proposedCommands.map((cmd, idx) => (
                        <div
                          key={`${cmd}-${idx}`}
                          className="flex items-center justify-between gap-2 rounded border border-zinc-800 bg-zinc-950 px-2.5 py-1.5"
                        >
                          <code className="min-w-0 flex-1 truncate font-mono text-zinc-200">
                            {cmd}
                          </code>
                          <button
                            onClick={() => onStageCommandInTerminal(cmd)}
                            className="flex shrink-0 items-center gap-1 rounded border border-sky-800 bg-sky-950/60 px-2 py-1 text-[11px] text-sky-300 hover:bg-sky-900/60"
                            title="Masukkan teks perintah ke input terminal tanpa langsung menekan Enter"
                          >
                            <Terminal className="h-3 w-3" />
                            Taruh ke Terminal
                          </button>
                          <button
                            onClick={() =>
                              void navigator.clipboard.writeText(cmd)
                            }
                            className="rounded border border-zinc-700 p-1 text-zinc-300 hover:bg-zinc-800"
                            title="Salin"
                          >
                            <Copy className="h-3 w-3" />
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {response.proposedTools.length > 0 && (
                  <div className="rounded-lg border border-sky-800/60 bg-sky-950/20 p-3.5 text-xs">
                    <div className="mb-2 flex items-center gap-1.5 font-semibold text-sky-300">
                      <ShieldAlert className="h-4 w-4" />
                      Usulan Tool Allowlist (Wajib Konfirmasi Eksplisit)
                    </div>
                    <div className="space-y-2">
                      {response.proposedTools.map((t, idx) => {
                        const outKey = `${t.tool}-${idx}`;
                        return (
                          <div
                            key={outKey}
                            className="space-y-1.5 rounded border border-zinc-800 bg-zinc-950 p-2.5"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div>
                                <code className="font-semibold text-sky-300">
                                  {t.tool}
                                </code>{" "}
                                {t.arg && (
                                  <code className="text-zinc-400">({t.arg})</code>
                                )}
                                {t.reason && (
                                  <div className="text-[11px] text-zinc-400">
                                    {t.reason}
                                  </div>
                                )}
                              </div>
                              <button
                                onClick={() =>
                                  void handleRunApprovedTool(t.tool, t.arg, idx)
                                }
                                className="shrink-0 rounded bg-amber-500 px-2.5 py-1 text-[11px] font-semibold text-zinc-950 hover:bg-amber-400"
                              >
                                Konfirmasi & Jalankan
                              </button>
                            </div>
                            {toolOutputs[outKey] && (
                              <pre className="max-h-36 overflow-auto rounded bg-zinc-900 p-2 font-mono text-[11px] text-zinc-200 whitespace-pre-wrap">
                                {toolOutputs[outKey]}
                              </pre>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {subTab === "providers" && (
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 overflow-y-auto p-4 lg:grid-cols-2">
          <form
            onSubmit={(e) => void handleCreateProvider(e)}
            className="space-y-3 rounded-lg border border-zinc-800 bg-zinc-900/40 p-4 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-zinc-100">
                Tambah AI Provider (API Key di Credential Manager)
              </h2>
              <div className="flex flex-wrap gap-1">
                {[
                  { id: "openai_compatible", label: "OpenAI" },
                  { id: "anthropic", label: "Claude" },
                  { id: "gemini", label: "Gemini" },
                  { id: "ollama_local", label: "Ollama Lokal" },
                ].map((pr) => (
                  <button
                    key={pr.id}
                    type="button"
                    onClick={() => applyProviderPreset(pr.id)}
                    className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-[11px] text-zinc-300"
                  >
                    {pr.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div>
                <label className="text-[11px] text-zinc-400">Nama Profil</label>
                <input
                  value={provName}
                  onChange={(e) => setProvName(e.target.value)}
                  className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
                />
              </div>
              <div>
                <label className="text-[11px] text-zinc-400">Model ID</label>
                <input
                  value={provModel}
                  onChange={(e) => setProvModel(e.target.value)}
                  className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
                />
              </div>
            </div>

            <div>
              <label className="text-[11px] text-zinc-400">
                Base URL (Wajib HTTPS untuk host remote)
              </label>
              <input
                value={provUrl}
                onChange={(e) => setProvUrl(e.target.value)}
                className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100"
              />
            </div>

            <div>
              <label className="text-[11px] text-zinc-400">
                API Key (disimpan di Windows Credential Manager, opsional untuk Ollama lokal)
              </label>
              <input
                type="password"
                value={provKey}
                onChange={(e) => setProvKey(e.target.value)}
                placeholder="sk-... / AIza..."
                className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100"
              />
            </div>

            <label className="flex items-center gap-2 text-xs text-zinc-300">
              <input
                type="checkbox"
                checked={provDefault}
                onChange={(e) => setProvDefault(e.target.checked)}
                className="accent-sky-500"
              />
              Jadikan provider default
            </label>

            <button
              type="submit"
              className="flex items-center gap-1.5 rounded bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
            >
              <KeyRound className="h-3.5 w-3.5" />
              Simpan Provider & Kunci Aman
            </button>
          </form>

          <div className="space-y-2.5 text-xs">
            <h2 className="text-sm font-semibold text-zinc-100">
              Daftar Provider Tersimpan ({providers.length})
            </h2>
            {providers.map((p) => (
              <div
                key={p.id}
                className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-3.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-zinc-100">{p.name}</span>
                    <span className="rounded bg-zinc-800 px-2 py-0.5 text-[10px] text-sky-300">
                      {p.providerKind}
                    </span>
                    {p.isDefault && (
                      <span className="rounded bg-emerald-950/70 px-2 py-0.5 text-[10px] text-emerald-300">
                        Default
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    {!p.isDefault && (
                      <button
                        onClick={() =>
                          void nexusIpc
                            .setDefaultAiProvider(p.id)
                            .then(() => loadData())
                        }
                        className="rounded border border-zinc-700 px-2 py-0.5 text-[11px] text-zinc-300"
                      >
                        Set Default
                      </button>
                    )}
                    <button
                      onClick={() =>
                        void nexusIpc
                          .deleteAiProvider(p.id)
                          .then(() => loadData())
                      }
                      className="text-zinc-500 hover:text-red-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
                <div className="mt-1 font-mono text-[11px] text-zinc-400">
                  {p.baseUrl} · Model: {p.modelId}
                </div>
                <div className="mt-1 text-[11px] text-zinc-400">
                  Credential Manager:{" "}
                  <strong
                    className={
                      p.hasStoredKey ? "text-emerald-400" : "text-zinc-400"
                    }
                  >
                    {p.hasStoredKey
                      ? "API Key Tersimpan"
                      : p.providerKind === "ollama_local"
                      ? "Tanpa API Key (Lokal)"
                      : "Belum Ada Key"}
                  </strong>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {subTab === "usage" && (
        <div className="flex min-h-0 flex-1 flex-col p-4 text-xs">
          <div className="mb-2 flex items-center justify-between">
            <span className="font-semibold text-zinc-200">
              Riwayat Pemakaian Token AI
            </span>
            <button
              onClick={() => void loadData()}
              className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-zinc-200"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          </div>
          <div className="min-h-0 flex-1 overflow-auto rounded-lg border border-zinc-800">
            <table className="w-full border-collapse text-left font-mono text-xs">
              <thead className="sticky top-0 bg-zinc-900 text-[11px] text-zinc-400">
                <tr>
                  <th className="border-b border-zinc-800 px-3 py-2">Waktu</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Model</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Tugas</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Chars</th>
                  <th className="border-b border-zinc-800 px-3 py-2">In Tok</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Out Tok</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {usageLogs.map((u) => (
                  <tr key={u.id} className="hover:bg-zinc-900/40">
                    <td className="px-3 py-1.5 text-zinc-500">{u.createdAt}</td>
                    <td className="px-3 py-1.5 text-sky-300">{u.modelId}</td>
                    <td className="px-3 py-1.5 text-zinc-200">{u.taskKind}</td>
                    <td className="px-3 py-1.5 text-zinc-300">{u.promptChars}</td>
                    <td className="px-3 py-1.5 text-zinc-300">{u.inputTokens}</td>
                    <td className="px-3 py-1.5 text-zinc-300">{u.outputTokens}</td>
                    <td
                      className={`px-3 py-1.5 ${
                        u.status === "succeeded"
                          ? "text-emerald-400"
                          : "text-red-400"
                      }`}
                    >
                      {u.status}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
