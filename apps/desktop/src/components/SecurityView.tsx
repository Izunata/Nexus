import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileText,
  Lock,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Square,
  Trash2,
  Wrench,
} from "lucide-react";
import {
  HttpSecurityHeaderReport,
  nexusIpc,
  SecurityAuditRecord,
  SecurityFindingRecord,
  SecurityRunInfo,
  SecurityRunPollResponse,
  SecurityScopeRecord,
  SecurityToolInfo,
  TlsCertReport,
} from "../lib/ipc";
import { useNexusStore } from "../stores/useNexusStore";

type SecuritySubTab = "scopes" | "inspect" | "findings" | "tools" | "audit";

const TEST_OPTIONS = [
  { id: "passive_headers", label: "HTTP Security Headers (Pasif)" },
  { id: "passive_tls", label: "TLS/SSL Certificate Check (Pasif)" },
  { id: "nmap_inventory", label: "Nmap Service Inventory (Aktif)" },
  { id: "zap_baseline", label: "OWASP ZAP Web Baseline (Aktif)" },
  { id: "mitmproxy_inspect", label: "mitmproxy Local Proxy (127.0.0.1)" },
];

type PendingActiveConfirm =
  | {
      kind: "nmap";
      target: string;
      profile: string;
      customPorts: string;
    }
  | {
      kind: "zap";
      targetUrl: string;
    }
  | {
      kind: "mitmproxy";
      listenPort: number;
      durationSecs: number;
    };

function defaultWindowStart(): string {
  return new Date(Date.now() - 5 * 60_000).toISOString();
}

function defaultWindowEnd(): string {
  return new Date(Date.now() + 8 * 3600_000).toISOString();
}

function severityPillClass(sev: string): string {
  switch (sev) {
    case "critical":
    case "high":
      return "border-red-800 bg-red-950/60 text-red-300";
    case "medium":
      return "border-amber-800 bg-amber-950/60 text-amber-300";
    case "low":
      return "border-sky-800 bg-sky-950/60 text-sky-300";
    default:
      return "border-zinc-700 bg-zinc-900 text-zinc-300";
  }
}

export function SecurityView() {
  const { activeWorkspaceId } = useNexusStore();

  const [subTab, setSubTab] = useState<SecuritySubTab>("scopes");
  const [tools, setTools] = useState<SecurityToolInfo[]>([]);
  const [scopes, setScopes] = useState<SecurityScopeRecord[]>([]);
  const [selectedScopeId, setSelectedScopeId] = useState<string>("");
  const [findings, setFindings] = useState<SecurityFindingRecord[]>([]);
  const [audits, setAudits] = useState<SecurityAuditRecord[]>([]);

  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Create scope form
  const [scopeName, setScopeName] = useState<string>("Lab Lokal (127.0.0.1)");
  const [labProfile, setLabProfile] = useState<string>("localhost");
  const [authType, setAuthType] = useState<string>("owned_lab");
  const [authRef, setAuthRef] = useState<string>(
    "Owned local learning/development lab"
  );
  const [allowlistText, setAllowlistText] = useState<string>(
    "127.0.0.1\nlocalhost"
  );
  const [exclusionsText, setExclusionsText] = useState<string>("");
  const [permittedTests, setPermittedTests] = useState<string[]>([
    "passive_headers",
    "passive_tls",
    "nmap_inventory",
  ]);
  const [winStart, setWinStart] = useState<string>(defaultWindowStart);
  const [winEnd, setWinEnd] = useState<string>(defaultWindowEnd);
  const [maxRate, setMaxRate] = useState<number>(5);
  const [scopeNotes, setScopeNotes] = useState<string>("");

  // Passive inspection
  const [httpUrl, setHttpUrl] = useState<string>("http://127.0.0.1:8080/");
  const [httpLoading, setHttpLoading] = useState<boolean>(false);
  const [httpReport, setHttpReport] =
    useState<HttpSecurityHeaderReport | null>(null);

  const [tlsHost, setTlsHost] = useState<string>("localhost");
  const [tlsPort, setTlsPort] = useState<number>(443);
  const [tlsLoading, setTlsLoading] = useState<boolean>(false);
  const [tlsReport, setTlsReport] = useState<TlsCertReport | null>(null);

  // Active adapters + explicit confirmation gate
  const [nmapTarget, setNmapTarget] = useState<string>("127.0.0.1");
  const [nmapProfile, setNmapProfile] = useState<string>("safe_service_top20");
  const [nmapCustomPorts, setNmapCustomPorts] =
    useState<string>("80,443,3000,8080");
  const [zapTargetUrl, setZapTargetUrl] = useState<string>(
    "http://127.0.0.1:8080"
  );
  const [mitmPort, setMitmPort] = useState<number>(8089);
  const [mitmDuration, setMitmDuration] = useState<number>(60);

  const [pendingConfirm, setPendingConfirm] =
    useState<PendingActiveConfirm | null>(null);
  const [activeRunId, setActiveRunId] = useState<string | null>(null);
  const [runPoll, setRunPoll] = useState<SecurityRunPollResponse | null>(null);
  const [recentRuns, setRecentRuns] = useState<SecurityRunInfo[]>([]);

  // Findings form
  const [findTitle, setFindTitle] = useState<string>("");
  const [findSeverity, setFindSeverity] = useState<string>("medium");
  const [findAsset, setFindAsset] = useState<string>("");
  const [findEvidence, setFindEvidence] = useState<string>("");
  const [findRepro, setFindRepro] = useState<string>("");
  const [findRemediation, setFindRemediation] = useState<string>("");

  // Tool custom path drafts
  const [toolPathDrafts, setToolPathDrafts] = useState<Record<string, string>>(
    {}
  );

  const selectedScope = useMemo(
    () => scopes.find((s) => s.id === selectedScopeId) ?? null,
    [scopes, selectedScopeId]
  );

  const loadAll = useCallback(async () => {
    try {
      const [toolList, scopeList, runList] = await Promise.all([
        nexusIpc.listSecurityTools(),
        nexusIpc.listSecurityScopes(),
        nexusIpc.listSecurityRuns(),
      ]);
      setTools(toolList);
      setScopes(scopeList);
      setRecentRuns(runList);

      const drafts: Record<string, string> = {};
      for (const t of toolList) {
        drafts[t.id] = t.customPath ?? "";
      }
      setToolPathDrafts(drafts);

      setSelectedScopeId((prev) => {
        if (prev && scopeList.some((s) => s.id === prev)) return prev;
        return scopeList[0]?.id ?? "";
      });
    } catch (err) {
      setErrorMsg(`Gagal memuat Security Lab: ${String(err)}`);
    }
  }, []);

  const loadScopeDetails = useCallback(async (sid: string) => {
    try {
      const [fList, aList] = await Promise.all([
        nexusIpc.listSecurityFindings(sid || null),
        nexusIpc.listSecurityAuditLogs(sid || null),
      ]);
      setFindings(fList);
      setAudits(aList);
    } catch (err) {
      setErrorMsg(String(err));
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    void loadScopeDetails(selectedScopeId);
  }, [loadScopeDetails, selectedScopeId]);

  useEffect(() => {
    if (!activeRunId) return;
    if (runPoll && runPoll.info.state !== "running") return;

    const timer = window.setInterval(async () => {
      try {
        const res = await nexusIpc.pollSecurityRun(activeRunId);
        setRunPoll(res);
        if (res.info.state !== "running") {
          void loadAll();
          void loadScopeDetails(selectedScopeId);
        }
      } catch {
        // Ignore transient poll error
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [activeRunId, loadAll, loadScopeDetails, runPoll, selectedScopeId]);

  const applyPreset = (preset: string) => {
    setLabProfile(preset);
    if (preset === "localhost") {
      setScopeName("Lab Lokal (Loopback)");
      setAuthType("owned_lab");
      setAuthRef("Owned local development & loopback test lab");
      setAllowlistText("127.0.0.1\nlocalhost\n::1");
      setExclusionsText("");
    } else if (preset === "docker_lab") {
      setScopeName("Container / Docker Lab");
      setAuthType("owned_lab");
      setAuthRef("Local isolated container lab (DVWA/Juice Shop/test app)");
      setAllowlistText("127.0.0.1\nlocalhost\n172.17.0.0/16");
      setExclusionsText("172.17.0.1");
    } else if (preset === "private_lan") {
      setScopeName("Jaringan Lab Privat RFC1918");
      setAuthType("written_authorization");
      setAuthRef("Lab privat terisolasi dengan izin tertulis pemilik target");
      setAllowlistText("192.168.56.0/24");
      setExclusionsText("192.168.56.1");
    }
  };

  const handleTogglePermittedTest = (id: string) => {
    setPermittedTests((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleCreateScope = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    try {
      const created = await nexusIpc.createSecurityScope({
        workspaceId: activeWorkspaceId,
        name: scopeName,
        labProfile,
        authorizationType: authType,
        authorizationRef: authRef,
        targetAllowlist: allowlistText.split("\n"),
        exclusions: exclusionsText.split("\n"),
        permittedTests,
        timeWindowStart: winStart,
        timeWindowEnd: winEnd,
        maxRatePerSec: maxRate,
        notes: scopeNotes,
      });
      setStatusMsg(`Scope keamanan '${created.name}' dibuat & dicatat ke audit log.`);
      await loadAll();
      setSelectedScopeId(created.id);
      await loadScopeDetails(created.id);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleDeleteScope = async (id: string) => {
    try {
      await nexusIpc.deleteSecurityScope(id);
      setStatusMsg("Scope dihapus (jejak audit tetap tersimpan).");
      await loadAll();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleRunHttpHeaders = async () => {
    if (!selectedScopeId) {
      setErrorMsg("Pilih atau buat Scope Otorisasi terlebih dahulu.");
      return;
    }
    setHttpLoading(true);
    setErrorMsg(null);
    try {
      const res = await nexusIpc.runPassiveHttpHeaders(selectedScopeId, httpUrl);
      setHttpReport(res);
      await loadScopeDetails(selectedScopeId);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setHttpLoading(false);
    }
  };

  const handleRunTlsCheck = async () => {
    if (!selectedScopeId) {
      setErrorMsg("Pilih atau buat Scope Otorisasi terlebih dahulu.");
      return;
    }
    setTlsLoading(true);
    setErrorMsg(null);
    try {
      const res = await nexusIpc.runPassiveTlsCheck(
        selectedScopeId,
        tlsHost,
        tlsPort
      );
      setTlsReport(res);
      await loadScopeDetails(selectedScopeId);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setTlsLoading(false);
    }
  };

  const handleConfirmAndExecuteActive = async () => {
    if (!pendingConfirm || !selectedScopeId) return;
    setErrorMsg(null);
    const req = pendingConfirm;
    setPendingConfirm(null);

    try {
      let info: SecurityRunInfo;
      if (req.kind === "nmap") {
        info = await nexusIpc.startNmapInventory({
          scopeId: selectedScopeId,
          target: req.target,
          profile: req.profile,
          customPorts: req.profile === "custom_ports" ? req.customPorts : null,
          confirmedByUser: true,
        });
      } else if (req.kind === "zap") {
        info = await nexusIpc.startZapBaseline({
          scopeId: selectedScopeId,
          targetUrl: req.targetUrl,
          confirmedByUser: true,
        });
      } else {
        info = await nexusIpc.startMitmproxyInspect({
          scopeId: selectedScopeId,
          listenPort: req.listenPort,
          durationSecs: req.durationSecs,
          confirmedByUser: true,
        });
      }
      setActiveRunId(info.runId);
      setRunPoll({ info, lines: [] });
      setStatusMsg(
        `Menjalankan ${info.tool} terhadap '${info.target}' (di bawah Job Object & Scope Gate).`
      );
      await loadScopeDetails(selectedScopeId);
    } catch (err) {
      setErrorMsg(String(err));
      await loadScopeDetails(selectedScopeId);
    }
  };

  const handleEmergencyStop = async () => {
    try {
      const stoppedCount = await nexusIpc.emergencyStopSecurity();
      setStatusMsg(
        `EMERGENCY STOP aktif: ${stoppedCount} proses keamanan dihentikan, ditambah task/capture aktif.`
      );
      await loadAll();
      await loadScopeDetails(selectedScopeId);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleSaveSuggestedFinding = async (title: string, asset: string) => {
    if (!selectedScopeId) return;
    try {
      await nexusIpc.createSecurityFinding({
        scopeId: selectedScopeId,
        title,
        severity: "low",
        status: "open",
        affectedAsset: asset,
        evidence: httpReport?.rawHeadersRedacted.slice(0, 600) ?? "",
        reproductionNotes: `Passive HTTP header inspection pada ${asset}`,
        remediation:
          "Tambahkan security header HTTP yang direkomendasikan dan minimalisir header server banner.",
      });
      setStatusMsg("Temuan disimpan ke daftar Findings.");
      await loadScopeDetails(selectedScopeId);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleCreateFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedScopeId) {
      setErrorMsg("Pilih scope terlebih dahulu sebelum mencatat finding.");
      return;
    }
    try {
      await nexusIpc.createSecurityFinding({
        scopeId: selectedScopeId,
        title: findTitle,
        severity: findSeverity,
        status: "open",
        affectedAsset: findAsset,
        evidence: findEvidence,
        reproductionNotes: findRepro,
        remediation: findRemediation,
      });
      setFindTitle("");
      setFindAsset("");
      setFindEvidence("");
      setFindRepro("");
      setFindRemediation("");
      setStatusMsg("Finding baru tercatat (rahasia otomatis disensor).");
      await loadScopeDetails(selectedScopeId);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleExportReport = async () => {
    if (!selectedScopeId) return;
    try {
      const path = await nexusIpc.exportSecurityReport(selectedScopeId);
      setStatusMsg(`Laporan keamanan Markdown diekspor ke: ${path}`);
      await loadScopeDetails(selectedScopeId);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleSaveToolPath = async (toolId: string) => {
    try {
      const updated = await nexusIpc.setSecurityToolPath(
        toolId,
        toolPathDrafts[toolId] ?? ""
      );
      setTools(updated);
      setStatusMsg(`Path custom untuk '${toolId}' diperbarui.`);
      await loadScopeDetails(selectedScopeId);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const nmapTool = tools.find((t) => t.id === "nmap");
  const zapTool = tools.find((t) => t.id === "zap");
  const mitmTool = tools.find((t) => t.id === "mitmproxy");

  return (
    <section className="flex min-h-0 flex-1 flex-col bg-zinc-950">
      {/* Top Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-zinc-900/60 px-4 py-2.5">
        <div className="flex items-center gap-3">
          <ShieldCheck className="h-4 w-4 text-emerald-400" />
          <div>
            <h1 className="text-sm font-semibold text-zinc-100">
              Authorized Cybersecurity Lab & Assessment Workspace
            </h1>
            <p className="text-[11px] text-zinc-400">
              Pengujian defensif & lab terotorisasi saja · Wajib Scope + Allowlist + Audit Trail (tanpa fitur bypass scope atau eksploitasi).
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selectedScopeId}
            onChange={(e) => setSelectedScopeId(e.target.value)}
            className="max-w-56 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-100"
          >
            <option value="">-- Pilih Scope Aktif --</option>
            {scopes.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.labProfile})
              </option>
            ))}
          </select>

          <button
            onClick={() => void handleEmergencyStop()}
            className="flex items-center gap-1.5 rounded-md border border-red-700 bg-red-600/90 px-3 py-1 text-xs font-semibold text-white hover:bg-red-500"
            title="Hentikan paksa seluruh run keamanan, capture & task aktif melalui Windows Job Object"
          >
            <Square className="h-3.5 w-3.5" />
            Emergency Stop
          </button>
        </div>
      </div>

      {/* Sub-navigation & safety reminder */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 bg-zinc-900/30 px-4 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {[
            { id: "scopes", label: "1. Scope & Otorisasi" },
            { id: "inspect", label: "2. Inspeksi & Adapters" },
            { id: "findings", label: `3. Findings (${findings.length})` },
            { id: "tools", label: "4. Tools & Paths" },
            { id: "audit", label: `5. Audit Trail (${audits.length})` },
          ].map((item) => (
            <button
              key={item.id}
              onClick={() => setSubTab(item.id as SecuritySubTab)}
              className={`rounded-md px-3 py-1 text-xs font-medium ${
                subTab === item.id
                  ? "bg-sky-500 text-zinc-950"
                  : "border border-zinc-700 bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
        <span className="text-[11px] text-zinc-500">
          Catatan: Perintah manual di terminal mentah tetap tunduk pada izin OS akun Windows Anda; Scope Gate melindungi modul NEXUS.
        </span>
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

      {/* Confirmation Banner for Active Tools */}
      {pendingConfirm && selectedScope && (
        <div className="border-b border-amber-700/60 bg-amber-950/40 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2 font-semibold text-amber-200">
                <ShieldAlert className="h-4 w-4 text-amber-400" />
                Konfirmasi Eksplisit Diperlukan Sebelum Menjalankan Pengujian Aktif
              </div>
              <div className="text-zinc-200">
                Scope: <strong>{selectedScope.name}</strong> · Allowlist:{" "}
                <code>{selectedScope.targetAllowlist.join(", ")}</code> · Rate
                Cap: <code>{selectedScope.maxRatePerSec}/s</code> · Pengecualian:{" "}
                <code>
                  {selectedScope.exclusions.length > 0
                    ? selectedScope.exclusions.join(", ")
                    : "tidak ada"}
                </code>
              </div>
              <div className="text-amber-300">
                {pendingConfirm.kind === "nmap" &&
                  `Aksi: Nmap (${pendingConfirm.profile}) ke target "${pendingConfirm.target}"`}
                {pendingConfirm.kind === "zap" &&
                  `Aksi: OWASP ZAP Quick Baseline ke URL "${pendingConfirm.targetUrl}"`}
                {pendingConfirm.kind === "mitmproxy" &&
                  `Aksi: mitmdump proxy lokal pada 127.0.0.1:${pendingConfirm.listenPort} selama maks ${pendingConfirm.durationSecs} detik`}
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => void handleConfirmAndExecuteActive()}
                className="rounded bg-amber-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-amber-400"
              >
                Konfirmasi & Jalankan
              </button>
              <button
                onClick={() => setPendingConfirm(null)}
                className="rounded border border-zinc-700 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300"
              >
                Batal
              </button>
            </div>
          </div>
        </div>
      )}

      {/* TAB 1: Scopes & Authorization */}
      {subTab === "scopes" && (
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 overflow-y-auto p-4 lg:grid-cols-2">
          <form
            onSubmit={(e) => void handleCreateScope(e)}
            className="space-y-3 rounded-lg border border-zinc-800 bg-zinc-900/40 p-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-zinc-100">
                Buat Scope & Deklarasi Otorisasi
              </h2>
              <div className="flex gap-1.5">
                {[
                  { id: "localhost", label: "Localhost" },
                  { id: "docker_lab", label: "Docker Lab" },
                  { id: "private_lan", label: "Private LAN" },
                ].map((pr) => (
                  <button
                    key={pr.id}
                    type="button"
                    onClick={() => applyPreset(pr.id)}
                    className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 text-[11px] text-zinc-300 hover:bg-zinc-800"
                  >
                    Preset {pr.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div>
                <label className="text-[11px] text-zinc-400">Nama Scope</label>
                <input
                  value={scopeName}
                  onChange={(e) => setScopeName(e.target.value)}
                  className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
                />
              </div>
              <div>
                <label className="text-[11px] text-zinc-400">Tipe Otorisasi</label>
                <select
                  value={authType}
                  onChange={(e) => setAuthType(e.target.value)}
                  className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
                >
                  <option value="owned_lab">Owned Lab / Milik Sendiri</option>
                  <option value="written_authorization">
                    Written Authorization / Izin Tertulis
                  </option>
                </select>
              </div>
            </div>

            <div>
              <label className="text-[11px] text-zinc-400">
                Bukti / Referensi Otorisasi (Wajib)
              </label>
              <input
                value={authRef}
                onChange={(e) => setAuthRef(e.target.value)}
                placeholder="Misal: Lab docker pribadi atau nomor izin/surat tugas"
                className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
              />
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div>
                <label className="text-[11px] text-zinc-400">
                  Allowlist Target (1 host/IP/CIDR per baris)
                </label>
                <textarea
                  rows={3}
                  value={allowlistText}
                  onChange={(e) => setAllowlistText(e.target.value)}
                  className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 p-2 font-mono text-xs text-zinc-100"
                />
              </div>
              <div>
                <label className="text-[11px] text-zinc-400">
                  Exclusions / Target Terlarang (Opsional)
                </label>
                <textarea
                  rows={3}
                  value={exclusionsText}
                  onChange={(e) => setExclusionsText(e.target.value)}
                  placeholder="IP gateway/host yang wajib dilewati..."
                  className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 p-2 font-mono text-xs text-zinc-100"
                />
              </div>
            </div>

            <div>
              <label className="text-[11px] text-zinc-400">
                Jenis Pengujian Diizinkan
              </label>
              <div className="mt-1 grid grid-cols-1 gap-1 sm:grid-cols-2">
                {TEST_OPTIONS.map((opt) => (
                  <label
                    key={opt.id}
                    className="flex items-center gap-2 rounded border border-zinc-800 bg-zinc-950/70 px-2.5 py-1 text-xs text-zinc-200"
                  >
                    <input
                      type="checkbox"
                      checked={permittedTests.includes(opt.id)}
                      onChange={() => handleTogglePermittedTest(opt.id)}
                      className="accent-sky-500"
                    />
                    {opt.label}
                  </label>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <div>
                <label className="text-[11px] text-zinc-400">
                  Mulai Window (RFC3339)
                </label>
                <input
                  value={winStart}
                  onChange={(e) => setWinStart(e.target.value)}
                  className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2 py-1 font-mono text-[11px] text-zinc-100"
                />
              </div>
              <div>
                <label className="text-[11px] text-zinc-400">
                  Selesai Window (RFC3339)
                </label>
                <input
                  value={winEnd}
                  onChange={(e) => setWinEnd(e.target.value)}
                  className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2 py-1 font-mono text-[11px] text-zinc-100"
                />
              </div>
              <div>
                <label className="text-[11px] text-zinc-400">
                  Rate Limit (1–20/s)
                </label>
                <input
                  type="number"
                  min={1}
                  max={20}
                  value={maxRate}
                  onChange={(e) => setMaxRate(Number(e.target.value))}
                  className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100"
                />
              </div>
            </div>

            <div>
              <label className="text-[11px] text-zinc-400">Catatan Scope</label>
              <input
                value={scopeNotes}
                onChange={(e) => setScopeNotes(e.target.value)}
                className="mt-1 w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-100"
              />
            </div>

            <button
              type="submit"
              className="flex items-center gap-1.5 rounded bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400"
            >
              <Lock className="h-3.5 w-3.5" />
              Simpan Scope Terotorisasi
            </button>
          </form>

          <div className="space-y-3">
            <h2 className="text-sm font-semibold text-zinc-100">
              Daftar Scope Tersimpan ({scopes.length})
            </h2>
            {scopes.length === 0 ? (
              <div className="rounded-lg border border-dashed border-zinc-800 p-6 text-center text-xs text-zinc-500">
                Belum ada Scope Otorisasi. Simpan scope di sebelah kiri agar inspeksi pasif & adapter dapat dijalankan.
              </div>
            ) : (
              scopes.map((s) => {
                const isSel = s.id === selectedScopeId;
                return (
                  <div
                    key={s.id}
                    onClick={() => setSelectedScopeId(s.id)}
                    className={`cursor-pointer rounded-lg border p-3.5 transition ${
                      isSel
                        ? "border-sky-500/70 bg-zinc-900"
                        : "border-zinc-800 bg-zinc-900/40 hover:bg-zinc-900/70"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold text-zinc-100">
                          {s.name}
                        </span>
                        <span className="rounded bg-zinc-800 px-2 py-0.5 text-[10px] text-sky-300">
                          {s.labProfile}
                        </span>
                      </div>
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          void handleDeleteScope(s.id);
                        }}
                        className="text-zinc-500 hover:text-red-400"
                        title="Hapus scope"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                    <div className="mt-1 text-xs text-zinc-400">
                      Otorisasi: <strong className="text-zinc-300">{s.authorizationType}</strong> —{" "}
                      {s.authorizationRef}
                    </div>
                    <div className="mt-1.5 font-mono text-[11px] text-emerald-300">
                      Allow: {s.targetAllowlist.join(", ")}
                    </div>
                    {s.exclusions.length > 0 && (
                      <div className="font-mono text-[11px] text-red-300">
                        Exclusions: {s.exclusions.join(", ")}
                      </div>
                    )}
                    <div className="mt-1.5 text-[10px] text-zinc-500">
                      Izin: {s.permittedTests.join(", ")} · Max Rate: {s.maxRatePerSec}/s
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* TAB 2: Passive Inspection + Active Tool Adapters */}
      {subTab === "inspect" && (
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 overflow-y-auto p-4 lg:grid-cols-2">
          {/* Passive Left Column */}
          <div className="space-y-4">
            {/* Passive HTTP Security Headers */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4">
              <div className="mb-2 flex items-center justify-between">
                <h2 className="text-xs font-semibold text-zinc-100">
                  Inspeksi Pasif: HTTP Security Headers (curl.exe)
                </h2>
                <span className="rounded bg-emerald-950/70 px-2 py-0.5 text-[10px] text-emerald-300">
                  Default Low-Impact
                </span>
              </div>
              <div className="flex gap-2">
                <input
                  value={httpUrl}
                  onChange={(e) => setHttpUrl(e.target.value)}
                  placeholder="http://127.0.0.1:8080/"
                  className="min-w-0 flex-1 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
                />
                <button
                  onClick={() => void handleRunHttpHeaders()}
                  disabled={!selectedScopeId || httpLoading}
                  className="rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
                >
                  {httpLoading ? "Memeriksa..." : "Periksa Headers"}
                </button>
              </div>

              {httpReport && (
                <div className="mt-3 space-y-2">
                  <div className="text-xs text-zinc-300">
                    Status: <code className="text-sky-300">{httpReport.statusLine || "-"}</code>
                    {httpReport.serverBanner && (
                      <span>
                        {" "}
                        · Banner: <code className="text-amber-300">{httpReport.serverBanner}</code>
                      </span>
                    )}
                  </div>
                  <div className="space-y-1">
                    {httpReport.headerChecks.map((hc) => (
                      <div
                        key={hc.headerName}
                        className="flex items-start justify-between gap-2 rounded border border-zinc-800 bg-zinc-950/80 px-2.5 py-1.5 text-xs"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="font-mono text-zinc-200">{hc.headerName}</div>
                          <div className="text-[11px] text-zinc-400">
                            {hc.present ? hc.valueRedacted : hc.recommendation}
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] ${
                            hc.present
                              ? "bg-emerald-950/70 text-emerald-300"
                              : "bg-amber-950/70 text-amber-300"
                          }`}
                        >
                          {hc.present ? "ADA" : "KOSONG"}
                        </span>
                      </div>
                    ))}
                  </div>
                  {httpReport.suggestedFindings.length > 0 && (
                    <div className="space-y-1 rounded border border-zinc-800 bg-zinc-950/60 p-2.5">
                      <div className="text-[11px] font-semibold text-amber-300">
                        Saran Temuan ({httpReport.suggestedFindings.length})
                      </div>
                      {httpReport.suggestedFindings.map((sg) => (
                        <div
                          key={sg}
                          className="flex items-center justify-between gap-2 text-xs text-zinc-300"
                        >
                          <span className="min-w-0 flex-1 truncate">{sg}</span>
                          <button
                            onClick={() =>
                              void handleSaveSuggestedFinding(
                                sg,
                                httpReport.targetUrl
                              )
                            }
                            className="shrink-0 rounded border border-zinc-700 bg-zinc-900 px-2 py-0.5 text-[11px] text-sky-300 hover:bg-zinc-800"
                          >
                            + Simpan Finding
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Passive TLS Certificate Check */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4">
              <div className="mb-2 flex items-center justify-between">
                <h2 className="text-xs font-semibold text-zinc-100">
                  Inspeksi Pasif: Sertifikat TLS/SSL (OpenSSL)
                </h2>
              </div>
              <div className="flex gap-2">
                <input
                  value={tlsHost}
                  onChange={(e) => setTlsHost(e.target.value)}
                  placeholder="localhost"
                  className="min-w-0 flex-1 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
                />
                <input
                  type="number"
                  value={tlsPort}
                  onChange={(e) => setTlsPort(Number(e.target.value))}
                  className="w-20 rounded border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-100"
                />
                <button
                  onClick={() => void handleRunTlsCheck()}
                  disabled={!selectedScopeId || tlsLoading}
                  className="rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
                >
                  {tlsLoading ? "Memeriksa..." : "Cek TLS"}
                </button>
              </div>
              {tlsReport && (
                <div className="mt-3 space-y-1.5 text-xs">
                  <div className="font-mono text-sky-300">
                    {tlsReport.protocolSummary}
                  </div>
                  {tlsReport.subject && (
                    <div className="text-zinc-300">Subject: {tlsReport.subject}</div>
                  )}
                  {tlsReport.issuer && (
                    <div className="text-zinc-400">Issuer: {tlsReport.issuer}</div>
                  )}
                  {tlsReport.notAfter && (
                    <div className="text-zinc-400">
                      Valid: {tlsReport.notBefore} → {tlsReport.notAfter}
                    </div>
                  )}
                  <pre className="max-h-36 overflow-auto rounded bg-zinc-950 p-2 font-mono text-[11px] text-zinc-400 whitespace-pre-wrap">
                    {tlsReport.rawSummary}
                  </pre>
                </div>
              )}
            </div>
          </div>

          {/* Active Adapters Right Column */}
          <div className="space-y-4">
            {/* Nmap Authorized Inventory */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4">
              <div className="mb-2 flex items-center justify-between">
                <h2 className="text-xs font-semibold text-zinc-100">
                  Nmap Authorized Inventory
                </h2>
                <span
                  className={`rounded px-2 py-0.5 text-[10px] ${
                    nmapTool?.available
                      ? "bg-emerald-950/70 text-emerald-300"
                      : "bg-amber-950/70 text-amber-300"
                  }`}
                >
                  {nmapTool?.available ? "Terpasang" : "Belum Terpasang"}
                </span>
              </div>
              {!nmapTool?.available ? (
                <div className="rounded border border-zinc-800 bg-zinc-950/80 p-2.5 text-xs text-zinc-400">
                  {nmapTool?.statusNote} Perintah manual: <code>{nmapTool?.installWinget}</code>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex flex-wrap gap-2">
                    <input
                      value={nmapTarget}
                      onChange={(e) => setNmapTarget(e.target.value)}
                      placeholder="Target di allowlist..."
                      className="min-w-0 flex-1 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-100"
                    />
                    <select
                      value={nmapProfile}
                      onChange={(e) => setNmapProfile(e.target.value)}
                      className="rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-200"
                    >
                      <option value="host_discovery">Host Discovery (-sn)</option>
                      <option value="safe_service_top20">Top 20 Ports (-sT -sV)</option>
                      <option value="safe_service_top100">Top 100 Ports (-sT -sV)</option>
                      <option value="custom_ports">Custom Ports</option>
                    </select>
                  </div>
                  {nmapProfile === "custom_ports" && (
                    <input
                      value={nmapCustomPorts}
                      onChange={(e) => setNmapCustomPorts(e.target.value)}
                      placeholder="80,443,8080-8090"
                      className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 font-mono text-xs text-zinc-100"
                    />
                  )}
                  <button
                    onClick={() =>
                      setPendingConfirm({
                        kind: "nmap",
                        target: nmapTarget,
                        profile: nmapProfile,
                        customPorts: nmapCustomPorts,
                      })
                    }
                    disabled={!selectedScopeId}
                    className="flex items-center gap-1 rounded bg-amber-500 px-3 py-1 text-xs font-semibold text-zinc-950 hover:bg-amber-400 disabled:opacity-40"
                  >
                    <Play className="h-3.5 w-3.5" />
                    Minta Konfirmasi & Scan Nmap
                  </button>
                </div>
              )}
            </div>

            {/* OWASP ZAP Baseline & mitmproxy */}
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3.5">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-xs font-semibold text-zinc-100">OWASP ZAP</span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] ${
                      zapTool?.available
                        ? "bg-emerald-950/70 text-emerald-300"
                        : "bg-amber-950/70 text-amber-300"
                    }`}
                  >
                    {zapTool?.available ? "Siap" : "Belum Ada"}
                  </span>
                </div>
                {!zapTool?.available ? (
                  <div className="text-[11px] text-zinc-400">
                    Pasang manual: <code>{zapTool?.installWinget}</code>
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    <input
                      value={zapTargetUrl}
                      onChange={(e) => setZapTargetUrl(e.target.value)}
                      className="w-full rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100"
                    />
                    <button
                      onClick={() =>
                        setPendingConfirm({ kind: "zap", targetUrl: zapTargetUrl })
                      }
                      disabled={!selectedScopeId}
                      className="w-full rounded bg-amber-500 px-2.5 py-1 text-xs font-semibold text-zinc-950 disabled:opacity-40"
                    >
                      Jalankan ZAP Baseline
                    </button>
                  </div>
                )}
              </div>

              <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3.5">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-xs font-semibold text-zinc-100">mitmproxy</span>
                  <span
                    className={`rounded px-1.5 py-0.5 text-[10px] ${
                      mitmTool?.available
                        ? "bg-emerald-950/70 text-emerald-300"
                        : "bg-amber-950/70 text-amber-300"
                    }`}
                  >
                    {mitmTool?.available ? "Siap" : "Belum Ada"}
                  </span>
                </div>
                {!mitmTool?.available ? (
                  <div className="text-[11px] text-zinc-400">
                    Pasang manual: <code>{mitmTool?.installWinget}</code>
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    <div className="flex gap-1.5">
                      <input
                        type="number"
                        value={mitmPort}
                        onChange={(e) => setMitmPort(Number(e.target.value))}
                        className="w-20 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100"
                      />
                      <input
                        type="number"
                        value={mitmDuration}
                        onChange={(e) => setMitmDuration(Number(e.target.value))}
                        className="w-20 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100"
                      />
                    </div>
                    <button
                      onClick={() =>
                        setPendingConfirm({
                          kind: "mitmproxy",
                          listenPort: mitmPort,
                          durationSecs: mitmDuration,
                        })
                      }
                      disabled={!selectedScopeId}
                      className="w-full rounded bg-amber-500 px-2.5 py-1 text-xs font-semibold text-zinc-950 disabled:opacity-40"
                    >
                      Mulai Proxy Lokal
                    </button>
                  </div>
                )}
              </div>
            </div>

            {/* Active / Recent Run Stream */}
            <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-4">
              <div className="mb-2 flex items-center justify-between">
                <span className="flex items-center gap-1.5 text-xs font-semibold text-zinc-200">
                  <Activity className="h-3.5 w-3.5 text-sky-400" />
                  Eksekusi Tool Terotorisasi ({recentRuns.length})
                </span>
                {runPoll?.info.state === "running" && (
                  <button
                    onClick={() =>
                      void nexusIpc.stopSecurityRun(runPoll.info.runId)
                    }
                    className="rounded bg-red-600 px-2.5 py-1 text-xs font-semibold text-white"
                  >
                    Stop Run
                  </button>
                )}
              </div>
              {runPoll ? (
                <div className="space-y-2">
                  <div className="text-xs text-zinc-300">
                    Tool: <strong>{runPoll.info.tool}</strong> · Target:{" "}
                    <code>{runPoll.info.target}</code> · Status:{" "}
                    <strong className="text-sky-300">{runPoll.info.state}</strong>
                  </div>
                  <pre className="max-h-48 overflow-auto rounded bg-zinc-950 p-2 font-mono text-[11px] text-zinc-300">
                    {runPoll.lines.join("\n") || "(Menunggu output...)"}
                  </pre>
                </div>
              ) : (
                <div className="text-xs text-zinc-500">
                  Belum ada run aktif. Run yang dijalankan akan tampil real-time di sini.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Findings & Markdown Report */}
      {subTab === "findings" && (
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 overflow-y-auto p-4 lg:grid-cols-2">
          <form
            onSubmit={(e) => void handleCreateFinding(e)}
            className="space-y-2.5 rounded-lg border border-zinc-800 bg-zinc-900/40 p-4"
          >
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-zinc-100">
                Catat Temuan Keamanan (Finding)
              </h2>
              <button
                type="button"
                onClick={() => void handleExportReport()}
                disabled={!selectedScopeId}
                className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
              >
                <Download className="h-3.5 w-3.5" />
                Ekspor Laporan MD
              </button>
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input
                value={findTitle}
                onChange={(e) => setFindTitle(e.target.value)}
                placeholder="Judul temuan..."
                className="sm:col-span-2 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
              />
              <select
                value={findSeverity}
                onChange={(e) => setFindSeverity(e.target.value)}
                className="rounded border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-100"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>

            <input
              value={findAsset}
              onChange={(e) => setFindAsset(e.target.value)}
              placeholder="Aset terdampak (mis. http://127.0.0.1:8080/login)"
              className="w-full rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
            />
            <textarea
              rows={2}
              value={findEvidence}
              onChange={(e) => setFindEvidence(e.target.value)}
              placeholder="Bukti / respons header (rahasia otomatis disensor)..."
              className="w-full rounded border border-zinc-700 bg-zinc-950 p-2 font-mono text-xs text-zinc-100"
            />
            <textarea
              rows={2}
              value={findRepro}
              onChange={(e) => setFindRepro(e.target.value)}
              placeholder="Catatan reproduksi defensif..."
              className="w-full rounded border border-zinc-700 bg-zinc-950 p-2 text-xs text-zinc-100"
            />
            <textarea
              rows={2}
              value={findRemediation}
              onChange={(e) => setFindRemediation(e.target.value)}
              placeholder="Rekomendasi perbaikan / remediasi..."
              className="w-full rounded border border-zinc-700 bg-zinc-950 p-2 text-xs text-zinc-100"
            />
            <button
              type="submit"
              disabled={!selectedScopeId}
              className="flex items-center gap-1 rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
            >
              <Plus className="h-3.5 w-3.5" />
              Simpan Finding
            </button>
          </form>

          <div className="space-y-2.5">
            <h2 className="text-sm font-semibold text-zinc-100">
              Daftar Findings Scope Ini ({findings.length})
            </h2>
            {findings.length === 0 ? (
              <div className="rounded-lg border border-dashed border-zinc-800 p-6 text-center text-xs text-zinc-500">
                Belum ada finding pada scope terpilih.
              </div>
            ) : (
              findings.map((f) => (
                <div
                  key={f.id}
                  className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span
                        className={`rounded border px-1.5 py-0 text-[10px] uppercase ${severityPillClass(
                          f.severity
                        )}`}
                      >
                        {f.severity}
                      </span>
                      <span className="font-semibold text-zinc-100">
                        {f.title}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <select
                        value={f.status}
                        onChange={(e) =>
                          void nexusIpc
                            .updateSecurityFindingStatus(f.id, e.target.value)
                            .then(() => loadScopeDetails(selectedScopeId))
                        }
                        className="rounded border border-zinc-700 bg-zinc-950 px-1.5 py-0.5 text-[11px] text-zinc-200"
                      >
                        <option value="open">open</option>
                        <option value="verified">verified</option>
                        <option value="mitigated">mitigated</option>
                        <option value="accepted">accepted</option>
                      </select>
                      <button
                        onClick={() =>
                          void nexusIpc
                            .deleteSecurityFinding(f.id)
                            .then(() => loadScopeDetails(selectedScopeId))
                        }
                        className="text-zinc-500 hover:text-red-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-sky-300">
                    Aset: {f.affectedAsset}
                  </div>
                  {f.evidence && (
                    <div className="mt-1 rounded bg-zinc-950 p-1.5 font-mono text-[11px] text-zinc-400">
                      {f.evidence}
                    </div>
                  )}
                  {f.remediation && (
                    <div className="mt-1 text-zinc-300">
                      Remediasi: {f.remediation}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* TAB 4: Tool & Dependency Manager */}
      {subTab === "tools" && (
        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Tool & Dependency Manager (Deteksi Nyata & Path Kustom)
              </h2>
              <p className="text-xs text-zinc-400">
                NEXUS tidak pernah menginstal driver/biner secara diam-diam atau menaikkan hak Administrator tanpa persetujuan.
              </p>
            </div>
            <button
              onClick={() => void loadAll()}
              className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Pindai Ulang
            </button>
          </div>

          {tools.map((t) => {
            const canCustomize = ["nmap", "zap", "mitmproxy"].includes(t.id);
            return (
              <div
                key={t.id}
                className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-3.5 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    {t.available ? (
                      <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                    ) : (
                      <AlertTriangle className="h-4 w-4 text-amber-400" />
                    )}
                    <span className="font-semibold text-zinc-100">{t.name}</span>
                    <span className="rounded bg-zinc-800 px-2 py-0.5 text-[10px] text-zinc-300">
                      {t.category}
                    </span>
                  </div>
                  <span
                    className={
                      t.available ? "text-emerald-400" : "text-amber-300"
                    }
                  >
                    {t.available ? "Tersedia" : "Tidak Terpasang"}
                  </span>
                </div>
                <div className="mt-1 font-mono text-[11px] text-zinc-400">
                  Path: {t.path ?? "-"} {t.version ? `· ${t.version}` : ""}
                </div>
                <div className="mt-1 text-zinc-400">{t.statusNote}</div>
                <div className="mt-1 text-[11px] text-zinc-500">
                  Hak akses: {t.privilegesNote} · WinGet:{" "}
                  <code>{t.installWinget}</code> · Scoop: <code>{t.installScoop}</code>
                </div>
                {canCustomize && (
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <Wrench className="h-3.5 w-3.5 text-zinc-500" />
                    <input
                      value={toolPathDrafts[t.id] ?? ""}
                      onChange={(e) =>
                        setToolPathDrafts((prev) => ({
                          ...prev,
                          [t.id]: e.target.value,
                        }))
                      }
                      placeholder={`Path kustom ${t.id} (kosongkan untuk otomatis)...`}
                      className="min-w-64 flex-1 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 font-mono text-xs text-zinc-100"
                    />
                    <button
                      onClick={() => void handleSaveToolPath(t.id)}
                      className="rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
                    >
                      Simpan Path
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* TAB 5: Security Audit Trail */}
      {subTab === "audit" && (
        <div className="flex min-h-0 flex-1 flex-col p-4">
          <div className="mb-2 flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs text-zinc-300">
              <FileText className="h-4 w-4 text-sky-400" />
              Jejak audit teredaksi untuk pembuatan scope, konfirmasi aktif, pemblokiran target & ekspor laporan.
            </div>
            <button
              onClick={() => void loadScopeDetails(selectedScopeId)}
              className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-200"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh Audit
            </button>
          </div>
          <div className="min-h-0 flex-1 overflow-auto rounded-lg border border-zinc-800">
            <table className="w-full border-collapse text-left font-mono text-xs">
              <thead className="sticky top-0 bg-zinc-900 text-[11px] text-zinc-400">
                <tr>
                  <th className="border-b border-zinc-800 px-3 py-2">Waktu</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Aksi</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Tool</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Target</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Konf</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Hasil</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {audits.map((a) => (
                  <tr key={a.id} className="hover:bg-zinc-900/40">
                    <td className="px-3 py-1.5 text-zinc-500">{a.createdAt}</td>
                    <td className="px-3 py-1.5 text-sky-300">{a.action}</td>
                    <td className="px-3 py-1.5 text-zinc-200">{a.tool}</td>
                    <td className="px-3 py-1.5 text-zinc-300">{a.target}</td>
                    <td className="px-3 py-1.5 text-zinc-300">
                      {a.confirmedByUser ? "Ya" : "Tidak"}
                    </td>
                    <td
                      className={`px-3 py-1.5 ${
                        a.action === "tool_blocked"
                          ? "text-red-400"
                          : "text-emerald-300"
                      }`}
                    >
                      {a.outcome}
                    </td>
                    <td className="px-3 py-1.5 text-zinc-400">
                      {a.detailsRedacted}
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
