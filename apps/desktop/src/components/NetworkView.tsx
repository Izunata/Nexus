import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Globe,
  Network,
  Play,
  Plus,
  RefreshCw,
  Square,
  Wifi,
} from "lucide-react";
import {
  CaptureFileEntry,
  CapturePollResponse,
  DiagnosticResult,
  DnsLookupResult,
  NetworkAdapter,
  NetworkPortEntry,
  nexusIpc,
  PcapInspectionResult,
  TSharkStatus,
} from "../lib/ipc";

type NetworkTab = "adapters" | "ports" | "diagnostics" | "tshark";

function formatLinkSpeed(bps: number): string {
  if (!bps || bps >= Number.MAX_SAFE_INTEGER) return "-";
  if (bps >= 1_000_000_000) return `${(bps / 1_000_000_000).toFixed(2)} Gbps`;
  if (bps >= 1_000_000) return `${(bps / 1_000_000).toFixed(0)} Mbps`;
  if (bps >= 1_000) return `${(bps / 1_000).toFixed(0)} Kbps`;
  return `${bps} bps`;
}

export function NetworkView() {
  const [tab, setTab] = useState<NetworkTab>("adapters");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  // Adapters
  const [adapters, setAdapters] = useState<NetworkAdapter[]>([]);
  const [onlyUpAdapters, setOnlyUpAdapters] = useState<boolean>(false);
  const [loadingAdapters, setLoadingAdapters] = useState<boolean>(false);

  // Ports
  const [ports, setPorts] = useState<NetworkPortEntry[]>([]);
  const [portFilterText, setPortFilterText] = useState<string>("");
  const [onlyListening, setOnlyListening] = useState<boolean>(false);
  const [protoFilter, setProtoFilter] = useState<"ALL" | "TCP" | "UDP">("ALL");
  const [loadingPorts, setLoadingPorts] = useState<boolean>(false);

  // Diagnostics
  const [diagTarget, setDiagTarget] = useState<string>("127.0.0.1");
  const [diagRunning, setDiagRunning] = useState<boolean>(false);
  const [diagResult, setDiagResult] = useState<DiagnosticResult | null>(null);
  const [dnsResult, setDnsResult] = useState<DnsLookupResult | null>(null);

  // TShark & PCAP
  const [tsharkStatus, setTsharkStatus] = useState<TSharkStatus | null>(null);
  const [captureFiles, setCaptureFiles] = useState<CaptureFileEntry[]>([]);
  const [selectedPcapPath, setSelectedPcapPath] = useState<string>("");
  const [customPcapPath, setCustomPcapPath] = useState<string>("");
  const [pcapFilter, setPcapFilter] = useState<string>("");
  const [pcapMaxPackets, setPcapMaxPackets] = useState<number>(250);
  const [pcapResult, setPcapResult] = useState<PcapInspectionResult | null>(
    null
  );
  const [pcapLoading, setPcapLoading] = useState<boolean>(false);
  const [showPhs, setShowPhs] = useState<boolean>(false);

  // Live capture
  const [captureIface, setCaptureIface] = useState<string>("");
  const [captureFilter, setCaptureFilter] = useState<string>("");
  const [captureDuration, setCaptureDuration] = useState<number>(30);
  const [activeCaptureId, setActiveCaptureId] = useState<string | null>(null);
  const [capturePoll, setCapturePoll] = useState<CapturePollResponse | null>(
    null
  );

  const loadAdapters = useCallback(async () => {
    setLoadingAdapters(true);
    setErrorMsg(null);
    try {
      const list = await nexusIpc.listNetworkAdapters();
      setAdapters(list);
    } catch (err) {
      setErrorMsg(`Gagal membaca adapter jaringan: ${String(err)}`);
    } finally {
      setLoadingAdapters(false);
    }
  }, []);

  const loadPorts = useCallback(async () => {
    setLoadingPorts(true);
    setErrorMsg(null);
    try {
      const list = await nexusIpc.listNetworkPorts();
      setPorts(list);
    } catch (err) {
      setErrorMsg(`Gagal membaca tabel port Win32: ${String(err)}`);
    } finally {
      setLoadingPorts(false);
    }
  }, []);

  const loadTsharkInfo = useCallback(async () => {
    try {
      const [status, files] = await Promise.all([
        nexusIpc.getTsharkStatus(),
        nexusIpc.listCaptureFiles(),
      ]);
      setTsharkStatus(status);
      setCaptureFiles(files);
      if (status.interfaces.length > 0) {
        setCaptureIface((prev) => prev || status.interfaces[0].name);
      }
      if (files.length > 0) {
        setSelectedPcapPath((prev) => prev || files[0].path);
      }
    } catch (err) {
      setErrorMsg(`Gagal memeriksa status TShark: ${String(err)}`);
    }
  }, []);

  useEffect(() => {
    if (tab === "adapters") void loadAdapters();
    else if (tab === "ports") void loadPorts();
    else if (tab === "tshark") void loadTsharkInfo();
  }, [loadAdapters, loadPorts, loadTsharkInfo, tab]);

  useEffect(() => {
    if (!activeCaptureId) return;
    if (capturePoll && capturePoll.info.state !== "running") return;

    const timer = window.setInterval(async () => {
      try {
        const res = await nexusIpc.pollTsharkCapture(activeCaptureId);
        setCapturePoll(res);
        if (res.info.state !== "running") {
          setSelectedPcapPath(res.info.outputPath);
          void loadTsharkInfo();
        }
      } catch {
        // Ignore transient poll error
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [activeCaptureId, capturePoll, loadTsharkInfo]);

  const visibleAdapters = useMemo(() => {
    return onlyUpAdapters ? adapters.filter((a) => a.status === "Up") : adapters;
  }, [adapters, onlyUpAdapters]);

  const visiblePorts = useMemo(() => {
    const q = portFilterText.trim().toLowerCase();
    return ports.filter((p) => {
      if (onlyListening && p.state !== "LISTEN") return false;
      if (protoFilter === "TCP" && !p.protocol.startsWith("TCP")) return false;
      if (protoFilter === "UDP" && !p.protocol.startsWith("UDP")) return false;
      if (!q) return true;
      return (
        String(p.localPort).includes(q) ||
        String(p.pid).includes(q) ||
        p.localAddress.toLowerCase().includes(q) ||
        (p.remoteAddress ?? "").toLowerCase().includes(q) ||
        p.processName.toLowerCase().includes(q) ||
        p.state.toLowerCase().includes(q)
      );
    });
  }, [onlyListening, portFilterText, ports, protoFilter]);

  const handleRunDiagnostic = async (kind: "ping" | "dns" | "tracert") => {
    if (!diagTarget.trim()) return;
    setDiagRunning(true);
    setErrorMsg(null);
    try {
      if (kind === "dns") {
        setDiagResult(null);
        const res = await nexusIpc.networkDnsLookup(diagTarget.trim());
        setDnsResult(res);
      } else if (kind === "ping") {
        setDnsResult(null);
        const res = await nexusIpc.networkPing(diagTarget.trim(), 4);
        setDiagResult(res);
      } else {
        setDnsResult(null);
        const res = await nexusIpc.networkTraceroute(diagTarget.trim(), 15);
        setDiagResult(res);
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setDiagRunning(false);
    }
  };

  const handleApprovePcap = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!customPcapPath.trim()) return;
    setErrorMsg(null);
    try {
      const added = await nexusIpc.approveLogFile(
        null,
        customPcapPath.trim(),
        "pcap"
      );
      setCustomPcapPath("");
      setStatusMsg(`File PCAP disetujui: ${added.path}`);
      await loadTsharkInfo();
      setSelectedPcapPath(added.path);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleInspectPcap = async (overridePath?: string) => {
    const target = overridePath ?? selectedPcapPath;
    if (!target) return;
    setPcapLoading(true);
    setErrorMsg(null);
    try {
      const res = await nexusIpc.inspectPcapFile(
        target,
        pcapFilter.trim() || null,
        pcapMaxPackets
      );
      setPcapResult(res);
      setSelectedPcapPath(target);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setPcapLoading(false);
    }
  };

  const handleStartCapture = async () => {
    if (!captureIface) return;
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const started = await nexusIpc.startTsharkCapture(
        captureIface,
        captureFilter.trim() || null,
        captureDuration
      );
      setActiveCaptureId(started.captureId);
      setCapturePoll({ info: started, recentLines: [] });
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleStopCapture = async () => {
    if (!activeCaptureId) return;
    try {
      const stopped = await nexusIpc.stopTsharkCapture(activeCaptureId);
      setCapturePoll((prev) => ({
        info: stopped,
        recentLines: prev?.recentLines ?? [],
      }));
      setSelectedPcapPath(stopped.outputPath);
      setStatusMsg(`Capture dihentikan & disimpan: ${stopped.outputPath}`);
      await loadTsharkInfo();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  return (
    <section className="flex min-h-0 flex-1 flex-col bg-zinc-950">
      {/* Header & Subtabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 bg-zinc-900/60 px-4 py-2.5">
        <div className="flex items-center gap-3">
          <Network className="h-4 w-4 text-sky-400" />
          <div>
            <h1 className="text-sm font-semibold text-zinc-100">
              Network Center — Adapter Lokal, Port+PID, Diagnostik & TShark
            </h1>
            <p className="text-[11px] text-zinc-400">
              Inspeksi jaringan lokal berbasis Win32 IP Helper API + alat diagnostik & analisis PCAP/Wireshark resmi.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {[
            { id: "adapters", label: "Adapter Lokal" },
            { id: "ports", label: "Port & PID" },
            { id: "diagnostics", label: "Ping / DNS / Tracert" },
            { id: "tshark", label: "TShark & PCAP" },
          ].map((item) => (
            <button
              key={item.id}
              onClick={() => setTab(item.id as NetworkTab)}
              className={`rounded-md px-3 py-1 text-xs font-medium ${
                tab === item.id
                  ? "bg-sky-500 text-zinc-950"
                  : "border border-zinc-700 bg-zinc-900 text-zinc-300 hover:bg-zinc-800"
              }`}
            >
              {item.label}
            </button>
          ))}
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

      {/* Tab 1: Adapters */}
      {tab === "adapters" && (
        <div className="flex min-h-0 flex-1 flex-col p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <label className="flex items-center gap-2 text-xs text-zinc-300">
              <input
                type="checkbox"
                checked={onlyUpAdapters}
                onChange={(e) => setOnlyUpAdapters(e.target.checked)}
                className="accent-sky-500"
              />
              Tampilkan interface status Up saja ({visibleAdapters.length}/
              {adapters.length})
            </label>
            <button
              onClick={() => void loadAdapters()}
              disabled={loadingAdapters}
              className="flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loadingAdapters ? "animate-spin" : ""}`}
              />
              Refresh Adapter
            </button>
          </div>

          <div className="min-h-0 flex-1 space-y-3 overflow-y-auto">
            {visibleAdapters.map((ad) => (
              <div
                key={ad.adapterGuid}
                className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Wifi
                      className={`h-4 w-4 ${
                        ad.status === "Up" ? "text-emerald-400" : "text-zinc-500"
                      }`}
                    />
                    <span className="text-sm font-semibold text-zinc-100">
                      {ad.name}
                    </span>
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-medium ${
                        ad.status === "Up"
                          ? "bg-emerald-950/70 text-emerald-300"
                          : "bg-zinc-800 text-zinc-400"
                      }`}
                    >
                      {ad.status}
                    </span>
                  </div>
                  <div className="font-mono text-xs text-zinc-400">
                    MAC: {ad.macAddress ?? "-"} · MTU: {ad.mtu} · Link:{" "}
                    {formatLinkSpeed(ad.transmitBps)}
                  </div>
                </div>
                <div className="mt-1 text-xs text-zinc-400">{ad.description}</div>

                <div className="mt-2.5 grid grid-cols-1 gap-2 font-mono text-xs md:grid-cols-2">
                  <div className="rounded border border-zinc-800/80 bg-zinc-950/70 p-2">
                    <div className="text-[10px] text-zinc-500">IPv4</div>
                    <div className="text-sky-300">
                      {ad.ipv4Addresses.length > 0
                        ? ad.ipv4Addresses.join(", ")
                        : "-"}
                    </div>
                  </div>
                  <div className="rounded border border-zinc-800/80 bg-zinc-950/70 p-2">
                    <div className="text-[10px] text-zinc-500">IPv6</div>
                    <div className="truncate text-zinc-300">
                      {ad.ipv6Addresses.length > 0
                        ? ad.ipv6Addresses.join(", ")
                        : "-"}
                    </div>
                  </div>
                  <div className="rounded border border-zinc-800/80 bg-zinc-950/70 p-2">
                    <div className="text-[10px] text-zinc-500">Gateway</div>
                    <div className="text-zinc-200">
                      {ad.gateways.length > 0 ? ad.gateways.join(", ") : "-"}
                    </div>
                  </div>
                  <div className="rounded border border-zinc-800/80 bg-zinc-950/70 p-2">
                    <div className="text-[10px] text-zinc-500">DNS Servers</div>
                    <div className="text-zinc-200">
                      {ad.dnsServers.length > 0 ? ad.dnsServers.join(", ") : "-"}
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Tab 2: Ports & PID */}
      {tab === "ports" && (
        <div className="flex min-h-0 flex-1 flex-col p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <input
                value={portFilterText}
                onChange={(e) => setPortFilterText(e.target.value)}
                placeholder="Filter port, IP, proses atau PID..."
                className="w-64 rounded border border-zinc-700 bg-zinc-900 px-2.5 py-1 text-xs text-zinc-100 outline-none focus:border-sky-500"
              />
              {(["ALL", "TCP", "UDP"] as const).map((proto) => (
                <button
                  key={proto}
                  onClick={() => setProtoFilter(proto)}
                  className={`rounded px-2.5 py-1 text-xs ${
                    protoFilter === proto
                      ? "bg-sky-500 font-semibold text-zinc-950"
                      : "border border-zinc-700 bg-zinc-900 text-zinc-300"
                  }`}
                >
                  {proto}
                </button>
              ))}
              <label className="flex items-center gap-1.5 text-xs text-zinc-300">
                <input
                  type="checkbox"
                  checked={onlyListening}
                  onChange={(e) => setOnlyListening(e.target.checked)}
                  className="accent-sky-500"
                />
                LISTEN saja
              </label>
            </div>

            <div className="flex items-center gap-2">
              <span className="text-xs text-zinc-400">
                {visiblePorts.length} entri
              </span>
              <button
                onClick={() => void loadPorts()}
                disabled={loadingPorts}
                className="flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-900 px-3 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${loadingPorts ? "animate-spin" : ""}`}
                />
                Refresh Port
              </button>
            </div>
          </div>

          <div className="min-h-0 flex-1 overflow-auto rounded-lg border border-zinc-800">
            <table className="w-full border-collapse text-left font-mono text-xs">
              <thead className="sticky top-0 bg-zinc-900 text-[11px] text-zinc-400">
                <tr>
                  <th className="border-b border-zinc-800 px-3 py-2">Proto</th>
                  <th className="border-b border-zinc-800 px-3 py-2">
                    Alamat Lokal
                  </th>
                  <th className="border-b border-zinc-800 px-3 py-2">Port</th>
                  <th className="border-b border-zinc-800 px-3 py-2">
                    Alamat Remote
                  </th>
                  <th className="border-b border-zinc-800 px-3 py-2">Status</th>
                  <th className="border-b border-zinc-800 px-3 py-2">PID</th>
                  <th className="border-b border-zinc-800 px-3 py-2">Proses</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/60">
                {visiblePorts.map((entry, idx) => (
                  <tr
                    key={`${entry.protocol}-${entry.localAddress}-${entry.localPort}-${entry.pid}-${idx}`}
                    className="hover:bg-zinc-900/50"
                  >
                    <td className="px-3 py-1.5 text-sky-300">{entry.protocol}</td>
                    <td className="px-3 py-1.5 text-zinc-200">
                      {entry.localAddress}
                    </td>
                    <td className="px-3 py-1.5 font-semibold text-zinc-100">
                      {entry.localPort}
                    </td>
                    <td className="px-3 py-1.5 text-zinc-400">
                      {entry.remoteAddress
                        ? `${entry.remoteAddress}:${entry.remotePort ?? 0}`
                        : "-"}
                    </td>
                    <td className="px-3 py-1.5">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] ${
                          entry.state === "LISTEN"
                            ? "bg-emerald-950/70 text-emerald-300"
                            : entry.state === "ESTABLISHED"
                            ? "bg-sky-950/70 text-sky-300"
                            : "bg-zinc-800 text-zinc-400"
                        }`}
                      >
                        {entry.state}
                      </span>
                    </td>
                    <td className="px-3 py-1.5 text-zinc-300">{entry.pid}</td>
                    <td className="px-3 py-1.5 text-zinc-200">
                      {entry.processName}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 3: Diagnostics */}
      {tab === "diagnostics" && (
        <div className="flex min-h-0 flex-1 flex-col p-4">
          <div className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-900/50 p-3">
            <Globe className="h-4 w-4 text-sky-400" />
            <input
              value={diagTarget}
              onChange={(e) => setDiagTarget(e.target.value)}
              placeholder="Hostname atau IP (contoh: 1.1.1.1, localhost, google.com)"
              className="min-w-0 flex-1 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100 outline-none focus:border-sky-500"
            />
            <button
              onClick={() => void handleRunDiagnostic("ping")}
              disabled={diagRunning}
              className="rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
            >
              Ping (4x)
            </button>
            <button
              onClick={() => void handleRunDiagnostic("dns")}
              disabled={diagRunning}
              className="rounded border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
            >
              DNS Lookup
            </button>
            <button
              onClick={() => void handleRunDiagnostic("tracert")}
              disabled={diagRunning}
              className="rounded border border-zinc-700 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800 disabled:opacity-40"
            >
              Traceroute (-d)
            </button>
          </div>

          {diagRunning && (
            <div className="mb-2 flex items-center gap-2 text-xs text-sky-300">
              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              Menjalankan diagnostik jaringan untuk {diagTarget}...
            </div>
          )}

          {dnsResult && (
            <div className="flex min-h-0 flex-1 flex-col rounded-lg border border-zinc-800 bg-zinc-900/40 p-3">
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-zinc-200">
                  DNS Lookup: {dnsResult.target} ({dnsResult.durationMs} ms)
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {dnsResult.resolvedIps.map((ip) => (
                    <span
                      key={ip}
                      className="rounded border border-sky-800 bg-sky-950/60 px-2 py-0.5 font-mono text-[11px] text-sky-300"
                    >
                      {ip}
                    </span>
                  ))}
                </div>
              </div>
              <pre className="min-h-0 flex-1 select-text overflow-auto rounded bg-zinc-950 p-3 font-mono text-xs text-zinc-200 whitespace-pre-wrap">
                {dnsResult.rawOutput}
              </pre>
            </div>
          )}

          {diagResult && (
            <div className="flex min-h-0 flex-1 flex-col rounded-lg border border-zinc-800 bg-zinc-900/40 p-3">
              <div className="mb-2 flex items-center justify-between text-xs">
                <span className="font-semibold text-zinc-200">
                  {diagResult.tool.toUpperCase()} {diagResult.target} ·{" "}
                  {diagResult.durationMs} ms · Exit:{" "}
                  {diagResult.exitCode ?? "-"}
                </span>
                <span
                  className={
                    diagResult.success ? "text-emerald-400" : "text-amber-400"
                  }
                >
                  {diagResult.success ? "Sukses" : "Gagal / Sebagian"}
                </span>
              </div>
              <pre className="min-h-0 flex-1 select-text overflow-auto rounded bg-zinc-950 p-3 font-mono text-xs text-zinc-200 whitespace-pre-wrap">
                {[diagResult.stdout, diagResult.stderr]
                  .filter(Boolean)
                  .join("\n")}
              </pre>
            </div>
          )}

          {!dnsResult && !diagResult && !diagRunning && (
            <div className="flex flex-1 items-center justify-center rounded-lg border border-dashed border-zinc-800 text-xs text-zinc-500">
              Masukkan hostname atau alamat IP lalu pilih Ping, DNS Lookup, atau Traceroute.
            </div>
          )}
        </div>
      )}

      {/* Tab 4: TShark & PCAP */}
      {tab === "tshark" && (
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
          {/* Status card */}
          <div className="rounded-lg border border-zinc-800 bg-zinc-900/50 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {tsharkStatus?.available ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                ) : (
                  <AlertTriangle className="h-4 w-4 text-amber-400" />
                )}
                <span className="text-xs font-semibold text-zinc-100">
                  {tsharkStatus?.available
                    ? tsharkStatus.version ?? "TShark Terpasang"
                    : "TShark Belum Terdeteksi"}
                </span>
                <span
                  className={`rounded px-2 py-0.5 text-[10px] ${
                    tsharkStatus?.npcapInstalled
                      ? "bg-emerald-950/70 text-emerald-300"
                      : "bg-amber-950/70 text-amber-300"
                  }`}
                >
                  Npcap:{" "}
                  {tsharkStatus?.npcapInstalled
                    ? tsharkStatus.npcapServiceState ?? "Terpasang"
                    : "Tidak Ada"}
                </span>
              </div>

              <button
                onClick={() => void loadTsharkInfo()}
                className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Pindai TShark & Capture Files
              </button>
            </div>
            {tsharkStatus?.executablePath && (
              <div className="mt-1 font-mono text-[11px] text-zinc-400">
                Binary: {tsharkStatus.executablePath} · Interfaces:{" "}
                {tsharkStatus.interfaces.length}
              </div>
            )}
            {tsharkStatus?.note && (
              <div className="mt-1.5 text-xs text-amber-300">
                {tsharkStatus.note}
              </div>
            )}
          </div>

          {/* Live Capture Control */}
          <div className="rounded-lg border border-zinc-800 bg-zinc-900/40 p-3.5">
            <div className="mb-2 flex items-center gap-2 text-xs font-semibold text-zinc-200">
              <Activity className="h-4 w-4 text-sky-400" />
              Live Packet Capture Lokal (Start / Stop Eksplisit)
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={captureIface}
                onChange={(e) => setCaptureIface(e.target.value)}
                disabled={
                  !tsharkStatus?.available ||
                  tsharkStatus.interfaces.length === 0 ||
                  capturePoll?.info.state === "running"
                }
                className="min-w-56 flex-1 rounded border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-100"
              >
                {tsharkStatus?.interfaces.map((iface) => (
                  <option key={iface.name} value={iface.name}>
                    {iface.index}. {iface.description}
                  </option>
                ))}
              </select>

              <input
                value={captureFilter}
                onChange={(e) => setCaptureFilter(e.target.value)}
                disabled={capturePoll?.info.state === "running"}
                placeholder="BPF Capture Filter opsional (cth: tcp port 443)"
                className="w-60 rounded border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-100 outline-none"
              />

              <select
                value={captureDuration}
                onChange={(e) => setCaptureDuration(Number(e.target.value))}
                disabled={capturePoll?.info.state === "running"}
                className="rounded border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-200"
              >
                <option value={15}>Maks 15 dtk</option>
                <option value={30}>Maks 30 dtk</option>
                <option value={60}>Maks 60 dtk</option>
                <option value={120}>Maks 120 dtk</option>
                <option value={300}>Maks 300 dtk</option>
              </select>

              {capturePoll?.info.state === "running" ? (
                <button
                  onClick={() => void handleStopCapture()}
                  className="flex items-center gap-1.5 rounded bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-500"
                >
                  <Square className="h-3.5 w-3.5" />
                  Stop Capture
                </button>
              ) : (
                <button
                  onClick={() => void handleStartCapture()}
                  disabled={
                    !tsharkStatus?.available || !tsharkStatus?.npcapInstalled || !captureIface
                  }
                  className="flex items-center gap-1.5 rounded bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-emerald-400 disabled:opacity-40"
                >
                  <Play className="h-3.5 w-3.5" />
                  Start Capture
                </button>
              )}
            </div>

            {capturePoll && (
              <div className="mt-2.5 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-300">
                  <span>
                    Status:{" "}
                    <strong
                      className={
                        capturePoll.info.state === "running"
                          ? "text-emerald-400"
                          : capturePoll.info.state === "failed"
                          ? "text-red-400"
                          : "text-sky-300"
                      }
                    >
                      {capturePoll.info.state.toUpperCase()}
                    </strong>{" "}
                    · Paket tercatat: {capturePoll.info.packetCount} · File:{" "}
                    <code className="text-zinc-400">
                      {capturePoll.info.outputPath}
                    </code>
                  </span>
                  {capturePoll.info.state !== "running" && (
                    <button
                      onClick={() =>
                        void handleInspectPcap(capturePoll.info.outputPath)
                      }
                      className="rounded border border-sky-700 bg-sky-950/60 px-2.5 py-1 text-xs text-sky-300 hover:bg-sky-900/60"
                    >
                      Buka Hasil di PCAP Inspector
                    </button>
                  )}
                </div>
                {capturePoll.info.errorMessage && (
                  <div className="rounded bg-red-950/50 p-2 text-xs text-red-300">
                    {capturePoll.info.errorMessage}
                  </div>
                )}
                {capturePoll.recentLines.length > 0 && (
                  <pre className="max-h-36 overflow-y-auto rounded bg-zinc-950 p-2 font-mono text-[11px] text-zinc-300">
                    {capturePoll.recentLines.slice(-80).join("\n")}
                  </pre>
                )}
              </div>
            )}
          </div>

          {/* PCAP Reader */}
          <div className="flex min-h-[300px] flex-1 flex-col rounded-lg border border-zinc-800 bg-zinc-900/40 p-3.5">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-zinc-200">
                PCAP / PCAPNG Inspector
              </span>
              <form
                onSubmit={(e) => void handleApprovePcap(e)}
                className="flex items-center gap-1.5"
              >
                <input
                  value={customPcapPath}
                  onChange={(e) => setCustomPcapPath(e.target.value)}
                  placeholder="Tambah path .pcap / .pcapng eksternal..."
                  className="w-64 rounded border border-zinc-700 bg-zinc-950 px-2 py-1 text-xs text-zinc-100 outline-none"
                />
                <button
                  type="submit"
                  className="flex items-center gap-1 rounded border border-zinc-700 bg-zinc-900 px-2 py-1 text-xs text-zinc-200 hover:bg-zinc-800"
                >
                  <Plus className="h-3 w-3" />
                  Setujui File
                </button>
              </form>
            </div>

            <div className="mb-3 flex flex-wrap items-center gap-2">
              <select
                value={selectedPcapPath}
                onChange={(e) => setSelectedPcapPath(e.target.value)}
                className="min-w-56 flex-1 rounded border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-100"
              >
                <option value="">-- Pilih file capture / PCAP --</option>
                {captureFiles.map((f) => (
                  <option key={f.path} value={f.path}>
                    {f.name} ({Math.round(f.sizeBytes / 1024)} KB)
                  </option>
                ))}
              </select>

              <input
                value={pcapFilter}
                onChange={(e) => setPcapFilter(e.target.value)}
                placeholder="Display filter (-Y), cth: dns || tcp.port == 443"
                className="w-64 rounded border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-100 outline-none"
              />

              <select
                value={pcapMaxPackets}
                onChange={(e) => setPcapMaxPackets(Number(e.target.value))}
                className="rounded border border-zinc-700 bg-zinc-950 px-2 py-1.5 text-xs text-zinc-200"
              >
                <option value={100}>100 paket</option>
                <option value={250}>250 paket</option>
                <option value={500}>500 paket</option>
                <option value={1000}>1000 paket</option>
              </select>

              <button
                onClick={() => void handleInspectPcap()}
                disabled={!tsharkStatus?.available || !selectedPcapPath || pcapLoading}
                className="rounded bg-sky-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-sky-400 disabled:opacity-40"
              >
                {pcapLoading ? "Memproses..." : "Analisis PCAP"}
              </button>

              {pcapResult && (
                <button
                  onClick={() => setShowPhs((v) => !v)}
                  className="rounded border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
                >
                  {showPhs ? "Tabel Paket" : "Protocol Hierarchy"}
                </button>
              )}
            </div>

            {pcapResult ? (
              showPhs ? (
                <pre className="min-h-0 flex-1 select-text overflow-auto rounded bg-zinc-950 p-3 font-mono text-xs text-zinc-200 whitespace-pre-wrap">
                  {pcapResult.protocolHierarchy || "(Tidak ada statistik protokol)"}
                </pre>
              ) : (
                <div className="min-h-0 flex-1 overflow-auto rounded border border-zinc-800 bg-zinc-950">
                  <table className="w-full border-collapse text-left font-mono text-xs">
                    <thead className="sticky top-0 bg-zinc-900 text-[11px] text-zinc-400">
                      <tr>
                        <th className="border-b border-zinc-800 px-2.5 py-1.5">
                          No
                        </th>
                        <th className="border-b border-zinc-800 px-2.5 py-1.5">
                          Time
                        </th>
                        <th className="border-b border-zinc-800 px-2.5 py-1.5">
                          Source
                        </th>
                        <th className="border-b border-zinc-800 px-2.5 py-1.5">
                          Destination
                        </th>
                        <th className="border-b border-zinc-800 px-2.5 py-1.5">
                          Proto
                        </th>
                        <th className="border-b border-zinc-800 px-2.5 py-1.5">
                          Len
                        </th>
                        <th className="border-b border-zinc-800 px-2.5 py-1.5">
                          Info
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-800/60">
                      {pcapResult.packets.map((pkt, i) => (
                        <tr
                          key={`${pkt.frameNumber}-${i}`}
                          className="hover:bg-zinc-900/50"
                        >
                          <td className="px-2.5 py-1 text-zinc-400">
                            {pkt.frameNumber}
                          </td>
                          <td className="px-2.5 py-1 text-zinc-400">
                            {pkt.timeRel}
                          </td>
                          <td className="px-2.5 py-1 text-sky-300">
                            {pkt.source}
                          </td>
                          <td className="px-2.5 py-1 text-emerald-300">
                            {pkt.destination}
                          </td>
                          <td className="px-2.5 py-1 text-amber-300">
                            {pkt.protocol}
                          </td>
                          <td className="px-2.5 py-1 text-zinc-300">
                            {pkt.length}
                          </td>
                          <td className="px-2.5 py-1 text-zinc-200">
                            {pkt.info}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            ) : (
              <div className="flex flex-1 items-center justify-center rounded border border-dashed border-zinc-800 text-xs text-zinc-500">
                Pilih atau mulai capture PCAP lalu klik "Analisis PCAP" untuk melihat paket & hierarchy protokol.
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
