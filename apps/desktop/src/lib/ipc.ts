import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";

export type ShellKind =
  | "cmd"
  | "windows_power_shell"
  | "power_shell7"
  | "git_bash"
  | "wsl";

export type ProfileAvailability = "available" | "missing" | "requires_setup";

export interface ShellProfile {
  id: string;
  name: string;
  kind: ShellKind;
  executablePath: string;
  defaultArgs: string[];
  availability: ProfileAvailability;
  statusDetail: string;
  recommended: boolean;
}

export interface EnvironmentSummary {
  osName: string;
  arch: string;
  userHome: string;
  windowsBuildOk: boolean;
  compatibilityWarning: string | null;
}

export interface NexusCommandMeta {
  id: string;
  command: string;
  category: string;
  description: string;
}

export interface TerminalSessionInfo {
  sessionId: string;
  profileId: string;
  profileName: string;
  executablePath: string;
  cwd: string;
  trackingMode: string;
  transcriptEnabled: boolean;
  transcriptPath: string | null;
}

export interface TerminalOutputEvent {
  sessionId: string;
  data: string;
}

export interface TerminalExitEvent {
  sessionId: string;
  exitCode: number | null;
  reason: string;
}

export interface Workspace {
  id: string;
  name: string;
  rootPath: string;
  description: string;
  createdAt: string;
  updatedAt: string;
}

export interface CommandRecord {
  id: string;
  workspaceId: string | null;
  sessionId: string | null;
  source: string;
  commandTextRedacted: string;
  cwd: string;
  startedAt: string;
  endedAt: string | null;
  durationMs: number | null;
  exitCode: number | null;
  state: string;
  outputRef: string | null;
  metadataJson: string;
  bookmarked: boolean;
  note: string;
}

export interface HistoryQuery {
  search?: string | null;
  workspaceId?: string | null;
  source?: string | null;
  state?: string | null;
  bookmarkedOnly: boolean;
  limit?: number;
}

export interface TaskRecord {
  id: string;
  workspaceId: string | null;
  executable: string;
  args: string[];
  cwd: string;
  startedAt: string;
  endedAt: string | null;
  pid: number | null;
  exitCode: number | null;
  state: string;
  outputRef: string | null;
}

export interface RunTaskRequest {
  workspaceId: string | null;
  executable: string;
  args: string[];
  cwd: string | null;
}

export interface TaskOutputEvent {
  taskId: string;
  stream: string;
  line: string;
}

export interface TaskStatusEvent {
  taskId: string;
  state: string;
  exitCode: number | null;
  endedAt: string;
}

export interface CheckpointRecord {
  id: string;
  workspaceId: string | null;
  title: string;
  notes: string;
  createdAt: string;
  relatedRecordIds: string[];
}

export interface SnippetRecord {
  id: string;
  name: string;
  commandTemplate: string;
  shellProfile: string;
  tags: string[];
  createdAt: string;
  updatedAt: string;
}

export interface StoreStats {
  workspaceCount: number;
  commandCount: number;
  taskCount: number;
  checkpointCount: number;
  snippetCount: number;
  sshProfileCount: number;
  dbPath: string;
}

export interface WorkspaceEntry {
  name: string;
  relativePath: string;
  isDir: boolean;
  sizeBytes: number;
  modifiedAt: string;
  extension: string;
}

export interface FileReadResult {
  relativePath: string;
  content: string;
  sizeBytes: number;
}

export interface GitFileChange {
  status: string;
  path: string;
  staged: boolean;
  unstaged: boolean;
}

export interface GitStatusSummary {
  gitInstalled: boolean;
  isRepo: boolean;
  branch: string;
  changes: GitFileChange[];
  branches: string[];
  error: string | null;
}

export interface GitCommitEntry {
  hash: string;
  shortHash: string;
  author: string;
  relativeTime: string;
  subject: string;
}

export interface RuntimeToolInfo {
  id: string;
  name: string;
  installed: boolean;
  path: string;
  version: string;
}

export interface ContainerInfo {
  runtime: string;
  available: boolean;
  statusMessage: string;
  lines: string[];
}

export interface SshProfileView {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  authMode: string;
  keyPath: string;
  notes: string;
  createdAt: string;
  updatedAt: string;
  hasStoredSecret: boolean;
}

export interface LogSourceSummary {
  id: string;
  name: string;
  path: string;
  kind: string;
  sizeBytes: number;
  modifiedAt: string;
}

export interface ApprovedLogSource {
  id: string;
  name: string;
  path: string;
  kind: string;
  createdAt: string;
}

export interface LogLineItem {
  lineNumber: number;
  severity: string;
  text: string;
}

export interface LogTailResponse {
  path: string;
  totalBytes: number;
  startOffset: number;
  endOffset: number;
  lines: LogLineItem[];
}

export interface LogPollResponse {
  newOffset: number;
  totalBytes: number;
  lines: LogLineItem[];
}

export interface LogBookmark {
  id: string;
  sourcePath: string;
  lineNumber: number;
  linePreview: string;
  note: string;
  createdAt: string;
}

export interface NetworkAdapter {
  name: string;
  description: string;
  adapterGuid: string;
  status: string;
  macAddress: string | null;
  ipv4Addresses: string[];
  ipv6Addresses: string[];
  gateways: string[];
  dnsServers: string[];
  mtu: number;
  ifType: number;
  transmitBps: number;
  receiveBps: number;
}

export interface NetworkPortEntry {
  protocol: string;
  localAddress: string;
  localPort: number;
  remoteAddress: string | null;
  remotePort: number | null;
  state: string;
  pid: number;
  processName: string;
}

export interface DiagnosticResult {
  tool: string;
  target: string;
  success: boolean;
  exitCode: number | null;
  durationMs: number;
  stdout: string;
  stderr: string;
}

export interface DnsLookupResult {
  target: string;
  resolvedIps: string[];
  rawOutput: string;
  durationMs: number;
  success: boolean;
}

export interface TSharkInterface {
  index: string;
  name: string;
  description: string;
}

export interface TSharkStatus {
  available: boolean;
  executablePath: string | null;
  version: string | null;
  npcapInstalled: boolean;
  npcapServiceState: string | null;
  interfaces: TSharkInterface[];
  note: string | null;
}

export interface PcapPacketRow {
  frameNumber: number;
  timeRel: string;
  source: string;
  destination: string;
  protocol: string;
  length: number;
  info: string;
}

export interface PcapInspectionResult {
  filePath: string;
  totalDisplayed: number;
  packets: PcapPacketRow[];
  protocolHierarchy: string;
  rawStderr: string;
}

export interface CaptureSessionInfo {
  captureId: string;
  interfaceName: string;
  captureFilter: string | null;
  outputPath: string;
  startedAt: string;
  state: string;
  packetCount: number;
  durationSecs: number;
  errorMessage: string | null;
}

export interface CapturePollResponse {
  info: CaptureSessionInfo;
  recentLines: string[];
}

export interface CaptureFileEntry {
  name: string;
  path: string;
  sizeBytes: number;
  modifiedAt: string;
}

export interface SecurityToolInfo {
  id: string;
  name: string;
  category: string;
  available: boolean;
  path: string | null;
  customPath: string | null;
  version: string | null;
  installWinget: string;
  installScoop: string;
  privilegesNote: string;
  statusNote: string;
}

export interface SecurityScopeRecord {
  id: string;
  workspaceId: string | null;
  name: string;
  labProfile: string;
  authorizationType: string;
  authorizationRef: string;
  targetAllowlist: string[];
  exclusions: string[];
  permittedTests: string[];
  timeWindowStart: string;
  timeWindowEnd: string;
  maxRatePerSec: number;
  notes: string;
  createdAt: string;
  updatedAt: string;
}

export interface NewSecurityScope {
  workspaceId: string | null;
  name: string;
  labProfile: string;
  authorizationType: string;
  authorizationRef: string;
  targetAllowlist: string[];
  exclusions: string[];
  permittedTests: string[];
  timeWindowStart: string;
  timeWindowEnd: string;
  maxRatePerSec: number;
  notes: string;
}

export interface SecurityFindingRecord {
  id: string;
  scopeId: string;
  title: string;
  severity: string;
  status: string;
  affectedAsset: string;
  evidence: string;
  reproductionNotes: string;
  remediation: string;
  createdAt: string;
  updatedAt: string;
}

export interface NewSecurityFinding {
  scopeId: string;
  title: string;
  severity: string;
  status: string;
  affectedAsset: string;
  evidence: string;
  reproductionNotes: string;
  remediation: string;
}

export interface SecurityAuditRecord {
  id: string;
  scopeId: string | null;
  action: string;
  target: string;
  tool: string;
  confirmedByUser: boolean;
  outcome: string;
  detailsRedacted: string;
  createdAt: string;
}

export interface HeaderAuditItem {
  headerName: string;
  present: boolean;
  valueRedacted: string | null;
  recommendation: string;
}

export interface HttpSecurityHeaderReport {
  targetUrl: string;
  statusLine: string;
  serverBanner: string | null;
  isHttps: boolean;
  headerChecks: HeaderAuditItem[];
  suggestedFindings: string[];
  rawHeadersRedacted: string;
}

export interface TlsCertReport {
  targetHost: string;
  port: number;
  connected: boolean;
  protocolSummary: string;
  subject: string | null;
  issuer: string | null;
  notBefore: string | null;
  notAfter: string | null;
  rawSummary: string;
}

export interface SecurityRunInfo {
  runId: string;
  scopeId: string;
  tool: string;
  profile: string;
  target: string;
  state: string;
  exitCode: number | null;
  outputPath: string | null;
  startedAt: string;
  durationSecs: number;
  errorMessage: string | null;
}

export interface SecurityRunPollResponse {
  info: SecurityRunInfo;
  lines: string[];
}

export interface ExtensionCommandDef {
  id: string;
  title: string;
  description: string;
  acceptsInput: boolean;
}

export interface ExtensionManifest {
  id: string;
  name: string;
  version: string;
  apiVersion: string;
  description: string;
  supportedOs: string[];
  runtime: string;
  entryPoint: string;
  entrySha256?: string | null;
  commands: ExtensionCommandDef[];
  permissions: string[];
}

export interface ExtensionRecord {
  id: string;
  name: string;
  version: string;
  description: string;
  enabled: boolean;
  trustState: string;
  integrityStatus: string;
  installDir: string;
  manifestJson: string;
  permissionsJson: string;
  grantedPermissionsJson: string;
  installedAt: string;
  updatedAt: string;
}

export interface ExtensionRunResult {
  extensionId: string;
  commandId: string;
  success: boolean;
  outputText: string;
  dataJson: unknown;
  stderrRedacted: string;
  durationMs: number;
}

export interface ExtensionLogRecord {
  id: string;
  extensionId: string;
  level: string;
  messageRedacted: string;
  createdAt: string;
}

export interface AiProviderView {
  id: string;
  name: string;
  providerKind: string;
  baseUrl: string;
  modelId: string;
  isDefault: boolean;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
  hasStoredKey: boolean;
}

export interface NewAiProvider {
  name: string;
  providerKind: string;
  baseUrl: string;
  modelId: string;
  isDefault: boolean;
}

export interface AiContextItem {
  kind: string;
  label: string;
  content: string;
}

export interface AiRedactedContextItem {
  kind: string;
  label: string;
  redactedContent: string;
  truncated: boolean;
  secretsRedacted: boolean;
}

export interface AiContextPreview {
  items: AiRedactedContextItem[];
  assembledPrompt: string;
  totalChars: number;
  estimatedInputTokens: number;
}

export interface AiProposedToolCall {
  tool: string;
  arg: string;
  reason: string;
}

export interface SystemDiagnosticsView {
  schemaVersion: number;
  integrityOk: boolean;
  integrityMessage: string;
  dbSizeBytes: number;
  transcriptsBytes: number;
  taskOutputsBytes: number;
  capturesBytes: number;
  exportsBytes: number;
  tmpBytes: number;
  elevated: boolean;
  capabilitiesScope: string;
  cspActive: boolean;
}

export interface AiChatResponse {
  providerName: string;
  modelId: string;
  replyMarkdown: string;
  proposedCommands: string[];
  proposedTools: AiProposedToolCall[];
  inputTokens: number;
  outputTokens: number;
  estimatedCostUsd: number | null;
  promptChars: number;
  redactionsApplied: boolean;
}

export interface AiUsageRecord {
  id: string;
  providerId: string;
  modelId: string;
  taskKind: string;
  promptChars: number;
  inputTokens: number;
  outputTokens: number;
  estimatedCostUsd: number | null;
  status: string;
  createdAt: string;
}

export const nexusIpc = {
  getEnvironmentInfo: () => invoke<EnvironmentSummary>("get_environment_info"),
  listShellProfiles: () => invoke<ShellProfile[]>("list_shell_profiles"),
  listNexusCommands: () => invoke<NexusCommandMeta[]>("list_nexus_commands"),
  listActiveSessions: () => invoke<TerminalSessionInfo[]>("list_active_sessions"),

  listWorkspaces: () => invoke<Workspace[]>("list_workspaces"),
  createWorkspace: (name: string, rootPath: string, description: string) =>
    invoke<Workspace>("create_workspace", { name, rootPath, description }),
  deleteWorkspace: (id: string) => invoke<void>("delete_workspace", { id }),
  getActiveWorkspaceId: () =>
    invoke<string | null>("get_active_workspace_id"),
  setActiveWorkspaceId: (workspaceId: string) =>
    invoke<void>("set_active_workspace_id", { workspaceId }),

  createTerminalSession: (
    profileId: string,
    cwd: string | null,
    workspaceId: string | null,
    cols: number,
    rows: number,
    enableTranscript: boolean,
    enableShellIntegration: boolean
  ) =>
    invoke<TerminalSessionInfo>("create_terminal_session", {
      profileId,
      cwd,
      workspaceId,
      cols,
      rows,
      enableTranscript,
      enableShellIntegration,
    }),

  toggleSessionTranscript: (sessionId: string, enabled: boolean) =>
    invoke<TerminalSessionInfo>("toggle_session_transcript", {
      sessionId,
      enabled,
    }),

  writeTerminalInput: (sessionId: string, data: string) =>
    invoke<void>("write_terminal_input", { sessionId, data }),

  resizeTerminalSession: (sessionId: string, cols: number, rows: number) =>
    invoke<void>("resize_terminal_session", { sessionId, cols, rows }),

  sendTerminalInterrupt: (sessionId: string) =>
    invoke<void>("send_terminal_interrupt", { sessionId }),

  closeTerminalSession: (sessionId: string) =>
    invoke<void>("close_terminal_session", { sessionId }),

  searchCommandHistory: (query: HistoryQuery) =>
    invoke<CommandRecord[]>("search_command_history", { query }),
  toggleHistoryBookmark: (recordId: string) =>
    invoke<boolean>("toggle_history_bookmark", { recordId }),
  updateHistoryNote: (recordId: string, note: string) =>
    invoke<void>("update_history_note", { recordId, note }),
  getStoreStats: () => invoke<StoreStats>("get_store_stats"),
  exportSessionReport: (workspaceId: string | null) =>
    invoke<string>("export_session_report", { workspaceId }),

  createCheckpoint: (
    workspaceId: string | null,
    title: string,
    notes: string,
    relatedRecordIds: string[]
  ) =>
    invoke<CheckpointRecord>("create_checkpoint", {
      workspaceId,
      title,
      notes,
      relatedRecordIds,
    }),
  listCheckpoints: (workspaceId: string | null) =>
    invoke<CheckpointRecord[]>("list_checkpoints", { workspaceId }),
  deleteCheckpoint: (id: string) => invoke<void>("delete_checkpoint", { id }),

  createSnippet: (
    name: string,
    commandTemplate: string,
    shellProfile: string,
    tags: string[]
  ) =>
    invoke<SnippetRecord>("create_snippet", {
      name,
      commandTemplate,
      shellProfile,
      tags,
    }),
  listSnippets: () => invoke<SnippetRecord[]>("list_snippets"),
  deleteSnippet: (id: string) => invoke<void>("delete_snippet", { id }),

  startTask: (request: RunTaskRequest) =>
    invoke<TaskRecord>("start_task", { request }),
  cancelTask: (taskId: string) => invoke<void>("cancel_task", { taskId }),
  listTasks: (workspaceId: string | null) =>
    invoke<TaskRecord[]>("list_tasks", { workspaceId }),
  readTaskOutput: (taskId: string) =>
    invoke<string>("read_task_output", { taskId }),

  listWorkspaceEntries: (workspaceId: string, relativeSubdir: string) =>
    invoke<WorkspaceEntry[]>("list_workspace_entries", {
      workspaceId,
      relativeSubdir,
    }),
  readWorkspaceFile: (workspaceId: string, relativePath: string) =>
    invoke<FileReadResult>("read_workspace_file", {
      workspaceId,
      relativePath,
    }),
  writeWorkspaceFile: (
    workspaceId: string,
    relativePath: string,
    content: string
  ) =>
    invoke<void>("write_workspace_file", {
      workspaceId,
      relativePath,
      content,
    }),
  createWorkspaceEntry: (
    workspaceId: string,
    relativePath: string,
    isDir: boolean
  ) =>
    invoke<void>("create_workspace_entry", {
      workspaceId,
      relativePath,
      isDir,
    }),
  renameWorkspaceEntry: (
    workspaceId: string,
    oldRelativePath: string,
    newRelativePath: string
  ) =>
    invoke<void>("rename_workspace_entry", {
      workspaceId,
      oldRelativePath,
      newRelativePath,
    }),
  deleteWorkspaceEntry: (workspaceId: string, relativePath: string) =>
    invoke<void>("delete_workspace_entry", { workspaceId, relativePath }),

  gitGetStatus: (workspaceId: string) =>
    invoke<GitStatusSummary>("git_get_status", { workspaceId }),
  gitGetDiff: (
    workspaceId: string,
    relativePath: string | null,
    staged: boolean
  ) => invoke<string>("git_get_diff", { workspaceId, relativePath, staged }),
  gitGetLog: (workspaceId: string, limit: number) =>
    invoke<GitCommitEntry[]>("git_get_log", { workspaceId, limit }),
  gitStageFile: (workspaceId: string, relativePath: string, stage: boolean) =>
    invoke<void>("git_stage_file", { workspaceId, relativePath, stage }),
  gitCommit: (workspaceId: string, message: string) =>
    invoke<string>("git_commit", { workspaceId, message }),
  gitCheckoutBranch: (workspaceId: string, branch: string) =>
    invoke<string>("git_checkout_branch", { workspaceId, branch }),
  gitStash: (workspaceId: string, action: string) =>
    invoke<string>("git_stash", { workspaceId, action }),

  detectRuntimes: () => invoke<RuntimeToolInfo[]>("detect_runtimes"),
  checkContainers: () => invoke<ContainerInfo>("check_containers"),

  listSshProfiles: () => invoke<SshProfileView[]>("list_ssh_profiles"),
  createSshProfile: (
    name: string,
    host: string,
    port: number,
    username: string,
    authMode: string,
    keyPath: string,
    notes: string,
    secretOpt: string | null
  ) =>
    invoke<SshProfileView>("create_ssh_profile", {
      name,
      host,
      port,
      username,
      authMode,
      keyPath,
      notes,
      secretOpt,
    }),
  deleteSshProfile: (id: string) => invoke<void>("delete_ssh_profile", { id }),
  updateSshSecret: (profileId: string, secret: string) =>
    invoke<void>("update_ssh_secret", { profileId, secret }),
  deleteSshSecret: (profileId: string) =>
    invoke<void>("delete_ssh_secret", { profileId }),
  launchSshSession: (
    profileId: string,
    workspaceId: string | null,
    cols: number,
    rows: number
  ) =>
    invoke<TerminalSessionInfo>("launch_ssh_session", {
      profileId,
      workspaceId,
      cols,
      rows,
    }),

  listLogSources: () => invoke<LogSourceSummary[]>("list_log_sources"),
  listApprovedLogSources: () =>
    invoke<ApprovedLogSource[]>("list_approved_log_sources"),
  approveLogFile: (name: string | null, path: string, kind: string | null) =>
    invoke<ApprovedLogSource>("approve_log_file", { name, path, kind }),
  removeApprovedLogSource: (id: string) =>
    invoke<void>("remove_approved_log_source", { id }),
  tailLogFile: (path: string, maxLines?: number) =>
    invoke<LogTailResponse>("tail_log_file", { path, maxLines }),
  pollLogFile: (path: string, fromOffset: number, startingLineNum: number) =>
    invoke<LogPollResponse>("poll_log_file", {
      path,
      fromOffset,
      startingLineNum,
    }),
  searchLogFile: (
    path: string,
    query: string,
    severityFilter: string | null,
    maxMatches?: number
  ) =>
    invoke<LogLineItem[]>("search_log_file", {
      path,
      query,
      severityFilter,
      maxMatches,
    }),
  listLogBookmarks: (sourcePath: string | null) =>
    invoke<LogBookmark[]>("list_log_bookmarks", { sourcePath }),
  addLogBookmark: (
    sourcePath: string,
    lineNumber: number,
    linePreview: string,
    note: string
  ) =>
    invoke<LogBookmark>("add_log_bookmark", {
      sourcePath,
      lineNumber,
      linePreview,
      note,
    }),
  deleteLogBookmark: (id: string) => invoke<void>("delete_log_bookmark", { id }),
  cleanupNexusLogs: (maxAgeDays: number) =>
    invoke<number>("cleanup_nexus_logs", { maxAgeDays }),
  exportFilteredLog: (lines: LogLineItem[]) =>
    invoke<string>("export_filtered_log", { lines }),
  readWindowsEventLog: (channel: string, count?: number) =>
    invoke<string>("read_windows_event_log", { channel, count }),

  listNetworkAdapters: () =>
    invoke<NetworkAdapter[]>("list_network_adapters"),
  listNetworkPorts: () => invoke<NetworkPortEntry[]>("list_network_ports"),
  networkPing: (target: string, count?: number) =>
    invoke<DiagnosticResult>("network_ping", { target, count }),
  networkDnsLookup: (target: string) =>
    invoke<DnsLookupResult>("network_dns_lookup", { target }),
  networkTraceroute: (target: string, maxHops?: number) =>
    invoke<DiagnosticResult>("network_traceroute", { target, maxHops }),
  getTsharkStatus: () => invoke<TSharkStatus>("get_tshark_status"),
  inspectPcapFile: (
    path: string,
    displayFilter: string | null,
    maxPackets?: number
  ) =>
    invoke<PcapInspectionResult>("inspect_pcap_file", {
      path,
      displayFilter,
      maxPackets,
    }),
  startTsharkCapture: (
    interfaceName: string,
    captureFilter: string | null,
    durationSecs?: number
  ) =>
    invoke<CaptureSessionInfo>("start_tshark_capture", {
      interfaceName,
      captureFilter,
      durationSecs,
    }),
  pollTsharkCapture: (captureId: string) =>
    invoke<CapturePollResponse>("poll_tshark_capture", { captureId }),
  stopTsharkCapture: (captureId: string) =>
    invoke<CaptureSessionInfo>("stop_tshark_capture", { captureId }),
  listCaptureFiles: () => invoke<CaptureFileEntry[]>("list_capture_files"),

  listSecurityTools: () => invoke<SecurityToolInfo[]>("list_security_tools"),
  setSecurityToolPath: (toolId: string, path: string) =>
    invoke<SecurityToolInfo[]>("set_security_tool_path", { toolId, path }),
  listSecurityScopes: () =>
    invoke<SecurityScopeRecord[]>("list_security_scopes"),
  createSecurityScope: (request: NewSecurityScope) =>
    invoke<SecurityScopeRecord>("create_security_scope", { request }),
  deleteSecurityScope: (id: string) =>
    invoke<void>("delete_security_scope", { id }),
  runPassiveHttpHeaders: (scopeId: string, targetUrl: string) =>
    invoke<HttpSecurityHeaderReport>("run_passive_http_headers", {
      scopeId,
      targetUrl,
    }),
  runPassiveTlsCheck: (scopeId: string, host: string, port: number) =>
    invoke<TlsCertReport>("run_passive_tls_check", { scopeId, host, port }),
  startNmapInventory: (request: {
    scopeId: string;
    target: string;
    profile: string;
    customPorts: string | null;
    confirmedByUser: boolean;
  }) => invoke<SecurityRunInfo>("start_nmap_inventory", { request }),
  startZapBaseline: (request: {
    scopeId: string;
    targetUrl: string;
    confirmedByUser: boolean;
  }) => invoke<SecurityRunInfo>("start_zap_baseline", { request }),
  startMitmproxyInspect: (request: {
    scopeId: string;
    listenPort: number;
    durationSecs: number;
    confirmedByUser: boolean;
  }) => invoke<SecurityRunInfo>("start_mitmproxy_inspect", { request }),
  pollSecurityRun: (runId: string) =>
    invoke<SecurityRunPollResponse>("poll_security_run", { runId }),
  stopSecurityRun: (runId: string) =>
    invoke<SecurityRunInfo>("stop_security_run", { runId }),
  listSecurityRuns: () => invoke<SecurityRunInfo[]>("list_security_runs"),
  emergencyStopSecurity: () => invoke<number>("emergency_stop_security"),
  listSecurityFindings: (scopeId: string | null) =>
    invoke<SecurityFindingRecord[]>("list_security_findings", { scopeId }),
  createSecurityFinding: (request: NewSecurityFinding) =>
    invoke<SecurityFindingRecord>("create_security_finding", { request }),
  updateSecurityFindingStatus: (id: string, status: string) =>
    invoke<void>("update_security_finding_status", { id, status }),
  deleteSecurityFinding: (id: string) =>
    invoke<void>("delete_security_finding", { id }),
  listSecurityAuditLogs: (scopeId: string | null) =>
    invoke<SecurityAuditRecord[]>("list_security_audit_logs", { scopeId }),
  exportSecurityReport: (scopeId: string) =>
    invoke<string>("export_security_report", { scopeId }),

  listExtensions: () => invoke<ExtensionRecord[]>("list_extensions"),
  installExtensionFromFolder: (folderPath: string) =>
    invoke<ExtensionRecord>("install_extension_from_folder", { folderPath }),
  installSampleExtension: () =>
    invoke<ExtensionRecord>("install_sample_extension"),
  approveExtension: (
    id: string,
    enabled: boolean,
    grantedPermissions: string[]
  ) =>
    invoke<ExtensionRecord>("approve_extension", {
      id,
      enabled,
      grantedPermissions,
    }),
  removeExtension: (id: string) => invoke<void>("remove_extension", { id }),
  executeExtensionCommand: (
    extensionId: string,
    commandId: string,
    input: string,
    workspaceId: string | null
  ) =>
    invoke<ExtensionRunResult>("execute_extension_command", {
      extensionId,
      commandId,
      input,
      workspaceId,
    }),
  listExtensionLogs: (extensionId: string | null) =>
    invoke<ExtensionLogRecord[]>("list_extension_logs", { extensionId }),

  getAiEnabled: () => invoke<boolean>("get_ai_enabled"),
  setAiEnabled: (enabled: boolean) =>
    invoke<boolean>("set_ai_enabled", { enabled }),
  listAiProviders: () => invoke<AiProviderView[]>("list_ai_providers"),
  createAiProvider: (request: NewAiProvider, apiKeyOpt: string | null) =>
    invoke<AiProviderView>("create_ai_provider", { request, apiKeyOpt }),
  setDefaultAiProvider: (id: string) =>
    invoke<void>("set_default_ai_provider", { id }),
  updateAiProviderKey: (providerId: string, apiKey: string) =>
    invoke<void>("update_ai_provider_key", { providerId, apiKey }),
  deleteAiProvider: (id: string) => invoke<void>("delete_ai_provider", { id }),
  previewAiContext: (
    taskKind: string,
    userPrompt: string,
    contextItems: AiContextItem[]
  ) =>
    invoke<AiContextPreview>("preview_ai_context", {
      taskKind,
      userPrompt,
      contextItems,
    }),
  sendAiPrompt: (request: {
    providerId: string;
    taskKind: string;
    userPrompt: string;
    contextItems: AiContextItem[];
  }) => invoke<AiChatResponse>("send_ai_prompt", { request }),
  executeAiApprovedTool: (
    tool: string,
    arg: string,
    workspaceId: string | null,
    confirmedByUser: boolean
  ) =>
    invoke<string>("execute_ai_approved_tool", {
      tool,
      arg,
      workspaceId,
      confirmedByUser,
    }),
  listAiUsage: () => invoke<AiUsageRecord[]>("list_ai_usage"),
  runSystemDiagnostics: () =>
    invoke<SystemDiagnosticsView>("run_system_diagnostics"),
  clearTempCache: () => invoke<number>("clear_temp_cache"),

  onTerminalOutput: (
    cb: (payload: TerminalOutputEvent) => void
  ): Promise<UnlistenFn> =>
    listen<TerminalOutputEvent>("terminal://output", (event) => cb(event.payload)),

  onTerminalExit: (
    cb: (payload: TerminalExitEvent) => void
  ): Promise<UnlistenFn> =>
    listen<TerminalExitEvent>("terminal://exit", (event) => cb(event.payload)),

  onHistoryUpdated: (cb: () => void): Promise<UnlistenFn> =>
    listen("history://updated", () => cb()),

  onTaskOutput: (cb: (payload: TaskOutputEvent) => void): Promise<UnlistenFn> =>
    listen<TaskOutputEvent>("task://output", (event) => cb(event.payload)),

  onTaskStatus: (cb: (payload: TaskStatusEvent) => void): Promise<UnlistenFn> =>
    listen<TaskStatusEvent>("task://status", (event) => cb(event.payload)),
};
