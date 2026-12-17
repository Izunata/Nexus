# NEXUS — Personal Developer & Authorized Cybersecurity Workstation

**NEXUS** is a local-first Windows 10/11 (x64) desktop workstation combining a genuine **Windows ConPTY** interactive terminal, SQLite-backed execution history, a Job Object-supervised task runner, an offline code editor, local network & packet diagnostics, an authorized security assessment lab with a fail-closed scope gate, an out-of-process JSON-RPC extension host, and a context-curated AI assistant.

> **Platform:** Windows 10 (1809+) / Windows 11 x64 · **Stack:** Tauri 2 + Rust + React/TypeScript + Vite + SQLite

---

## Key Features

### 1. Interactive Terminal & Execution Tracking
- **Genuine Multi-Tab Shells:** Runs `cmd.exe`, **Windows PowerShell**, and (when installed) **PowerShell 7**, **Git Bash**, and **WSL** over **Windows ConPTY** and `xterm.js`.
- **Hybrid Command System:** Standard shell commands go straight to the active PTY; namespaced `nexus ...` commands and the Command Palette (`Ctrl+Shift+P`) control desktop panels and workflows.
- **Structured Task Runner:** Executes background binaries with structured argument arrays (no `cmd /c`) governed by **Windows Job Objects** (`KILL_ON_JOB_CLOSE`) so cancellation and shutdown leave zero orphaned processes.
- **SQLite History, FTS5 Search & Checkpoints:** Redacts common secrets before storage, supports full-text search (**SQLite FTS5**), bookmarks, notes, reusable snippets, and per-workspace checkpoints.
- *Tracking note:* Per-command line capture is supported for PowerShell profiles (via the NEXUS prompt hook) and the Task Runner; `cmd.exe`, Git Bash, and WSL record session metadata with optional output transcripts.

### 2. Developer Center
- **Workspace-Confined File Explorer & Offline Monaco Editor:** Browses and edits files strictly inside registered workspace roots (blocks path traversal), with locally bundled Monaco Editor workers.
- **Git Integration:** View staged/unstaged status, diffs, and commit logs; stage, commit, checkout branches, and stash via `git.exe`.
- **Runtime Detection & SSH Profiles:** Detects local `Git`, `Python`, `Node.js`, `Rust/Cargo`, `OpenSSH`, and `Docker/Podman`, plus SSH profiles storing passwords/passphrases in **Windows Credential Manager**.

### 3. Logs Center (`Ctrl+Shift+L`)
- Reads large files via bounded tail (up to 256 KB from EOF), supports **Live Tail** (play/pause), streaming `BufReader` search, severity filtering, persistent line bookmarks, export, and read-only **Windows Event Log** queries (`Application` & `System` channels via `wevtutil.exe`).
- Enforces strict source allowlisting (NEXUS transcripts/task outputs, permitted workspace logs, and user-approved files).

### 4. Network & TShark Center
- **Win32 IP Helper Visibility:** Enumerates local network adapters (`GetAdaptersAddresses`) and active TCP/UDP IPv4/IPv6 ports mapped to PIDs and process names (`GetExtendedTcpTable`, `GetExtendedUdpTable`, Toolhelp32).
- **Diagnostics:** Input-validated `ping.exe`, DNS resolution (`nslookup.exe` + native lookup), and `tracert.exe`.
- **Optional Wireshark / TShark Integration:** Detects `tshark.exe` and `npcap` service status without silently installing drivers, inspects `.pcap`/`.pcapng` files with display filters (`-Y`) and Protocol Hierarchy (`io,phs`), and supports explicit Start/Stop local packet captures supervised by a Job Object.

### 5. Authorized Cybersecurity Lab Workspace
- Built strictly for defensive testing, security learning, and owned/authorized labs.
- **Fail-Closed Scope Gate:** Requires a saved scope record with ownership/authorization proof, target allowlist, exclusions (always overriding allowlists), permitted test types, RFC3339 time windows, rate limits (`1–20 req/s`), and explicit user confirmation before any active test (no scope-bypass option).
- **Built-In Passive Checks:** HTTP security header auditing (`curl.exe` with `Set-Cookie` value redaction) and TLS/SSL certificate inspection (`openssl.exe`).
- **Authorized Tool Adapters & Emergency Stop:** Scope-gated integrations for `Nmap` (safe inventory profiles `-sn` / `-sT -sV`), `OWASP ZAP Baseline`, and `mitmproxy` (`127.0.0.1` only), with a one-click **Emergency Stop**, Findings Manager, Markdown report export, and SQLite audit log.

### 6. Extension System & AI Assistant
- **Extension Host:** Runs local extensions out-of-process over JSON-RPC (`stdin/stdout`) with API v1 manifest validation, optional SHA-256 integrity checks, untrusted-by-default installation, explicit permission approvals (`secrets_access` denied by default), and zero remote JS injection into the WebView. *(Out-of-process execution; not claimed as an OS/Wasm sandbox.)*
- **AI Assistant:** Provider abstraction supporting **OpenAI-compatible**, **Anthropic**, **Google Gemini**, and **local Ollama**. API keys are stored exclusively in **Windows Credential Manager**. Only user-selected, secret-redacted context snippets are shared (with full payload preview before sending), and suggested commands are staged as reviewable proposals rather than executed automatically.

---

## Monorepo Structure

```text
nexus/
├── apps/desktop/                 # React/TS/Tailwind frontend + Tauri 2 host (src-tauri)
├── crates/
│   ├── nexus-core/               # Domain types, shell detection & command registry
│   ├── nexus-terminal/           # Windows ConPTY manager & optional transcript capture
│   ├── nexus-store/              # SQLite v1–v7 migrations, FTS5 search & integrity checks
│   ├── nexus-history/            # Secret redaction & ANSI stripping
│   ├── nexus-process/            # Job Object task supervisor
│   ├── nexus-dev/                # Workspace files, Git CLI, runtimes & Credential Manager
│   ├── nexus-logs/               # Bounded log tail/search, Win Event Viewer & exports
│   ├── nexus-network/            # Win32 adapters/ports+PID, ping/DNS/tracert & TShark
│   ├── nexus-security/           # Scope Gate, passive HTTP/TLS checks, adapters & audit
│   ├── nexus-extensions/         # JSON-RPC out-of-process host & SHA-256 verification
│   └── nexus-ai/                 # Multi-provider AI gateway, context redaction & proposals
└── docs/                         # ADRs, Threat Model & Troubleshooting Guide
```

---

## Building from Source (Windows)

### Prerequisites
- Node.js & npm (`npm.cmd` in PowerShell if execution policy blocks `npm.ps1`)
- Rust toolchain (`rustup`, `rustc`, `cargo`)
- Microsoft Visual Studio C++ Build Tools (MSVC + Windows SDK)
- WebView2 Runtime (built into Windows 11)

### Build & Test Commands
```powershell
cd apps\desktop
npm.cmd install
npm.cmd run build

cd ..\..
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

cd apps\desktop
npx.cmd tauri build --bundles nsis
```

---

## Security & Documentation
- [Security Policy](SECURITY.md) & [Threat Model](docs/security/THREAT_MODEL.md)
- [User & Troubleshooting Guide](docs/USER_AND_TROUBLESHOOTING_GUIDE.md)
- [Architecture Decisions](docs/adr/0001-stack-and-conpty.md)
