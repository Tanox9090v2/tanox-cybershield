# Tanox CyberShield

**Language:** **English** | [Français](README.fr.md)

**Tanox CyberShield** is a standalone, **100% offline, open-source antivirus for Windows 10/11, Linux, and macOS** written in Rust, with an **optional AI advisor (disabled by default)**.

Pre-built binaries for **Windows 10/11 (x64)**, **Linux (x64 & ARM64)**, and **macOS (Apple Silicon arm64 & Intel x64)** are available in [GitHub Releases](https://github.com/Tanox9090v2/tanox-cybershield/releases).

### Quick Install (`curl` / PowerShell — automatic SHA-256 verification)

- **Linux (x64 & ARM64) & macOS (arm64 & x64):**
  ```bash
  curl -fsSL https://github.com/Tanox9090v2/tanox-cybershield/releases/latest/download/install.sh | bash
  ```
- **Windows 10 / 11 (x64 — PowerShell):**
  ```powershell
  irm https://github.com/Tanox9090v2/tanox-cybershield/releases/latest/download/install.ps1 | iex
  ```

It requires no third-party servers, no user account, no telemetry, and no cloud API keys to protect your PC. If every external website disappears, protection continues uninterrupted.

---

## Key Features

- **Separated Windows Service & Lightweight Native UI**:
  - `tanox-cybershield-svc.exe`: background Windows service that keeps protecting your PC even when the UI window is closed.
  - `TanoxCyberShield.exe`: lightweight native Rust UI (`eframe`/`egui`) with system tray integration and Explorer right-click scanning (`--scan <path>`).
  - Protected local IPC over a Windows Named Pipe (`\\.\pipe\TanoxCyberShieldSvc`) rejecting remote clients (`PIPE_REJECT_REMOTE_CLIENTS`) and enforcing elevated Administrator verification (`TokenElevation` + `BUILTIN_ADMINISTRATORS`) for privileged actions (pausing/disabling shields, exclusions, quarantine restore/delete, settings).
- **Offline Multi-Layer Detection Engine**:
  - Pure-Rust **YARA-X** rules bundled in the installer (malicious scripts, PE anomalies, Office macros, ransomware indicators, EICAR test signature).
  - Streaming **SHA-256** hash database.
  - **PE32/PE64 analyzer** (RWX sections, suspicious API import combinations, double extensions, masqueraded executables) paired with Windows **Authenticode (`WinVerifyTrust`)** verification to avoid false positives on signed system binaries.
  - Script analyzer (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta`, `.wsf`) and Office macro detection (OOXML `vbaProject.bin` & OLE2).
  - Hardened archive inspection (`.zip`, `.tar.gz`) with strict **anti-zip-bomb** limits (max depth, compression ratio, total uncompressed bytes, entry count) and `..` path-traversal rejection.
  - Optional **ClamAV** secondary engine via external CLI subprocess (`clamscan` / `clamdscan`), strictly respecting ClamAV's GPL v2 license with zero linking.
- **Scans & Real-Time Protection**:
  - Quick, Full, Custom, USB drive, and Explorer right-click scans with **Pause / Resume / Stop** and **scheduled scans**.
  - Real-time monitoring of **Downloads**, **Desktop**, **Temp**, **Startup** folders, **USB drive arrivals**, and **newly launched processes**.
- **Behavioral Detection**:
  - Mass file modification / encryption bursts (ransomware-like behavior).
  - Windows startup persistence additions (`Run` / `RunOnce`).
  - Hidden or encoded PowerShell execution.
  - New Windows scheduled tasks.
- **Crash-Safe Encrypted Quarantine (AES-256-GCM)**:
  - Authenticated **AES-256-GCM** encryption using a 256-bit master key protected by **Windows DPAPI**.
  - Atomic 2-phase Write-Ahead Log (WAL): zero file loss even on sudden power loss or process termination mid-quarantine.
  - Exact restoration to original path and **explicitly confirmed deletion only** (never automatic deletion).
- **Control, Comfort & Clean Uninstall**:
  - Independent switches for Real-Time, Behavioral, Local Network/Web shield, and AI.
  - Pause for **15 minutes**, **1 hour**, or **until reboot** with Administrator confirmation (UAC) and a prominent status banner.
  - Exclusions (paths, extensions, SHA-256), event history, discreet Game Mode, exportable HTML and JSON reports.
  - Clean uninstaller that removes the service, scheduled tasks, Explorer context menu entries, registry keys, shortcuts, and program files with zero leftovers.
- **Offline-First Signature Updates**:
  - Ships with a starter database bundled in the installer.
  - When online, updates only from verified official public feeds (e.g., Abuse.ch MalwareBazaar CC0), verifies integrity and compiles rules in staging before atomic swap, with **automatic rollback** to the previous valid database if an update is corrupted.

---

## Optional AI Advisor (Disabled by Default)

- **Off by default**: every detection and protection feature works identically without AI.
- Supports **Ollama** (`http://127.0.0.1:11434`), **LM Studio** (`http://127.0.0.1:1234/v1`), or any **OpenAI-compatible API** (local or remote).
- Auto-detection of local servers, model listing, "Test" button, strict timeout (15s default — protection never blocks waiting for AI).
- API keys are encrypted locally using **Windows DPAPI** and never written in plaintext.
- **Strict safety boundaries**:
  - The AI only explains alerts in plain language and provides an advisory opinion.
  - It cannot delete files, execute commands, modify settings, or override the detection engine to declare a threat safe.
  - Built-in prompt-injection defenses treat analyzed file data as hostile and validate a strict JSON response schema.
  - For online APIs, the UI previews the exact JSON payload and requires explicit user consent before sending. By default, only technical metadata (hash, triggered rules, PE imports) is sent — never the full file — and Windows usernames are masked as `<USER>`.

---

## Known Limitations (Stated Honestly)

1. **No Microsoft-signed kernel driver**: blocking a file before it is opened at kernel level requires an EV/WHQL-signed minifilter driver. Tanox CyberShield never installs unsigned drivers and never enables Windows Test Mode. Real-time protection scans files immediately upon creation/modification and monitors suspicious behaviors.
2. **Complementary protection**: Tanox CyberShield does not register with Windows Security Center (WSC) and never disables Microsoft Defender or other antivirus solutions (such as ESET). It is designed to coexist cleanly alongside them.
3. **No independent AV lab certification yet**: the project is open source and transparent about both its capabilities and its limits.

---

## Building from Source

### Prerequisites
- Windows 10 or Windows 11 (x64)
- Rust stable toolchain (`x86_64-pc-windows-msvc`)
- Visual Studio Build Tools (MSVC linker)

### Build & Test Commands

```powershell
# Run unit tests
cargo test --locked --workspace
.\scripts\build-windows.ps1
```

The script writes a self-contained setup with bundled rules, a portable archive and checksums to `dist/QA-Windows-x64/`. Python 3 and MSVC build tools are required.

---

## Privacy & Licenses

- **Zero telemetry**, zero accounts, zero mandatory remote servers.
- Project license: **MIT** (see [LICENSE](LICENSE)).
- Verified third-party signature feeds & crate licenses: see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

---

## ☕ Soutenir / Support (Buy Me a Coffee)

[![Buy Me a Coffee — 1€](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-PayPal%201%E2%82%AC-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=000000)](https://paypal.me/LezLez3800/1)

**🇫🇷 Français**  
Si ce projet vous est utile et que vous souhaitez soutenir mon travail, vous pouvez m'offrir un café via PayPal (1 € par défaut, ou le montant de votre choix) :
- Offrir un café (1 € par défaut) : [paypal.me/LezLez3800/1](https://paypal.me/LezLez3800/1)
- Montant libre : [paypal.me/LezLez3800](https://paypal.me/LezLez3800)

**🇬🇧 English**  
If you find this project useful and would like to support my work, you can buy me a coffee via PayPal (€1 by default, or any amount you choose):
- Buy me a coffee (€1 default): [paypal.me/LezLez3800/1](https://paypal.me/LezLez3800/1)
- Custom amount: [paypal.me/LezLez3800](https://paypal.me/LezLez3800)
