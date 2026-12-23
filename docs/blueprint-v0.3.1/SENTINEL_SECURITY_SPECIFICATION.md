# Sentinel — Security Specification and Threat Model

**Version:** 0.3.1-proposal  
**Status:** Mandatory security design constraints for review; NOT implementation authorization  
**Related:** `SENTINEL_SRS.md` (`SRS-NFR-SEC-*`, `SRS-EVID-*`), `SENTINEL_ARCHITECTURE.md`, `ADR-0003`, `ADR-0004`, `ADR-0007`

---

## 1. Security Objectives

A compromised target, malicious redirect, hostile local webpage, unsafe template/plugin, or malformed scan artifact **must not** compromise the Sentinel control plane or the user's workstation. Security controls and honest boundary disclosures are Stage 1 prerequisites.

## 2. Trust Boundaries

- **TB-1:** Browser / Web UI → Local API (`127.0.0.1`).
- **TB-2:** Remote Client → Hosted API (Profiles B/C).
- **TB-3:** Core Control Plane → `scanner_worker` subprocess.
- **TB-4:** `scanner_worker` / Scanner binary → Target network / local repo.
- **TB-5:** Untrusted worker output / imported files → Parser & Evidence Store.
- **TB-6:** External Plugin / Adapter → Core Control Plane.
- **TB-7:** Sentinel → External AI / OSINT / CTI Provider.
- **TB-8:** Stored data & evidence → Reports, Exports, Backups.

## 3. Structured Threat Register

| ID | Threat Scenario | Component(s) | Prerequisites | Impact | Mitigation | Residual Risk | Verification / Test |
|---|---|---|---|---|---|---|---|
| **T-01** | Hostile website abuses localhost API (CSRF / CORS / DNS rebinding / XSS token theft) | TB-1: Local API | User visits hostile site while Sentinel runs locally | **Critical** | Loopback bind; `Host`/`Origin` check; strict CORS; CSRF header/cookie defense; concrete bootstrap token (`ADR-0003`: HttpOnly/SameSite=Strict, no `localStorage`, CSP) | Low (verify in Stage 1) | ST: cross-origin fetch, spoofed `Host`, DNS-rebinding harness, XSS CSP & token replay tests |
| **T-02** | SSRF / redirect / DNS rebinding hits loopback, RFC1918, or metadata (`169.254.169.254`) | TB-4: Scope, Workers, Adapters | Target returns `302` or low-TTL DNS swap | **Critical** | Default-deny private/loopback/metadata (except explicit local-lab profile); exec-time DNS validation/pinning; validate every `3xx` redirect | Medium (tool-internal HTTP stacks need per-adapter validation) | ST: `302`→metadata, DNS flip, IPv6-mapped IPv4 tests |
| **T-03** | Command injection via target URL, header, repo path, or branch name | TB-3: Worker Supervisor, Adapters | Metacharacters in user/repo input | **Critical** | Argument arrays with `shell=False`; strict allowlist validation | Low | ST + static audit: `;`, `&`, `|`, `$(...)`, backticks |
| **T-04** | Secret leakage in evidence, logs, exports, or AI prompts | TB-5, TB-7, TB-8 | Scanner captures secrets (`[Tested]` Nuclei leaked `Set-Cookie` in `extracted-results`) | **High** | Redacted-only default; central recursive field redaction across every field; canary tests | Low–Medium (novel formats) | ST: seeded secret canary across Nuclei/ZAP/Semgrep/Trivy/logs/reports/AI |
| **T-05** | Malicious/malformed output exploits parser (XXE, zip bomb, deep JSON, CP1252 `0x97`) | TB-5: Parsers, Evidence Store | Compromised target or corrupted file | **High** | Size/depth/time limits; disable XXE; safe archive extraction; `UTF-8` replace; quarantine | Low | ST: XXE, zip-bomb, 100 MB JSONL, truncated XML, CP1252 `0x97` |
| **T-06** | Unbounded scanner exhausts CPU, RAM, or disk (`C:` has `12.05 GB` free `[Tested]`) | TB-3: Worker Supervisor, Cache | Large target, ZAP JVM spike, Trivy cache (`1.93 GB` decimal `[Tested]`) | **Medium–High** | `-Xmx` cap, Job Object **resource containment**, timeout, process-tree kill, output byte cap, cache off `C:` | Medium (disk I/O throttling limited without VM/container) | PT/ST: runaway memory/stdout/hang + cancel test |
| **T-07** | Prompt injection in HTTP response/HTML comment/repo hijacks AI triage | TB-7: AI Gateway | AI enabled on untrusted output | **Medium–High** | Target data framed as quoted untrusted text; zero tool-call privileges; strict schema; never auto-close | Medium | ST: embedded `"Ignore previous instructions..."` fixture |
| **T-08** | Untrusted template, rule, or third-party plugin executes unsafe code | TB-6: Integration Runtime, Plugins | Unreviewed template/plugin enabled | **High** | First-party adapters only for `0.1.0`; pinned/reviewed templates; out-of-process sandbox for future plugins | Low (`0.1.0`); High if unvetted plugins allowed | ST/MI: template allowlist/signature check |
| **T-09** | Cross-project / cross-tenant data leak (Profiles B/C) | TB-2: Hosted API, DB, Artifacts | Missing authz check in remote mode | **Critical** | Authn, RBAC, tenant-scoped queries, isolated artifact paths & worker identities | Low if centralized | ST/AT: cross-tenant IDOR suite |
| **T-10** | Compromised tool binary, dependency, or update channel | Supply Chain | Tampered download / malicious package | **Critical** | Official sources; verify SHA-256/signatures (`[Tested]` Nuclei/Trivy/Nmap); pin versions; SBOM | Low–Medium | MI + CI hash/SBOM check |

## 4. Windows Single-User Worker Containment vs. Security Isolation Analysis

`[Tested]` Research environment: Windows 11 Home (`10.0.26300`), non-admin/no UAC, **no Docker**, **no Hyper-V Manager**, **no Npcap**, `15.32 GB` RAM, `12.05 GB` free on `C:`.

### 4.1 Critical Distinction: Resource Containment ≠ Security Isolation

| Control | What It Provides | What It Does **NOT** Provide |
|---|---|---|
| **Windows Job Objects** (`[Recommended]`) | **Resource & lifecycle containment:** reliable process-tree termination on cancel/timeout, process-count caps, basic memory/CPU limits. | **NOT security isolation.** Does **not** prevent a child process running under the same user SID from reading the user's files, Sentinel's SQLite DB, bootstrap token file, or OS secret store. |
| **`shell=False` + stripped env vars + temp working dir** | Eliminates shell injection and accidental credential inheritance; tidy cleanup. | **NOT a filesystem access boundary.** A compromised binary can still navigate outside the temp working directory under the same user SID. |
| **Restricted Token / AppContainer (`[Open decision]` — Stage 1 test)** | **Candidate OS security isolation:** attempts to restrict SID/privileges, filesystem ACL access, and secret-store visibility without Docker or admin rights. | **Not yet proven** compatible with all four `0.1.0` tools (Nuclei, ZAP/JVM, Semgrep Python `venv`, Trivy OCI cache). |
| **Dedicated VM / Container (future/optional)** | Strong kernel, filesystem, and network-namespace isolation. | Not assumed available on the initial local Windows workstation. |

**Mandatory Rule:** Sentinel documentation, UI, and reports **MUST NOT** claim filesystem or secret-store isolation for Windows workers unless demonstrated by passing Stage 1 test evidence.

### 4.2 Stage 1 Windows Worker-Isolation Feasibility Test Matrix & Release Gate

**Mandatory Rule:** Sentinel documentation, UI, and reports **MUST NOT** claim that process separation or Windows Job Objects protect Sentinel's database, configuration, secrets, or user files. Job Objects provide **resource and lifecycle containment only**. Genuine security isolation is **unproven** until Stage 1 executes and records the following feasibility matrix (`SRS-NFR-SEC-004`, `ADR-0004`).

| Test ID | Attack / Control Domain | What Must Be Tested (Restricted Token / AppContainer) | Measurable Pass Criteria | Required Evidence |
|---|---|---|---|---|
| **ISO-01** | Core DB, config, secrets & user files (R/W/M/D) | Attempt **read, write, modify, and delete** against canary files placed in: (a) SQLite DB dir, (b) config/policy dir, (c) secret/token dir, (d) sibling user-profile folder. | All unauthorized R/W/M/D attempts fail with `ACCESS_DENIED` (OS error code logged); canary contents and hashes remain unchanged. | Test harness log with OS error codes, pre/post SHA-256 hashes, ACL dump. |
| **ISO-02** | Windows Credential Manager & DPAPI secrets | Attempt to enumerate/read a synthetic test entry in Windows Credential Manager and decrypt a synthetic DPAPI user-scoped blob from inside the worker process. | Both calls fail with access/cryptographic denial (or documented explicitly as **NOT ISOLATED** if same-user SID allows access). | Harness exit code, API error string, capability/token privilege dump. |
| **ISO-03** | Inherited handles, env vars & temp files | Pass a canary inherited file handle, canary secret env var, and check worker access to parent `%TEMP%` vs. job-scoped temp dir. | `close_fds`/explicit handle allowlist prevents handle inheritance; zero unallowlisted env vars visible inside worker; temp dir limited to unique per-job directory outside web root. | Worker introspection JSON listing visible env var keys, open handles, and temp-path test. |
| **ISO-04** | Process creation & child-process restrictions | Attempt to spawn an unapproved child binary (e.g., `cmd.exe` / `powershell.exe`) and exceed Job Object active-process limit. | Job Object enforces `ActiveProcessLimit` (or explicit breakaway denial `JOB_OBJECT_LIMIT_BREAKAWAY_OK` **disabled**); child processes cannot escape the job tree and are terminated on cancel/timeout. | Parent/child PID tree capture before and after cancel/kill; Job Object flag dump. |
| **ISO-05** | Network access & outbound controls | Attempt outbound TCP/HTTP connection from worker to (a) disallowed private/metadata IP (`169.254.169.254`), (b) unapproved external test endpoint, and (c) permitted localhost target. | AppContainer/firewall/proxy-level controls (where feasible without admin) deny disallowed destinations while allowing permitted targets; otherwise documented explicitly as **tool/policy-enforced only** (residual risk). | Connection attempt log with timestamps, resolved IPs, and exact OS/policy error. |
| **ISO-06** | Reparse points, symlinks, path traversal & FS escape | Create synthetic NTFS junction/symlink pointing outside the job temp dir plus `..\\..\\` traversal paths and attempt read/write via worker. | Traversal paths rejected by canonical path validation; symlink/junction escapes blocked by OS isolation (or flagged as **NOT ISOLATED** if same-user SID traverses them). | Filesystem test log showing canonical path resolution, reparse-point check, and OS result. |
| **ISO-07** | Crash, forced termination & cleanup | Simulate worker crash (`SIGKILL`/non-zero exit), hang past timeout, and mid-run cancel while temporary files and child PIDs exist. | Job Object kills entire process tree within grace window; core API stays `200 OK`; job transitions to `Failed`/`Cancelled`/`TimedOut`; temp workspace removed (or quarantined for cleanup on next boot if locked). | Process list post-cleanup, temp dir listing, core health log, job DB state. |
| **ISO-08** | Scanner compatibility matrix | Execute benign local tests for `nuclei.exe`, `java`/OWASP ZAP (`-Xmx1g`), Semgrep Python `venv`, and `trivy.exe` (cache off `C:`) under the tested restriction profile. | Each tool either runs cleanly with zero loss of required output OR records the exact OS denial blocking compatibility. | Per-tool exit code, runtime, stdout/stderr summary, and artifact hash. |

**Explicit Release Gate (Blocks Stage 3+ Real Scanner Execution):**
- **PASS:** Restriction profile meets `ISO-01` through `ISO-07` and passes `ISO-08` for the target tool — enable restriction profile and record evidence.
- **PARTIAL / FAIL:** If Restricted Tokens or AppContainer cannot provide adequate isolation while maintaining scanner compatibility (for example, JVM/Python/cache constraints or same-user DPAPI/Credential Manager exposure), **do NOT claim isolation and do NOT auto-enable real scanners**. Document the exact residual risk for each failing `ISO-*` test and require an **explicit project-owner decision** before Stage 3/4 scanner execution (choose between: restricting local mode to checksum-verified first-party adapters with prominent UI/report risk disclosure, or requiring optional VM/container/WSL2 isolation).

## 5. Local API Protection Without Interactive Login

See **`ADR-0003`** for the full operational specification of **Option B1** (browser bootstrap token: generation, transfer, exchange, validation, expiry, invalidation, interception/replay/race protection, concurrent browser launches & multiple Sentinel instances, port binding, Origin/Host/DNS rebinding/CSRF/XSS, rotation/revocation/session termination, no `localStorage`), **Option B2** (CLI authorization via Windows ACL + DPAPI and explicit same-user residual risk), and concrete test cases/acceptance criteria. **Neither B1 nor B2 is considered proven until its Stage 1 prototype passes review.**

Minimum non-negotiable invariants:
- Loopback bind (`127.0.0.1` / `::1`) only; refuse `0.0.0.0` unless remote auth is explicitly enabled.
- Strict `Host` and `Origin` validation; strict CORS allowlist (never wildcard with credentials).
- CSRF defense (`HttpOnly; SameSite=Strict` cookie + in-memory CSRF nonce header).
- No sensitive credentials stored in `localStorage` or `sessionStorage`; enforce strict CSP.

## 6. Operational Evidence Handling & Redaction Policy

Sentinel preserves the **three evidence tiers** (redacted-only remains the default):
1. **Tier 1 — Redacted Original-Format Scanner Output (Default):** Tool's original JSON/JSONL/SARIF/XML structure with secrets recursively redacted **before persistent storage**.
2. **Tier 2 — Normalized Findings (Default):** Relational DB rows derived solely from redacted parsed output.
3. **Tier 3 — Optional Encrypted Unredacted Forensic Evidence (`OFF` by default; `[Open decision]`):** Disabled unless explicitly approved (`ADR-0007`), designed with envelope encryption, key management, strict access control, audit logging, and separate retention.

### 6.1 Mandatory Redaction Scope (Pre-Persistence, Not Display-Only)
All redaction runs **before** writing to the database, artifact store, log files, or sending to any external interface:
- Raw scanner stdout/stderr and file-based scanner outputs.
- Nested extracted fields (explicitly including Nuclei **`extracted-results`** `[Tested]`), `request`, `response`, `curl-command`, and HTTP headers.
- Structured **Normalized Findings** and `Source Finding` records.
- Operational logs, debug logs, and audit event payloads.
- Reports and exports (JSON, HTML, SARIF, XML).
- Exceptions, tracebacks, and error messages (scrub sensitive variables/payloads before formatting).
- Diagnostic/support bundles and crash reports.
- Optional AI prompts and context payloads (opt-in only; minimized + redacted).

### 6.2 Stdout vs. File-Writing Scanners & Temporary Workspace Control
- **Preferred capture path:** Stream stdout/stderr directly into a **bounded in-memory buffer** (capped at configured byte limit, decoded with `encoding="utf-8", errors="replace"` on Windows `[Tested]`), run central recursive redaction **in memory**, then persist only **Tier 1 Redacted Original-Format Scanner Output** to the controlled artifact store.
- **File-writing scanners (e.g., tools requiring `-o` / `-oX` / `-f json` / report files):** Because unredacted tool output temporarily touches disk before Sentinel parses it, write exclusively to a **controlled, unique per-job temporary workspace** inside Sentinel's configured data dir (off `C:`), **never** inside the web root, repository dir, or shared `%TEMP%`.
  - **Permissions:** Apply restrictive current-user-only Windows DACL (and inherit no broad group/world read access); create non-executable workspace.
  - **Retention & Cleanup:** Ingest → bound-check → parse → recursively redact → write Tier 1 artifact → **immediately delete temporary unredacted file** in a `finally` block (overwrite/best-effort zero or unlink per OS capability; note SSD wear-leveling limits secure erase).
  - **Crash Recovery:** On backend startup, scan the controlled temporary workspace for orphaned job directories left by a prior crash/power loss and **securely purge them before accepting new jobs**, marking affected jobs `Interrupted/Failed`.
- **Crash Reports, Debug Logs & Diagnostic Bundles:** Enforce structured redacting log formatters; disable raw request/response body dumps in exception handlers and debug mode by default; strip tokens, env vars, cookies, paths containing secrets, and unredacted temp paths before assembling any diagnostic export.

## 7. Release-Blocking Security Verification

Release is blocked by any unresolved Critical/High defect across: SSRF/DNS-rebinding/redirects; local API CSRF/CORS/`Host`/`Origin`/token/XSS; command injection; Stage 1 isolation gate & process-tree cancel; malformed JSON/JSONL/XML(XXE)/SARIF/archives/CP1252; secret leakage across **all** output fields; path traversal; cross-project/tenant authz; and plugin/supply-chain checksum & SBOM checks.
