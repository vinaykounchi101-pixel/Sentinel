# Sentinel — Security Specification and Threat Model

**Version:** 0.3-proposal  
**Status:** Mandatory security design constraints for review; NOT implementation authorization  
**Related:** `SENTINEL_SRS.md` (`SRS-NFR-SEC-*`), `SENTINEL_ARCHITECTURE.md`, `ADR-0003`, `ADR-0004`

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

### 4.2 Stage 1 Restricted Token / AppContainer Feasibility Test & Release Gate

Before Stage 3 exposes real scanners, Stage 1 **must** execute and record a feasibility test (`SRS-NFR-SEC-004`, `ADR-0004`):
1. **Canary Filesystem & Secret-Store Denial Test:** Attempt to read a canary file placed in (a) Sentinel's DB directory, (b) Sentinel's bootstrap-token/secret-store path, and (c) a sibling user-profile folder from inside a worker launched with a Restricted Token and/or AppContainer.
2. **Tool Compatibility Matrix:** Test whether `nuclei.exe`, `java`/OWASP ZAP, Semgrep Python `venv`, and `trivy.exe` function correctly with only allowlisted binary/cache/temp paths and scoped target network access.
3. **Explicit Release Gate:**
   - **If PASS:** Enable the verified restriction profile for supported adapters and record test evidence.
   - **If PARTIAL / FAIL:** **Do NOT silently downgrade and claim isolation.** Escalate to the project owner before Stage 3 with documented residual risk: either (a) restrict local non-admin mode strictly to trusted, checksum-verified first-party adapters with explicit UI/report risk disclosure, or (b) require optional WSL2/VM/container isolation for higher-risk execution.

## 5. Local API Protection Without Interactive Login

See **`ADR-0003`** for the full comparison of Options `B1`, `B2`, and `B3`, browser token delivery, CLI authorization, lifecycle/revocation, XSS considerations, and mandatory CSRF/DNS-rebinding verification tests. Minimum non-negotiable invariants:
- Loopback bind (`127.0.0.1` / `::1`) only; refuse `0.0.0.0` unless remote auth is explicitly enabled.
- Strict `Host` and `Origin` validation; strict CORS allowlist (never wildcard with credentials).
- CSRF defense (SameSite=Strict cookie + custom header / CSRF token).
- No bootstrap token stored in `localStorage`/`sessionStorage`; apply strict Content Security Policy (CSP).

## 6. Three-Tier Evidence Protection Policy

1. **Redacted Original-Format Scanner Output (Default):** Tool's original JSON/JSONL/SARIF/XML structure with secrets recursively redacted *before* disk persistence (covering `request`, `response`, `curl-command`, **`extracted-results`**, headers, logs, errors, exports, AI inputs).
2. **Normalized Findings (Default):** Relational DB rows derived from redacted output.
3. **Optional Encrypted Unredacted Forensic Evidence (`OFF` by default; `[Open decision]`):** Requires explicit opt-in, encryption, key management, strict access control, audit logging, and separate retention before ever being implemented (`ADR-0007`).

## 7. Release-Blocking Security Verification

Release is blocked by any unresolved Critical/High defect across: SSRF/DNS-rebinding/redirects; local API CSRF/CORS/`Host`/`Origin`/token/XSS; command injection; Stage 1 isolation gate & process-tree cancel; malformed JSON/JSONL/XML(XXE)/SARIF/archives/CP1252; secret leakage across **all** output fields; path traversal; cross-project/tenant authz; and plugin/supply-chain checksum & SBOM checks.
