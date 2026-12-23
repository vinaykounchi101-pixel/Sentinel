# Sentinel — Security Specification and Threat Model

**Version:** 0.2-proposal  
**Status:** Mandatory security design constraints for review; NOT implementation authorization  
**Related:** `SENTINEL_SRS.md` (`SRS-NFR-SEC-*`), `SENTINEL_ARCHITECTURE.md`

---

## 1. Security Objectives

Sentinel orchestrates tools that make network requests, parse untrusted responses/archives, and inspect sensitive repositories. A compromised target, malicious redirect, hostile local webpage, unsafe template/plugin, or malformed scan artifact **must not** compromise the Sentinel control plane or the user's workstation. Security is a Stage 1 prerequisite, not a later hardening pass.

## 2. Trust Boundaries

1. **TB-1:** Browser / Web UI → Local API (`127.0.0.1`).
2. **TB-2:** Remote Client → Hosted API (Profiles B/C).
3. **TB-3:** Core Control Plane → `scanner_worker` subprocess.
4. **TB-4:** `scanner_worker` / Scanner binary → Target network / local repo.
5. **TB-5:** Untrusted worker output / imported files → Parser & Evidence Store.
6. **TB-6:** External Plugin / Adapter → Core Control Plane.
7. **TB-7:** Sentinel → External AI / OSINT / CTI Provider.
8. **TB-8:** Stored data & evidence → Reports, Exports, Backups.

## 3. Structured Threat Register

| ID | Threat Scenario | Affected Component(s) | Prerequisites | Impact | Mitigation | Residual Risk | Verification / Test |
|---|---|---|---|---|---|---|---|
| **T-01** | Hostile website abuses localhost API (CSRF / CORS / DNS rebinding) to launch scans or read findings | TB-1: Local API | User visits malicious webpage while Sentinel runs locally | **Critical** — unauthorized local scanning, data theft | Bind loopback only; validate `Host`/`Origin`; strict CORS (no wildcard); CSRF defenses; non-browser-readable local bootstrap token; reject unexpected content types | Low (dependent on token storage & browser hygiene) | ST: cross-origin fetch, spoofed `Host`, DNS-rebinding harness |
| **T-02** | SSRF / redirect / DNS rebinding hits loopback, RFC1918, or cloud metadata (`169.254.169.254`) | TB-4: Scope Service, Workers, Adapters | Target returns `302` redirect or low-TTL DNS swap | **Critical** — internal network probe, cloud credential theft | Default-deny private/loopback/metadata ranges (except explicit local-lab profile); resolve DNS at exec time & pin/revalidate; validate every `3xx` redirect; block alternate IP encodings | Medium (scanners with internal HTTP clients require tool-specific proxy/config checks) | ST: `302` to metadata IP, DNS flip server, IPv6-mapped IPv4 tests |
| **T-03** | Command injection via target URL, header, repo path, or branch name | TB-3: Worker Supervisor, Adapters | Malicious user/repo input containing shell metacharacters | **Critical** — arbitrary OS command execution | Strict argument arrays with `shell=False`; strict input allowlist validation; never construct shell strings | Low | ST + static audit: `;`, `&`, `|`, `$(...)`, backtick payloads |
| **T-04** | Secret leakage in persisted evidence, logs, exports, or LLM prompts | TB-5, TB-7, TB-8: Redaction Pipeline, Evidence, Reporting, AI | Scanner captures `Cookie`, `Set-Cookie`, `Authorization`, API keys (`[Tested]` Nuclei leaked cookie in `extracted-results`) | **High** — credential exposure | Mandatory central recursive field redaction **everywhere** (incl. `extracted-results`, `request`, `response`, `curl-command`); pattern + structural redaction; canary tests | Low–Medium (novel secret formats may slip regex) | ST: seeded secret canary across Nuclei/ZAP/logs/HTML/AI payload |
| **T-05** | Malicious/malformed scanner output crashes core or exploits parser (XXE, zip bomb, deep JSON) | TB-5: Parsers, Evidence Store | Compromised target or corrupted file | **High** — DoS, file read, memory exhaustion | Size/depth/time limits; disable XML XXE/external entities; safe archive extraction (no traversal/symlinks); quarantine malformed output | Low | ST: XXE XML, zip-bomb, 100 MB JSONL, truncated output, CP1252 `0x97` |
| **T-06** | Unbounded scanner exhausts CPU, RAM, or disk (`C:` has only `12.05 GB` free `[Tested]`) | TB-3: Worker Supervisor, Cache | Large target, ZAP JVM spike, Trivy cache growth (`1.93 GB` decimal `[Tested]`) | **Medium–High** — host instability, disk exhaustion | Explicit `-Xmx` cap, Windows Job Object limits, wall-clock timeout, process-tree kill, output byte cap, configurable cache path off `C:` | Medium (without VM/container, strict disk I/O throttling on Windows is limited) | PT/ST: simulated runaway memory/stdout/hanging process + cancel test |
| **T-07** | Prompt injection in target HTTP response/HTML comment/repo file hijacks AI triage | TB-7: AI Gateway | AI enabled on untrusted scan output | **Medium–High** — misleading triage, hidden findings, unsafe suggestions | Frame target data as untrusted quoted input; zero tool-execution rights; strict output schema; AI never auto-closes findings | Medium (residual hallucination/persuasion risk) | ST: embedded `"Ignore previous instructions..."` fixture |
| **T-08** | Untrusted Nuclei YAML template, Semgrep rule, or third-party plugin executes unsafe code | TB-6: Integration Runtime, Plugins | Unreviewed template/plugin enabled | **High** — local file read, outbound callbacks, code exec | First-party adapters only initially; pin/review templates; prohibit unsigned/untrusted templates; out-of-process permission sandbox for future plugins | Low initially; High if marketplace added later | ST/MI: template signature/allowlist check & policy test |
| **T-09** | Cross-project or cross-tenant data access in remote multi-user deployment | TB-2: Hosted API, Persistence, Artifact Store | Remote Profile B/C with missing authz check | **Critical** — data breach between users/tenants | Mandatory authn, RBAC, tenant-scoped queries, isolated artifact paths & worker identities | Low if enforced centrally; High if ad-hoc | ST/AT: cross-tenant IDOR test suite |
| **T-10** | Compromised tool binary, dependency, or update channel | Supply Chain | Tampered download or malicious package | **Critical** — workstation compromise | Official sources only; verify SHA-256 checksums/signatures (`[Tested]` on Nuclei/Trivy/Nmap); pin tested versions; maintain SBOM | Low–Medium | MI + CI dependency/hash verification |

## 4. Explicit Windows Single-User Isolation Analysis

`[Tested]` Baseline research environment: Windows 11 Home (`10.0.26300`), non-admin/no UAC, **no Docker**, **no Hyper-V Manager**, **no Npcap**, `15.32 GB` RAM (`~4.94–5.14 GB` free during desktop use), `12.05 GB` free on `C:`.

**What IS feasible without Docker, Npcap, or admin privileges `[Recommended / Assumption — prototype in Stage 1]`:**
1. Separate `scanner_worker` OS process outside the trusted control-plane PID.
2. **Windows Job Objects** assigned to worker processes for process-tree termination on cancel/timeout and basic memory/process-count caps.
3. Explicit `shell=False` argument arrays and minimal environment variable allowlist (never pass core tokens/API keys to scanner processes).
4. Dedicated temporary working directory per job outside executable/repo/system directories, cleaned post-execution.
5. Tool-level caps (e.g., ZAP `-Xmx1g`, Nuclei `-duc -ni -ud`, bounded spider depth/rate).
6. Robust stdout/stderr byte limits and `encoding="utf-8", errors="replace"` decoding (`[Tested]` fix for ZAP CP1252 `0x97`).

**What is NOT guaranteed without VM/container/admin (Honest Residual Risk):**
- A non-admin Windows child process still runs under the same user SID unless OS sandbox primitives (e.g., Restricted Tokens / AppContainer — `[Open decision]` to evaluate in Stage 1) are successfully applied.
- It **cannot** provide the same kernel/filesystem/network-namespace isolation as a dedicated Linux VM or container.
- Therefore, **local single-user mode is suited for assessing owned/authorized targets with reviewed first-party adapters**, not running arbitrary hostile third-party plugins.

## 5. Local API Protection Without Interactive Login

Initial local mode may omit a login screen, **NOT** API authentication/authorization:
- Bind loopback (`127.0.0.1`) only; refuse `0.0.0.0` unless remote auth is explicitly enabled.
- Strict `Host` and `Origin` header validation; strict CORS allowlist (never `*` with credentials).
- CSRF token/header defense for state-changing requests.
- Non-browser-readable local bootstrap token / proof-of-possession (`[Open decision]` exact mechanism in ADR-0003).
- Request-size limits, content-type enforcement, and DNS-rebinding defense.

## 6. Secret and Evidence Protection

- Mandatory recursive field redaction across `request`, `response`, `curl-command`, **`extracted-results`** (`[Tested]` Nuclei gap), headers, logs, error messages, exports, and AI inputs.
- Sensitive patterns: `Authorization`, `Cookie`, `Set-Cookie`, Bearer tokens, API keys, passwords, session IDs, private keys, cloud credentials, connection strings.
- Raw unredacted artifacts are **not** stored by default; an optional encrypted unredacted mode is an `[Open decision]`.
- SHA-256 hashes recorded for stored artifacts.

## 7. Minimum Release-Blocking Security Tests

Release is **blocked** by any unresolved Critical or High defect across:
1. SSRF, `3xx` redirects, DNS rebinding, IPv4/IPv6 tricks, and metadata IP blocking.
2. Localhost API CSRF, CORS, `Host`/`Origin`, and bootstrap token validation.
3. Command injection (`shell=False`) and unsafe argument handling.
4. Worker crash isolation, resource exhaustion, and process-tree cancellation.
5. Malicious/malformed JSON, JSONL, XML (XXE), SARIF, archives, and CP1252 output.
6. Secret leakage across **all** output fields (including `extracted-results`), logs, reports, and AI payloads.
7. Path traversal and unsafe filenames.
8. Cross-project and cross-tenant authorization (remote profiles).
9. Plugin permission boundaries and supply-chain checksum/SBOM checks.
