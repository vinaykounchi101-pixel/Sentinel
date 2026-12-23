# Sentinel — Architecture Decision Records (ADRs)

**Version:** 0.3.1-proposal  
**Status:** Proposed ADR register for project-owner review — **NO ADR is marked Final/Approved for coding; neither B1 nor B2 is proven until its Stage 1 prototype passes review**  
**Related:** `SENTINEL_ARCHITECTURE.md`, `SENTINEL_SECURITY_SPECIFICATION.md`, `SENTINEL_PROJECT_STRUCTURE.md`

---

## Status Legend

- **Agreed Direction (Implementation Pending)** — Strategic direction confirmed; technical implementation awaits approval/prototyping.
- **Proposed** — Engineering recommendation awaiting owner sign-off.
- **Open** — Requires project-owner decision before implementation planning.

---

## ADR-0001: Modular Monolith Control Plane + Isolated Workers
- **Status:** Proposed (aligns with Agreed Direction)
- **Context:** Serve web, CLI, desktop (later), API, and background workflows locally on `15.32 GB` RAM Windows without Docker, evolving to self-hosted/cloud later.
- **Recommendation:** Modular monolith control plane + separate `scanner_worker` OS subprocesses. Avoids premature microservices overhead.
- **Revisit When:** Multi-tenant cloud scale or independent component SLAs require service splitting.

## ADR-0002: Backend, Frontend, CLI & Monorepo Stack
- **Status:** Open (candidates recommended)
- **Proposed Candidates:** Python + FastAPI, Next.js + React + Tailwind CSS, Python CLI framework, SQLAlchemy + Pydantic, Pytest.
- **Security Note:** Dual-language (Python + TypeScript) supply chain requires SBOM and automated vulnerability scanning for both.

## ADR-0003: Local API Bootstrap Token & Browser Security (No-Login Single-User Mode)
- **Status:** Open — **NOT proven until Stage 1 prototype passes review** (mandatory Stage 0/1 security gate)
- **Context:** Local single-user Windows mode omits an interactive login screen, yet hostile browser tabs or local processes can attack `127.0.0.1` APIs via CSRF, CORS misconfig, DNS rebinding, token replay/races, or XSS.

### Concrete Alternatives Evaluated

| Option | Mechanism | Browser Token Delivery | CLI Authorization | Pros | Cons / Risks |
|---|---|---|---|---|---|
| **A (Rejected)** | Unauthenticated loopback API | None | None | Zero friction | **Unsafe.** Vulnerable to CSRF, DNS rebinding, drive-by local scanning. |
| **B1 (`[Recommended]` candidate)** | Ephemeral per-process CSPRNG one-time launch code exchanged for `HttpOnly; SameSite=Strict` session cookie + in-memory CSRF nonce | URL fragment `#launch=<code>` → one-time `POST /api/v1/auth/local/exchange` | Pairs with `B2` or `B3` | No `localStorage` persistence; fragment withheld from HTTP/Referer; CSRF & replay resistant | Requires atomic exchange, strict CSP, and launcher coordination; **unproven until prototyped**. |
| **B2 (`[Recommended]` CLI candidate)** | Windows ACL + DPAPI-protected local runtime token file (`%LOCALAPPDATA%\Sentinel\instances\<id>\runtime.token`) | Launcher exchanges token via `POST` into HttpOnly cookie (if used without `B1`) | CLI reads/decrypts file & sends `Authorization: Bearer <token>` | Smooth headless CLI/script auth | **Residual risk:** malicious process running as the **same Windows user** can read ACL/DPAPI user-scoped files. |
| **B3 (Future/optional hybrid)** | User-SID ACL-restricted **Windows Named Pipe** IPC for CLI/desktop + `B1` loopback HTTP for Web UI | Same as `B1` | Named Pipe IPC (zero TCP exposure for CLI) | Shrinks TCP attack surface for CLI | Additional IPC complexity; evaluate if warranted. |
| **C** | Full interactive local username/password login | Standard login form | `sentinel login` | Familiar enterprise model | Conflicts with agreed no-login single-user local UX. |

### Option B1 — Operational Browser Bootstrap Specification
1. **Generation & Secure Transfer:** Backend generates a `>=256-bit` CSPRNG one-time launch code stored **only in backend memory** (never logged, written to disk, or echoed to shared stdout). The launcher opens the default browser using a URL **fragment** (`http://127.0.0.1:<port>/#launch=<code>`) so the code is never sent inside HTTP request lines, server access logs, or `Referer` headers. Transfer from backend process to the local launcher occurs over a direct parent-child in-memory handle/pipe — not via command-line arguments visible to other processes via process listing where avoidable.
2. **Exchange, Validation, Expiry & Invalidation:** On load, the SPA immediately reads and clears `window.location.hash` via `history.replaceState` before any third-party/external navigation. It calls `POST /api/v1/auth/local/exchange` with `{ code }` using `Content-Type: application/json`. The backend validates: (a) constant-time comparison, (b) code is unexpired (short TTL, e.g., `60s`), and (c) code has not been consumed. Exchange uses an **atomic lock/delete-on-read** so concurrent requests cannot redeem the same code twice (**exchange-race protection**). On success, backend creates a separate `>=256-bit` session ID delivered as `Set-Cookie: sentinel_session=<id>; HttpOnly; SameSite=Strict; Path=/api/v1` (plus `Secure` when TLS is used) and returns an **in-memory CSRF nonce** (`X-Sentinel-CSRF`) kept strictly in JS memory (**never** `localStorage` or `sessionStorage`).
3. **Token Interception & Replay Protection:** Single-use codes are immediately destroyed on first redemption or expiry. Failed exchange attempts are rate-limited and audited (without logging the candidate code). Sessions bind to the specific backend instance ID and listening port.
4. **Concurrent Browser Launches & Multiple Sentinel Instances:** Opening a second browser tab reuses the existing valid `HttpOnly` cookie (or requests a fresh one-time code from the launcher). If a second Sentinel instance starts, it uses a **dynamic/configured loopback port**, its own unique `instance_id`, cookie name scoped to port/instance (`sentinel_session_<port>` or isolated cookie scope), and separate runtime lock/token path (`instances\<instance_id>\`) so instances never collide or hijack each other's sessions.
5. **Port Binding & Hostile Local Websites:** Bind strictly to `127.0.0.1` (and `::1` if enabled), refusing `0.0.0.0`. Reject every request whose `Host` header does not exactly match `127.0.0.1:<port>` or `[::1]:<port>` (**DNS rebinding defense**). Reject missing/unexpected `Origin` headers on state-changing requests; enforce strict CORS allowlist (never `*` with credentials).
6. **Origin, Host, CSRF & XSS Protections:** Require matching `X-Sentinel-CSRF` header + `SameSite=Strict` cookie + exact `Origin` check on every state-changing endpoint (`POST/PUT/PATCH/DELETE`). Because XSS on the same origin can still trigger authenticated fetches using cookies, enforce strict **CSP** (`default-src 'self'`; no `unsafe-inline` scripts), framework output escaping, and HTML sanitization on all rendered findings/evidence/reports.
7. **Rotation, Revocation & Session Termination:** Support configurable idle/absolute session TTL with rotation (`[Open decision]` exact duration), explicit `POST /api/v1/auth/local/revoke` (clears cookie + deletes server session), and automatic full invalidation of all codes/sessions on backend stop/restart.
8. **Browser Storage Restrictions:** **Prohibited** to store launch codes, session tokens, API keys, or bearer credentials in `localStorage`, `sessionStorage`, IndexedDB, or URL query strings.

### Option B2 — CLI Authorization Specification (Windows ACL + DPAPI)
- **Intended Protections:** On startup, backend writes the CLI bearer token (encrypted via **Windows DPAPI** `CurrentUser` scope) to `%LOCALAPPDATA%\Sentinel\instances\<instance_id>\runtime.token` with an explicit **current-user-only DACL** (inheritance disabled; no `Users`/`Everyone`/`Authenticated Users` access). File is deleted cleanly on shutdown and overwritten on restart. CLI reads, decrypts via DPAPI, and sends `Authorization: Bearer <token>` solely over loopback (or Named Pipe in `B3`).
- **Explicit Residual Risk:** Any **malicious process running under the same Windows user SID** (e.g., compromised browser extension/binary/user-space malware) can access files protected by the same user's ACL and invoke DPAPI `CryptUnprotectData`. Therefore B2 protects against *other* OS users and cross-origin browser tabs — **not** same-user malware.

### Mandatory Stage 1 Test Cases & Acceptance Criteria (Prototype Gate)
1. **B1-T1 Cross-Origin / CSRF:** `POST` from `Origin: https://evil.example` or missing `X-Sentinel-CSRF` → `403`, zero state change.
2. **B1-T2 DNS Rebinding / Host:** Request with `Host: evil.example:<port>` or `Host: 127.0.0.1.nip.io:<port>` → `403`.
3. **B1-T3 CORS Preflight:** `OPTIONS` from untrusted origin → no `Access-Control-Allow-Origin: *` or credential reflection.
4. **B1-T4 Replay & Expiry:** Re-submitting a redeemed launch code or waiting past TTL → `401`.
5. **B1-T5 Exchange Race:** Firing 10 concurrent `POST /exchange` requests with the exact same one-time code → **exactly 1** succeeds (`200`), **9** fail (`401`).
6. **B1-T6 Multi-Instance Isolation:** Running 2 local Sentinel instances simultaneously → tokens/codes/cookies from Instance 1 rejected by Instance 2.
7. **B1-T7 XSS / Storage Audit:** Inspect browser storage (zero sensitive creds in `localStorage`/`sessionStorage`), verify CSP headers, and test script payload inside mock finding title/evidence → escaped/blocked.
8. **B1-T8 Revocation & Restart:** Calling `/revoke` or restarting backend invalidates prior sessions (`401`).
9. **B2-T1 ACL & DPAPI Verification:** Inspect token file DACL (current user SID only; inheritance disabled) and confirm ciphertext on disk; document same-user residual risk in Stage 1 report.

## ADR-0004: Windows Worker Containment vs. Security Isolation (No Docker / No Admin)
- **Status:** Open (mandatory Stage 1 feasibility test & **release gate**)
- **Context:** `[Tested]` Research host runs Windows 11 Home (`10.0.26300`), non-admin, **no Docker**, **no Hyper-V Manager**, **no Npcap**.
- **Critical Clarification:** **Windows Job Objects provide resource and lifecycle containment (process-tree termination, active-process/basic memory/CPU caps), NOT filesystem, DPAPI, Credential Manager, or secret-store security isolation.** Process separation alone does **not** protect Sentinel secrets.
- **Options:** (A) Direct in-process calls (**Rejected**); (B) Separate subprocess + Job Object containment + `shell=False` + stripped env + controlled temp dir (**containment baseline only**); (C) **Restricted Token / AppContainer** (**candidate OS isolation — untested**); (D) Optional WSL2/VM/container backend.
- **Stage 1 Feasibility Test & Explicit Release Gate:** Execute `ISO-01` through `ISO-08` in `SENTINEL_SECURITY_SPECIFICATION.md` §4.2 covering R/W/M/D on core DB/config/secrets/user files, Credential Manager & DPAPI, inherited handles/env/temp files, child-process restrictions, network/outbound controls, reparse points/symlinks/traversal, crash/termination cleanup, and compatibility with all four `0.1.0` tools. If Option C cannot achieve adequate isolation while keeping scanners working, document residual risk and require an **explicit owner decision** before enabling real scanner execution.

## ADR-0005: Database & Migration Strategy
- **Status:** Proposed / Open
- **Recommendation:** SQLite default (Profile A) + PostgreSQL target (Profiles B/C) via ORM + versioned migrations (e.g., Alembic candidate); avoid SQLite-only syntax in domain repositories.

## ADR-0006: Job Queue & Scheduling Strategy
- **Status:** Proposed / Open
- **Recommendation:** DB-backed lightweight queue for `0.1.0`; abstract `Queue` port so Profile C can swap in a broker later.

## ADR-0007: Three-Tier Evidence Storage, Redaction & Retention
- **Status:** Open (redacted-only default recommended)
- **Tiers:** (1) **Redacted Original-Format Scanner Output** (default stored artifact), (2) **Normalized Findings** (DB rows), (3) **Optional Encrypted Unredacted Forensic Evidence** (`OFF` by default; requires explicit approval, encryption, key management, audit logging, and separate retention before ever being built).
- **Invariant:** Central recursive redaction across **every** field (incl. Nuclei `extracted-results`) prior to persistence, display, export, logging, or AI submission.

## ADR-0008: Adapter Contract & Plugin Trust Model
- **Status:** Proposed / Open
- **Recommendation:** First-party adapters only for `0.1.0`. Future third-party plugins require out-of-process sandboxing, capability manifests, signatures, and central revocation.

## ADR-0009: Desktop Packaging Strategy
- **Status:** Open (deferred to Stage 5)
- **Candidates:** Tauri vs. Electron vs. local browser launcher. Supervises exact same core backend without duplicating logic.

## ADR-0010: Core Open-Source License & Distribution/Hosting Policy
- **Status:** Open (Stage 0 owner decision; **not legal advice**)
- **Options:** MIT vs. Apache 2.0 (express patent grant) vs. other OSI license; DCO vs. CLA.
- **Qualified Policy:** All third-party license assessments depend on **internal use, modification, bundling/redistribution, subprocess invocation, and hosted-service/SaaS** arrangements. Obtain qualified legal counsel review before bundling, public redistribution, or commercialization.
