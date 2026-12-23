# Sentinel — Architecture Decision Records (ADRs)

**Version:** 0.3-proposal  
**Status:** Proposed ADR register for project-owner review — **NO ADR is marked Final/Approved for coding**  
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
- **Status:** Open (mandatory Stage 0/1 security gate)
- **Context:** Local single-user Windows mode omits an interactive login screen, yet hostile browser tabs or local processes can attack `127.0.0.1` APIs via CSRF, CORS misconfig, DNS rebinding, or XSS token theft.

### Concrete Alternatives Evaluated

| Option | Mechanism | Browser Token Delivery | CLI Authorization | Pros | Cons / Risks |
|---|---|---|---|---|---|
| **A (Rejected)** | Unauthenticated loopback API | None | None | Zero friction | **Unsafe.** Vulnerable to CSRF, DNS rebinding, drive-by local scanning. |
| **B1 (`[Recommended]` candidate)** | Ephemeral per-process CSPRNG bootstrap token exchanged for **HttpOnly + SameSite=Strict** session cookie + CSRF header | Launcher opens `http://127.0.0.1:<port>/#launch=<one_time_code>` (fragment never sent in HTTP request/Referer); SPA exchanges code once via `POST /api/v1/auth/local/exchange`, clearing fragment immediately; backend sets `HttpOnly; SameSite=Strict` cookie + returns in-memory CSRF nonce | Reads user-ACL-protected runtime token file (same path as `B2`) or env passed by launcher | Prevents `localStorage` persistence; one-time code prevents URL replay; protects against cross-origin CSRF | Requires single-use code invalidation & careful launcher UX; XSS on same origin can still call API using cookies + DOM-accessible CSRF nonce. |
| **B2** | User-ACL/DPAPI-protected local token file (`%LOCALAPPDATA%\Sentinel\runtime.token`) | Local launcher reads file and exchanges via `POST` for HttpOnly session cookie (same cookie semantics as `B1`) | CLI reads ACL-protected file and sends `Authorization: Bearer <token>` | Works smoothly for CLI restarts & headless scripts without URL fragment | Slightly broader exposure if another malicious process runs under the same Windows user SID (note: links directly to `ADR-0004` isolation!). |
| **B3 (Hybrid enhancement)** | **Windows Named Pipe** (ACL-restricted to current user SID) for CLI/desktop IPC + `B1` loopback HTTP for Web UI | Same as `B1` | CLI talks over Named Pipe (zero TCP port exposure for CLI) | Shrinks TCP localhost attack surface for CLI; clean path for future desktop shell | Extra IPC transport code & testing complexity for MVP. |
| **C** | Full interactive local username/password login | Standard login form + cookie | `sentinel login` | Familiar enterprise model | Conflicts with agreed no-login single-user local UX. |

### Token Lifecycle, Revocation & Storage Rules
- **Generation:** Cryptographically random (`>=256-bit` CSPRNG) generated on backend startup; **never logged, printed to shared stdout, or committed**.
- **Storage:** Never store bearer tokens in browser `localStorage` or `sessionStorage`. Prefer `HttpOnly; SameSite=Strict` session cookies paired with an in-memory CSRF header token for state-changing requests.
- **Expiration & Rotation:** One-time launch code expires rapidly (e.g., `60s`, invalidated on first use). Session/runtime tokens expire on backend restart and support configurable idle/absolute TTL rotation (`[Open decision]` exact values).
- **Revocation:** Provide explicit `POST /api/v1/auth/local/revoke` (and CLI `revoke`) plus automatic full invalidation on backend stop/restart.

### XSS Considerations
- HttpOnly cookies block direct `document.cookie` exfiltration, **but XSS on the Sentinel web origin could still issue authenticated same-origin requests**. Therefore enforce: strict **Content Security Policy (CSP)** (no `unsafe-inline` scripts), framework output escaping, strict HTML sanitization on rendered reports/evidence (especially untrusted scanner output!), and zero `dangerouslySetInnerHTML` on raw target data.

### Mandatory Stage 1 CSRF, Origin & DNS-Rebinding Tests
1. Cross-origin `POST`/`PUT`/`DELETE`/`fetch` from hostile `Origin: https://evil.example` → **must return `403`**.
2. Spoofed `Host: evil.example` / `Host: 127.0.0.1.nip.io` → **must return `403`** (DNS-rebinding defense).
3. Missing or mismatched CSRF custom header on cookie-authenticated mutation → **must return `403`**.
4. Replay of consumed one-time launch code or expired token → **must return `401`**.
5. Preflight `OPTIONS` request verifies strict CORS allowlist (never `*` with credentials).
6. Attempted XSS payload inside mock finding title/evidence snippet → escaped/sanitized, blocked by CSP.

- **Recommendation:** Prototype **Option `B1` + ACL-protected CLI token file (`B2` hybrid)** in Stage 1; evaluate **Option `B3` (Named Pipe)** if CLI/desktop IPC justifies complexity.

## ADR-0004: Windows Worker Containment vs. Security Isolation (No Docker / No Admin)
- **Status:** Open (mandatory Stage 1 feasibility test & **release gate**)
- **Context:** `[Tested]` Research host runs Windows 11 Home (`10.0.26300`), non-admin, **no Docker**, **no Hyper-V Manager**, **no Npcap**.
- **Critical Clarification:** **Windows Job Objects provide resource and lifecycle containment (process-tree termination, process-count/basic memory caps), NOT filesystem or secret-store security isolation.** A child process running under the same user SID can still read user files, Sentinel's SQLite DB, and ACL-protected token files unless stronger OS restrictions are proven effective.
- **Options:**
  - (A) Direct in-process calls (**Rejected**).
  - (B) Separate subprocess + Job Object containment + `shell=False` + stripped env + temp working dir (**baseline containment only**).
  - (C) **Restricted Token / AppContainer** applied to `scanner_worker` (**candidate OS security isolation — untested**).
  - (D) Optional WSL2/container/VM backend (advanced users / future Profile B/C).
- **Stage 1 Feasibility Test & Explicit Release Gate:**
  - Test Restricted Token and/or AppContainer against: (1) canary read attempts on Sentinel DB, runtime token file, and sibling user-profile folder; and (2) functional compatibility with `nuclei.exe`, `java`/ZAP, Semgrep Python `venv`, and `trivy.exe`.
  - **Release Gate:** Stage 3+ scanner execution **cannot** claim filesystem or secret-store isolation unless proven by passing Stage 1 evidence. If Option C fails or is partial for a tool, escalate to the project owner before Stage 3 with honest risk disclosure (restrict to trusted checksum-verified first-party adapters or defer to VM/container isolation).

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
