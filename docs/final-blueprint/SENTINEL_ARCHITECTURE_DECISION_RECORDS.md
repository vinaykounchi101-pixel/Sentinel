# Sentinel — Architecture Decision Records (ADRs)

**Version:** 0.2-proposal  
**Status:** Proposed ADR register for project-owner review; **no ADR below is marked Final/Approved for coding**  
**Related:** `SENTINEL_ARCHITECTURE.md`, `SENTINEL_PROJECT_STRUCTURE.md` §10, `SENTINEL_LICENSING_STRATEGY.md`

---

## Status Legend

- **Agreed Direction (Implementation Pending)** — Strategic direction confirmed in discussions, technical details still require approval/prototyping.
- **Proposed** — Engineering recommendation awaiting owner sign-off.
- **Open** — Requires project-owner decision before implementation planning.

---

## ADR-0001: Modular Monolith Control Plane + Isolated Workers
- **Status:** Proposed (aligns with Agreed Direction)
- **Context:** Sentinel must serve web, CLI, desktop, API, and background workflows locally on a `15.32 GB` RAM Windows workstation without Docker, while evolving to self-hosted/cloud deployments.
- **Options:** (A) Microservices-first; (B) Pure single-process monolith; (C) Modular monolith control plane + isolated `scanner_worker` subprocesses.
- **Recommendation:** **Option C.** Keeps deployment simple and RAM low while isolating untrusted scanner execution and crashes.
- **Consequences:** Requires clean internal module boundaries and a worker IPC/artifact protocol.
- **Security Implications:** Limits blast radius of scanner crashes/malformed outputs; prevents UI from bypassing policy.
- **Revisit When:** Multi-tenant cloud scale or independent component SLAs require splitting services.

## ADR-0002: Backend, Frontend, CLI & Monorepo Stack
- **Status:** Open (candidates recommended)
- **Context:** Need a cohesive, maintainable stack supporting security-tool orchestration and cross-interface parity.
- **Proposed Candidates:** Python + FastAPI (backend/API), Next.js + React + Tailwind CSS (web UI), Python CLI framework (CLI), SQLAlchemy + Pydantic, Pytest.
- **Consequences:** Strong Python ecosystem synergy; requires pinning package manager (`pnpm` / `uv` / `pip`) and versions prior to Stage 1.
- **Security Implications:** Dual-language (Python + TypeScript) supply chain requires SBOM and automated vulnerability checks for both ecosystems.
- **Revisit When:** Team skillset, packaging weight, or desktop bundling constraints dictate alternatives.

## ADR-0003: Local API Bootstrap & Browser-Origin Security (No-Login Mode)
- **Status:** Open (mandatory security gate)
- **Context:** Local single-user Windows mode omits an interactive login screen, yet hostile browser tabs can attack `127.0.0.1` APIs via CSRF, CORS misconfig, or DNS rebinding.
- **Options:** (A) Unauthenticated loopback API (**Rejected — unsafe**); (B) Loopback + `Host`/`Origin`/CORS + CSRF + ephemeral local bootstrap token injected securely into local UI/CLI; (C) Full interactive username/password login locally.
- **Recommendation:** **Option B** with threat-model verification in Stage 1 prototype.
- **Security Implications:** Must protect bootstrap token from browser-readable persistent storage where feasible, rotate/revoke it, and never log it.
- **Revisit When:** Any deployment binds beyond loopback (mandatory switch to full remote authn/RBAC).

## ADR-0004: Windows Worker Isolation Strategy (No Docker / No Admin)
- **Status:** Open (requires Stage 1 prototype)
- **Context:** `[Tested]` Research host has no Docker, no Hyper-V Manager, no Npcap, and non-admin execution.
- **Options:** (A) Direct in-process calls (**Rejected**); (B) Separate subprocess + Windows Job Objects + restricted working dir + stripped env vars + `shell=False` + tool caps; (C) Restricted Token / AppContainer sandbox; (D) Optional WSL2/container profile for advanced users.
- **Recommendation:** Prototype **Option B** (and evaluate **Option C**) in Stage 1. Document honest residual risk vs. VM/container isolation.
- **Security Implications:** Non-admin child processes still share user SID without Option C/D; restricts initial release to reviewed first-party adapters.
- **Revisit When:** Third-party untrusted plugins or remote multi-tenant cloud workers are introduced.

## ADR-0005: Database & Migration Strategy
- **Status:** Proposed / Open
- **Context:** Local mode needs zero-ops storage; remote self-hosted/cloud modes need concurrent multi-user PostgreSQL.
- **Options:** (A) SQLite only; (B) PostgreSQL only (adds local install burden); (C) SQLite default (Profile A) + PostgreSQL target (Profiles B/C) via ORM + versioned migrations (e.g., Alembic candidate).
- **Recommendation:** **Option C.** Avoid SQLite-only syntax in domain repositories.
- **Security Implications:** Enforce `project_id` / `tenant_id` scoping on every query; back up before migrations.
- **Revisit When:** Concurrent local write contention or hosted scale requires PostgreSQL everywhere.

## ADR-0006: Job Queue & Scheduling Strategy
- **Status:** Proposed / Open
- **Context:** Need durable job queuing, cancellation, and crash recovery without requiring Redis/RabbitMQ locally.
- **Options:** (A) In-memory queue (**Rejected — loses state on restart**); (B) DB-backed lightweight queue inside core; (C) Redis/RabbitMQ broker.
- **Recommendation:** **Option B** for local MVP; keep `Queue` port abstract so Profile C can plug in a broker later.
- **Security Implications:** Enforce concurrency/rate limits inside coordinator so duplicate/queued bursts cannot DoS targets.
- **Revisit When:** Multi-host worker pools are added (Stage 7).

## ADR-0007: Evidence Storage, Redaction & Retention
- **Status:** Open (redaction mandate agreed)
- **Context:** `[Tested]` Nuclei leaked raw `Set-Cookie` inside `extracted-results`; Trivy cache hit `1,925.76 MB`.
- **Recommendation:** Relational metadata + SHA-256 hash in DB; redacted artifact files outside web root; configurable path off `C:`; **default redacted-only storage**. Optional encrypted unredacted evidence mode remains an **Open decision**.
- **Security Implications:** Fail-closed central recursive redaction across every output field, log, export, and AI payload.
- **Revisit When:** Forensic use cases explicitly request encrypted raw evidence retention.

## ADR-0008: Adapter Contract & Plugin Trust Model
- **Status:** Proposed / Open
- **Context:** Untrusted plugins/templates pose RCE, SSRF, and local file-read risks.
- **Recommendation:** Versioned first-party adapters only for MVP. Future third-party plugins must run out-of-process with explicit permission manifests, signatures, and central revocation.
- **Security Implications:** No arbitrary in-process Python/JS plugin execution inside core control plane.
- **Revisit When:** Stage 6 ecosystem extensibility is prioritized.

## ADR-0009: Desktop Packaging Strategy
- **Status:** Open (deferred to Stage 5)
- **Context:** Desktop shell is part of long-term vision but must not delay core local web/CLI workflows.
- **Candidates:** Tauri (lightweight webview wrapper) vs. Electron vs. local launcher/browser app.
- **Recommendation:** Defer selection until Stage 5; supervise the exact same backend service without forking business logic.
- **Security Implications:** Webview IPC permissions and auto-update signing must be threat-modeled.
- **Revisit When:** Stage 5 begins.

## ADR-0010: Core Open-Source License & Third-Party Distribution Policy
- **Status:** Open (owner decision required in Stage 0)
- **Context:** Agreed direction is open-source core with optional future commercial capabilities.
- **Options:** MIT vs. Apache 2.0 (express patent grant) vs. other OSI-approved license; DCO vs. CLA for contributions.
- **Recommendation:** Select core license in Stage 0 before initializing public repo; keep Nmap BYO (NPSL), avoid bundling Semgrep `Rules License v1.0`, and never embed ELv2 Security Onion. Obtain qualified legal review before commercialization.
- **Revisit When:** Before first public release or commercial offering.
