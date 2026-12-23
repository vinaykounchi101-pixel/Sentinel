# Sentinel — Modular Cybersecurity Platform (Stage 1 Core Foundation)

**Version:** `0.1.0-stage1`  
**Specification Baseline:** `docs/blueprint-v0.3.1/` (preserved unchanged)  
**Stage 1 Boundary:** **Mock adapters ONLY.** Real scanner binaries (`Nuclei`, `OWASP ZAP`, `Semgrep`, `Trivy`, `Nmap`) are **disabled** in this stage (`allow_real_scanners=false`). Telemetry is **disabled** (`telemetry_enabled=false`).

---

## Quick Start (Local Windows 11)

### 1. Backend API (`127.0.0.1:8000` loopback-only)

```powershell
# Run database migrations
Set-Location E:\Projects\Sentinel\backend
.\.venv\Scripts\alembic.exe upgrade head

# Start FastAPI backend (loopback only)
$env:PYTHONPATH="src;..\apps\cli\src"
.\.venv\Scripts\python.exe -m uvicorn sentinel.main:app --host 127.0.0.1 --port 8000
```

OpenAPI documentation is available locally at `http://127.0.0.1:8000/docs` while the server is running.

### 2. Web UI (`127.0.0.1:3000`)

```powershell
Set-Location E:\Projects\Sentinel\apps\web
npm.cmd run build
npm.cmd run start
```

### 3. CLI (Shared Backend & Database)

```powershell
Set-Location E:\Projects\Sentinel
$env:PYTHONPATH="backend\src;apps\cli\src"
.\backend\.venv\Scripts\python.exe -m sentinel_cli.cli version
.\backend\.venv\Scripts\python.exe -m sentinel_cli.cli status
.\backend\.venv\Scripts\python.exe -m sentinel_cli.cli projects
.\backend\.venv\Scripts\python.exe -m sentinel_cli.cli jobs
.\backend\.venv\Scripts\python.exe -m sentinel_cli.cli findings
.\backend\.venv\Scripts\python.exe -m sentinel_cli.cli mock-scan --project-id <PID> --scope-id <SID> --target http://127.0.0.1:18080/ --scenario canary_secret --sync
```

### 4. Automated Tests

```powershell
# Backend unit, security, worker, API & CLI tests
.\backend\.venv\Scripts\python.exe -m pytest -v -c backend\pyproject.toml backend\tests

# Frontend typecheck & production build
Set-Location E:\Projects\Sentinel\apps\web
npm.cmd run typecheck
npm.cmd run build
```

---

## Security & Isolation Disclosures

- **Local API Security (`ADR-0003`):** Loopback-only binding, strict `Host`/`Origin` checks, strict CORS allowlist, CSP headers, `HttpOnly; SameSite=Strict` session cookie + in-memory CSRF nonce (zero `localStorage` credentials), one-time atomic launch-code exchange, and DPAPI + user-only DACL CLI token file.
- **Same-User Residual Risk:** Under single-user Windows without verified AppContainer/VM isolation, malicious processes running as the **same Windows user SID** can read user-ACL/DPAPI files.
- **Job Objects ≠ Security Sandbox:** Windows Job Objects provide **resource and lifecycle containment only**, not filesystem or secret-store isolation.
- **Evidence Policy:** Redacted-only default (**Tier 1 Redacted Original-Format Scanner Output** + **Tier 2 Normalized Findings**). Tier 3 optional encrypted unredacted forensic evidence is **disabled**.

## Documentation & Preserved Baselines

- **Stage 1 Notes & Completion Report:** `docs/stage-1/`
- **Approved Blueprint v0.3.1 (unchanged):** `docs/blueprint-v0.3.1/`
- **Previous Baselines (unchanged):** `docs/blueprint-v0.3/`, `docs/final-blueprint/`, `docs/foundational-specifications/`
- **Research Archives (unchanged):** `SENTINEL_FINAL_RESEARCH/`, `SENTINEL_COMPETITOR_RESEARCH/`
