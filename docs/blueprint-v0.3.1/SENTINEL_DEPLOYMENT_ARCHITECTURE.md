# Sentinel — Deployment Architecture

**Version:** 0.3.1-proposal  
**Status:** Staged deployment proposal for review; NOT implementation authorization  
**Related:** `SENTINEL_ARCHITECTURE.md`, `SENTINEL_SECURITY_SPECIFICATION.md`, `HARDWARE_AND_DEPLOYMENT_REQUIREMENTS.md`

---

## 1. Deployment Goals

Share one core codebase and domain model across local, self-hosted, and cloud profiles. Differences are configuration and infrastructure choices—not separate forked products.

## 2. Profile A — Local Workstation (Initial Target)

- `[Assumption]` Windows 11 64-bit, single-user, **no Docker**, **no Npcap**, **no administrator/UAC privileges**.
- `[Open decision]` No interactive login screen initially; concrete bootstrap-token mechanism selected in **`ADR-0003`** (`B1`, `B2`, or `B3` IPC hybrid).
- `[Recommended]` Core API bound to loopback (`127.0.0.1` / `::1`) only; mandatory `Host`/`Origin`/CORS/CSRF/DNS-rebinding/CSP defenses.
- `[Recommended]` SQLite DB + **Redacted Original-Format Scanner Output** artifact store (configurable path off `C:`!).
- `[Recommended]` Scanner workers launched with **Windows Job Object resource containment** (`ADR-0004`). **Do NOT claim filesystem or secret-store isolation** unless the Stage 1 Restricted Token / AppContainer feasibility test proves it.
- Optional scanner binaries discovered at configured paths; core boots cleanly with zero scanners installed.
- Telemetry disabled by default; local storage default.

## 3. Profile B — Self-Hosted (Team / Advanced)

- `[Recommended]` Authenticated multi-user service with RBAC and project membership.
- `[Recommended]` PostgreSQL supported via shared repository abstraction.
- Isolated worker processes or dedicated worker hosts; TLS termination via reverse proxy.
- Encrypted secrets, backup/restore, retention limits, audit logs, and worker egress policy.
- Optional Docker/Compose path (not required for local MVP).

## 4. Profile C — Cloud-Hosted (Future Target)

- `[Recommended]` Strict tenant isolation across API, DB, artifact store, workers, caches, and queues.
- Per-tenant quotas, rate limits, secure identity, dedicated/sandboxed workers, outbound SSRF enforcement, key rotation, observability, DR, and data residency controls.
- Requires dedicated legal/licensing review for every bundled or hosted component (`SENTINEL_LICENSING_STRATEGY.md`).

## 5. Measured Host Resources & Disk Budgets

### 5.1 Research Workstation Baseline `[Tested]`
- **OS:** Windows 11 Home Single Language, v`10.0.26300` (64-bit, `HypervisorPresent: True`, no Hyper-V Manager).
- **CPU:** AMD Ryzen 7 170 (8C/16T, 3.2 GHz).
- **RAM:** `15.32 GB` total (`~4.94–5.14 GB` free during normal desktop use).
- **Disk:** `C:` **`12.05 GB` free** (WSL2 `Ubuntu-24.04` sits on `C:`) | `D:` **`88.59 GB` free** | `E:` **`23.78 GB` free**.

### 5.2 Measured Tool Footprints on `D:\sentinel_lab\` `[Tested]`

| Folder / Tool | Exact Measured MB | Binary GiB / Decimal GB | Notes |
|---|---|---|---|
| `downloads\` | `407.81 MB` | `~0.40 GiB` / `~0.41 GB` | Official ZIPs (`nuclei`, `zap`, `trivy`, `nmap`) |
| `nuclei\` (`v3.11.1`) | `138.71 MB` | `~0.14 GiB` / `~0.14 GB` | Binary + custom templates + reports |
| `zap\` (`v2.17.1`) | `614.19 MB` | `~0.60 GiB` / `~0.61 GB` | Cross-platform JAR + add-ons (`-Xmx1g` cap) |
| `trivy\` (`v0.77.0`) | `2,098.57 MB` | `~2.05 GiB` / `~2.10 GB` | `172.55 MB` bin + **`1,925.76 MB`** OCI DB cache (`~1.88 GiB` / `~1.93 GB`) |
| `semgrep\` (`1.190.0`) | `445.07 MB` | `~0.43 GiB` / `~0.45 GB` | Isolated Python `venv` + pip cache |
| `nmap\` (`7.92` portable) | `41.21 MB` | `~0.04 GiB` / `~0.04 GB` | Portable binary + NSE scripts + XML/TXT |
| **Total Lab Footprint** | **`3,745.56 MB`** | **`~3.66 GiB` / `~3.75 GB`** | **`0.00 GB` net bloat on `C:`** |

### 5.3 Deferred Heavy Platforms (Planning Estimates) `[Documented]`
OpenVAS/GVM (`4–8 GB` RAM, `20–60 GB` SSD), Wazuh (`8 GB` RAM, `50–120 GB` SSD), MISP (`4–16 GB` RAM, `80+ GB` SSD), OpenCTI (`8–16+ GB` RAM, `50–100 GB` SSD), Security Onion 2.4 (`24 GB+` RAM min, `200 GB+` SSD).

## 6. Operations & Open Deployment Decisions

- Keep deployment config separate from project policy; configure caches/data off `C:`; version DB migrations with pre-upgrade backups and SHA-256 checks.
- `[Open decision]` Supported OS matrix, installer format, service lifecycle, Stage 1 Windows sandbox outcome (`ADR-0004`), remote worker protocol, PostgreSQL minimum version, optional Docker Compose, cloud provider, and availability targets.
