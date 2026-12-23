# PHASE 4 — BATCH 3 PREPARATION REPORT: NMAP & OPENVAS / GREENBONE CE

**Date:** 2026-12-21  
**Mode:** **Preparation & Read-Only Research Only** — No software, drivers, Docker, or dependencies were installed.  
**Preservation Status:** All Batch 1 & Batch 2 installations (`nuclei`, `zap`, `trivy`, `semgrep`), caches, reports, screenshots, and logs remain completely untouched.

---

## 1. Current Environment Reassessment (Verified Read-Only)

| Component | Current Verified Value | Change Since Phase 3 | Impact on Batch 3 |
|---|---|---|---|
| **OS** | Windows 11 Home Single Language, v`10.0.26300` (Build `26300`) | None | No Hyper-V Manager (Home edition). |
| **Hypervisor** | `HypervisorPresent: True` | Verified | Windows hypervisor active (supports WSL2). |
| **CPU** | AMD Ryzen 7 170 (8 Cores / 16 Logical) | None | Plenty of compute for both. |
| **RAM** | **`15.32 GB` total / `4.94 GB` FREE** | Slightly lower (`5.14` → `4.94 GB` free) | **Critical blocker for OpenVAS** alongside open desktop apps. |
| **Disk `C:`** | `251.84 GB` total / **`12.05 GB` FREE** | Unchanged (`+0.06 GB`) | **CRITICAL bottleneck.** Docker/WSL2 `ext4.vhdx` lives on `C:`. |
| **Disk `D:`** | `146.48 GB` total / **`88.65 GB` FREE** | `-3.63 GB` (Batch 1+2) | Ample room for Nmap (`~100 MB`). |
| **Disk `E:`** | `48.83 GB` total / **`23.78 GB` FREE** | None | Research deliverables. |
| **WSL2** | `Ubuntu-24.04` (v2, `Stopped`) at `C:\Users\Vinay\AppData\Local\wsl\{d9be7bdf-...}` | Unchanged | **Stored on `C:`** — no `.wslconfig` exists (`Test-Path: False`). |
| **Docker** | **Not installed** | None | Would require fresh install + `D:` redirection. |

---

## 2. Nmap Assessment (Read-Only Research)

- **Official Windows Distribution:** `https://nmap.org/download.html`
- **Current Stable Version:** **Nmap `7.993`** (`nmap-7.993-setup.exe`) `[Reported by an independent/search summary referencing nmap.org]`
- **Integrity Verification:** Nmap publishes GPG detached signatures / checksum files under `nmap.org/dist/sigs/` and signs Windows installers with an Authenticode SHA-256 certificate (`Insecure.Com LLC` / `Nmap Software, LLC`).
- **Npcap Requirement & Admin Privileges:**
  - Bundled automatically in `nmap-7.993-setup.exe`.
  - **Requires Administrator / UAC approval** to install the kernel packet-capture driver (`Npcap`).
  - *Note:* Unprivileged TCP connect scans (`-sT`) can run without Npcap/Admin, whereas raw-packet SYN stealth (`-sS`) and OS detection (`-O`) require Npcap + Admin privileges.
- **Estimated Disk / RAM Size:** `~100–200 MB` disk (easily fits on `D:`); `< 256–512 MB` RAM (estimate).
- **CLI & Output Formats:**
  - Normal text, grepable (`-oG`), and **DTD-validated XML (`-oX <file>`)** — lossless, machine-readable format ideal for Sentinel parsing. *(No native `--json` flag; convert `-oX` XML to JSON in Sentinel.)*
- **Safe Localhost Testing Approach:** Run only against `127.0.0.1` (e.g., `nmap -sT -sV -p 18080 127.0.0.1 -oX D:\sentinel_lab\nmap\reports\localhost.xml` against our benign local test server; zero external scanning).
- **Licensing (Official):**
  - **Nmap:** **Nmap Public Source License (NPSL)** (GPLv2-derived; prohibits embedding Nmap in **proprietary commercial products** without purchasing an **Nmap OEM License**).
  - **Npcap Free:** Free on up to 5 systems, or unlimited systems when used strictly with Nmap, Wireshark, or Microsoft Defender for Identity; commercial bundling requires **Npcap OEM License**.

---

## 3. OpenVAS / Greenbone Community Edition Assessment (Read-Only Research)

- **Official Deployment Architecture:** **Greenbone Community Containers** (`docker compose`) — multi-container stack (`gvmd`, `gsad`, `ospd-openvas`, `openvas-scanner`, `postgresql`, `redis`, plus feed containers: `vulnerability-tests`, `notus-data`, `scap-data`, `dfn-cert-data`, `cert-bund-data`). No native Windows server exists.
- **Official Hardware Requirements:**
  - **CPU:** 2 cores min / **4 cores recommended** *(host OK)*.
  - **RAM:** **4 GB min / 8 GB recommended** *(host currently has only **`4.94 GB` free** without closing desktop apps; default WSL2 without `.wslconfig` can consume up to 50% of RAM = ~7.6 GB and cause severe swapping/OOM!)*.
  - **Disk:** **20 GB min / 60 GB recommended** (compressed feed layers + extracted volumes + PostgreSQL DB + logs grow rapidly).
- **Initial Feed Sync Time:** **30 minutes to 2+ hours** on initial `docker compose pull` + daemon loading into PostgreSQL before scans can run.
- **Network Ports & Services:** Default GSA web UI exposed on `127.0.0.1:9392` (HTTPS).
- **CRITICAL `C:` Drive Blocker:**
  - Docker Desktop on Windows defaults to storing its WSL2 `ext4.vhdx` **on `C:`** (`12.05 GB` free!), and the existing `Ubuntu-24.04` distro is **also on `C:`**.
  - Pulling Docker Desktop (`~2–3 GB`) + Greenbone images + 20–60 GB feed volumes without moving WSL2/Docker storage to `D:` would **completely fill `C:` and crash Windows**. Even if redirected to `D:` (`88.65 GB` free), `60 GB` recommended leaves tight headroom alongside existing tools.
- **Cleanup / Uninstall Complexity:** **High** (multiple Docker volumes, images, `docker compose` stacks, Docker Desktop/Engine service, and WSL2 virtual disk compaction).
- **Licensing:** Core components under **GPLv2+ / AGPLv3** (official Community Feed is free; Enterprise Feed requires commercial subscription).

---

## 4. Feasibility Decision

| Question | Decision | Rationale |
|---|---|---|
| **A. Nmap** | **FEASIBLE (with Admin UAC notice)** | Tiny footprint (`~100–200 MB` on `D:`, `< 512 MB` RAM), no Docker, no `C:` risk. Requires owner approval for **Npcap driver install (Admin/UAC)** OR a portable/no-Npcap TCP-connect test (`-sT -sV` on `127.0.0.1`). |
| **B. OpenVAS / GVM** | **NOT FEASIBLE on current host** | Current host has **`12.05 GB` free on `C:`**, **`4.94 GB` free RAM**, **no Docker installed**, and `Ubuntu-24.04` `ext4.vhdx` sits on `C:`. Installing Docker + GVM + feeds risks exhausting `C:` and OOMing the system. |
| **C. Safe coexistence?** | **Nmap: YES. OpenVAS: NO.** | Nmap easily coexists with Batch 1+2 (`~3.68 GB` total on `D:`). OpenVAS does not safely coexist on `15.32 GB` RAM / `12.05 GB` free `C:`. |
| **D. Defer OpenVAS?** | **YES — RECOMMEND DEFER** | Defer OpenVAS/GVM local deployment until either a dedicated Linux VM / cloud lab / RAM+SSD upgrade is available, or `C:`/`D:` storage and Docker relocation are explicitly approved by the owner. |
| **E. Lightweight Alternatives (not installed)** | **Nuclei (already installed!) + Nmap (`-sT -sV` + NSE safe scripts)** | For Batch 3 localhost discovery + service/banner checks, **Nmap alone** covers port/service/version detection cleanly with zero Docker overhead; **Nuclei** (already on `D:`) already covers template-based vulnerability checks. |

---

## 5. Official References
- Nmap Downloads & Sigs: `https://nmap.org/download.html` · NPSL: `https://nmap.org/npsl/`
- Npcap Licensing: `https://npcap.com/`
- Greenbone Community Containers Docs: `https://greenbone.github.io/docs/latest/22.4/container/index.html`

---

**Phase 4, Batch 3 Preparation Status:** Complete. **Nothing installed, no settings changed, all Batch 1 & 2 tools preserved untouched.**  
**Next Step:** **STOPPED awaiting ChatGPT independent review and explicit owner approval before installing Nmap (or deferring OpenVAS).**
