# PHASE 3 — OPEN-SOURCE INSTALLATION PLAN

**Date:** 2026-12-21  
**Status:** Planning Only — **NO software, Docker, WSL2 distros, or dependencies were installed.**  
**Scope:** Installation, hardware, licensing, and integration feasibility assessment for 10 open-source / source-available cybersecurity tools on the project owner's Windows 11 host.

---

## 1. Current Windows Environment Inventory (Verified Read-Only)

All values below were collected read-only via `Get-CimInstance`, `wsl`, and runtime version commands without modifying the system.

| Component | Verified Value | Constraint / Impact |
|---|---|---|
| **Operating System** | Microsoft Windows 11 Home Single Language, v`10.0.26300` (Build `26300`), 64-bit | Supports WSL2 & Docker Desktop (WSL2 backend); **no Hyper-V Manager** (Home edition). |
| **CPU** | AMD Ryzen 7 170 with Radeon Graphics — **8 Cores / 16 Logical Processors** (3.2 GHz) | Strong compute capacity for all Group A/B tools and single-node Group C labs. |
| **RAM** | **15.32 GB total** / **5.14 GB free** (at time of check) | **Primary memory constraint.** Sufficient for Groups A & B one-at-a-time; tight for simultaneous OpenSearch/Elasticsearch stacks (Wazuh, OpenCTI, Security Onion). |
| **Disk `C:`** | `251.84 GB` total / **`11.99 GB` FREE** | **CRITICAL BOTTLENECK.** Do NOT install heavy container images, feeds, or VMs onto `C:`. |
| **Disk `D:`** | `146.48 GB` total / **`92.28 GB` FREE** | **Recommended location** for tool binaries, caches (`trivy-db`, `nuclei-templates`), Docker/WSL2 storage, and lab volumes. |
| **Disk `E:`** | `48.83 GB` total / **`23.78 GB` FREE** | Current workspace (`e:\Projects\New folder`); keep research deliverables here. |
| **WSL2** | **Already installed** — Default: **`Ubuntu-24.04`** (WSL v`2`, currently `Stopped`) | Ready for Linux CLI tools and container/daemon workloads without installing WSL2 from scratch. |
| **Docker** | **Not installed** (`docker` not found on `PATH`) | Requires owner approval before installing Docker Desktop or Docker Engine inside WSL2. |
| **Python** | `3.12.10` | Compatible with `semgrep`, `python-gvm`, `PyMISP`, scripts. |
| **Java** | `21.0.11 LTS` (HotSpot 64-bit) | **Already satisfies OWASP ZAP's Java 17+ requirement.** |
| **Node.js** | `v24.19.0` | Available (note: PowerShell blocks `.ps1` wrappers like `npx.ps1`; use `npx.cmd`). |
| **Git** | `2.55.0.windows.4` | Available for cloning sample repos/rules. |
| **winget** | `v1.30.320` | Available for clean native Windows installs once approved. |
| **Go / Choco** | Not installed | Not required for prebuilt `nuclei` / `trivy` binaries. |

> **Hardware Reality Check:** Because **`C:` only has `11.99 GB` free** and **free RAM was `5.14 GB`** (out of `15.32 GB`), **heavy multi-container platforms must NOT be installed simultaneously**, and any Docker/WSL2 image store, Trivy DB cache, or GVM feed **must be placed on `D:` (`92.28 GB` free)**.

---

## 2. Product-by-Product Installation Assessment

### 1. OWASP ZAP — **Group A (Lightweight / Direct Local)**
- **Official Method:** Windows 64-bit installer or cross-platform ZIP (`zaproxy.org/download/`); also Docker (`zaproxy/zap-stable`).
- **Windows Support:** **Native Windows** (uses existing **Java 21.0.11 LTS**, exceeding ZAP 2.16+'s Java 17+ requirement).
- **Hardware (Estimate / Official):** ~300 MB disk for binaries (+1–2 GB session logs); **4 GB RAM recommended** (set `-Xmx` to 1–2 GB on this host).
- **Dependencies:** Java 17+ (**already installed**); optional Chrome/Edge for AJAX Spider (**already installed**).
- **Complexity:** Low.
- **Free Without Paid Account?** Yes (100% free).
- **License (Verified Official):** **Apache License 2.0** — permissive, commercial-friendly.
- **Interfaces / Sentinel Integration:** Desktop GUI, CLI (`-cmd`), YAML Automation Framework (`-autorun`), headless daemon + **REST API**, JSON/HTML/SARIF output. **High integration value.**

### 2. Nuclei — **Group A (Lightweight / Direct Local)**
- **Official Method:** Prebuilt Windows `amd64` binary ZIP from GitHub Releases (`projectdiscovery/nuclei`); also runs in WSL2.
- **Windows Support:** **Native Windows** (single static Go binary, zero runtime dependencies).
- **Hardware (Estimate):** ~50–100 MB binary + ~100–300 MB `nuclei-templates`; `< 1 GB` RAM typical for scoped local scans.
- **Dependencies:** None (Go not required for prebuilt binary).
- **Complexity:** Very Low.
- **Free Without Paid Account?** Yes (CLI + community templates free; PDCP cloud optional/not needed).
- **License (Verified Official):** **MIT License** — highly permissive, commercial-friendly.
- **Interfaces / Sentinel Integration:** CLI, Go SDK, JSONL/SARIF/Markdown output. **Very High integration value.**

### 3. Trivy — **Group A (Lightweight / Direct Local)**
- **Official Method:** Prebuilt Windows binary ZIP (`aquasecurity/trivy` Releases) or `winget` (`AquaSecurity.Trivy`); also WSL2.
- **Windows Support:** **Native Windows** (single static Go binary).
- **Hardware (Estimate):** ~100 MB binary + ~500 MB–1.5 GB OCI DB cache (`trivy-db`, `trivy-java-db`, `trivy-checks` — set `TRIVY_CACHE_DIR=D:\...`); `< 1–2 GB` RAM typical.
- **Dependencies:** None (outbound internet needed once to fetch DB artifacts).
- **Complexity:** Very Low.
- **Free Without Paid Account?** Yes (100% free).
- **License (Verified Official):** **Apache License 2.0** — permissive, commercial-friendly.
- **Interfaces / Sentinel Integration:** CLI, `trivy server`/`client`, K8s Operator, Table/JSON/**SARIF**/CycloneDX/SPDX output. **Very High integration value.**

### 4. Semgrep — **Group B (WSL2 Recommended) / Group A Partial**
- **Official Method:** `pipx install semgrep` / `uv tool install semgrep` / `pip install semgrep` inside **WSL2 Ubuntu-24.04** (official primary method). Windows native CLI exists in **beta** (some features like `--allow-local-builds` require Linux/WSL2).
- **Windows Support:** **WSL2 Ubuntu-24.04 recommended** (already installed on host!).
- **Hardware (Estimate):** ~300–500 MB disk; 1–2 GB RAM for small/medium repos.
- **Dependencies:** Python 3.x (`pipx` / `venv` inside WSL2).
- **Complexity:** Low.
- **Free Without Paid Account?** Yes for Community Edition CLI (no login required when using local/public rules; Pro/cross-file taint requires commercial account).
- **License (Verified Official):** Core engine is **LGPL-2.1**. **Important restriction:** Official Semgrep-maintained registry rules use **Semgrep Rules License v1.0**, which permits internal use but **restricts third-party commercial/SaaS resale or wrapping**.
- **Interfaces / Sentinel Integration:** CLI, JSON/SARIF/GitLab SAST output. **High integration value (with rule-license caution).**

### 5. Nmap — **Group A (Lightweight / Direct Local)**
- **Official Method:** Official Windows installer (`nmap.org/download.html`, bundles Npcap + optional Zenmap GUI) or `apt install nmap` inside WSL2.
- **Windows Support:** **Native Windows** (recommended over WSL2 for accurate raw-packet SYN/OS scans via Npcap).
- **Hardware (Estimate):** ~100–200 MB disk; `< 512 MB` RAM.
- **Dependencies:** **Npcap** (driver install requires Administrator privileges); raw scans (`-sS`, `-O`) require Admin/elevated shell.
- **Complexity:** Low (requires UAC/Admin approval for Npcap).
- **Free Without Paid Account?** Yes for personal/internal/research use.
- **License (Verified Official):** **Nmap Public Source License (NPSL)** (GPLv2-derived). **Important restriction:** Prohibits embedding Nmap inside **proprietary commercial products** without purchasing an **Nmap OEM License**.
- **Interfaces / Sentinel Integration:** CLI (`-oX` DTD-validated XML, `-oG`), Lua NSE scripts, Zenmap GUI. **High integration value (mind NPSL).**

### 6. OpenVAS / Greenbone Community Edition — **Group B (WSL2 + Docker Compose)**
- **Official Method:** Official **Greenbone Community Containers** (`docker compose`) on Linux/WSL2. No native Windows server.
- **Windows Support:** **WSL2 + Docker required** (must store Docker volumes on `D:`).
- **Hardware (Official Docs):** Minimal **2 cores / 4 GB RAM / 20 GB disk**; Recommended **4 cores / 8 GB RAM / 60 GB disk**. (With `15.32 GB` total RAM and `92.28 GB` free on `D:`, feasible ONLY when run **alone** with `.wslconfig` memory capped cleanly around 8 GB.)
- **Dependencies:** Docker Engine + Docker Compose v2 + hours-long initial NVT/SCAP/CERT feed sync.
- **Complexity:** **High** (multi-container: `gvmd`, `gsad`, `ospd-openvas`, `openvas-scanner`, `postgresql`, `redis`, feed containers).
- **Free Without Paid Account?** Yes (Community Feed is free; Enterprise Feed is paid).
- **License (Verified Official):** **GPLv2+ / AGPLv3** depending on component (`gvmd` / `openvas-scanner` / `gsa`).
- **Interfaces / Sentinel Integration:** `GSA` React Web UI, `GMP` (XML API via `python-gvm` / `gvm-tools`). **Medium integration value (heavyweight).**

### 7. Wazuh — **Group C (Heavy Single-Node Stack / Dedicated VM or Careful WSL2 Docker)**
- **Official Method:** Official Linux all-in-one installer (`Ubuntu 24.04` / `RHEL 9`) or official Docker Compose single-node deployment. *(Wazuh **Agent** runs natively on Windows with ~50–150 MB RAM.)*
- **Windows Support:** **Linux VM or WSL2 + Docker** for Server/Indexer/Dashboard; native MSI for Agent only.
- **Hardware (Official Docs, 1–25 agents):** **4 vCPU / 8 GB RAM / 120 GB disk** (full 90-day retention); **Docker single-node eval:** ~4 CPU / **8 GB RAM** / **50 GB+ disk**.
- **Dependencies:** Docker Engine + Compose (or dedicated Linux VM), `vm.max_map_count=262144` kernel setting for OpenSearch Indexer.
- **Complexity:** **High** (OpenSearch Indexer JVM heap tuning, TLS certs, ports `1514`/`1515`/`55000`/`9200`/`443`).
- **Free Without Paid Account?** Yes (no agent/ingestion caps in self-hosted OSS).
- **License (Verified Official):** **GPLv2** (Manager/Agent) + **Apache 2.0** (OpenSearch-based Indexer/Dashboard).
- **Interfaces / Sentinel Integration:** OpenSearch Dashboards UI, Server REST API (`55000`, JWT), Indexer API (`9200`). **Medium–High for defensive telemetry integration.**

### 8. MISP — **Group C (Heavy Platform / WSL2 Docker or Linux VM)**
- **Official Method:** Official Docker Compose (`MISP/misp-docker`) or Ubuntu installer script.
- **Windows Support:** **Linux VM or WSL2 + Docker** (no native Windows server).
- **Hardware (Official Docs / Community Baseline):** **2–4 vCPU / 4 GB min (8–16 GB recommended) / 80+ GB fast SSD**.
- **Dependencies:** Docker + Compose, PHP/CakePHP, MariaDB/MySQL, Redis, Python `misp-modules`.
- **Complexity:** High.
- **Free Without Paid Account?** Yes.
- **License (Verified Official):** **AGPLv3** (core) — strong copyleft network clause requires care if modified/hosted as a service.
- **Interfaces / Sentinel Integration:** Web UI, REST API, `PyMISP`, TAXII/STIX, Suricata/Zeek/YARA exports. **Medium integration value (via external API).**

### 9. OpenCTI — **Group C/D (Very Heavy / Defer unless Dedicated RAM/Disk)**
- **Official Method:** Official Docker Compose (`OpenCTI-Platform/docker`) or Kubernetes/Helm.
- **Windows Support:** **Linux VM or WSL2 + Docker**.
- **Hardware (Official / Community Baseline):** **4 vCPU min (8 rec) / 8 GB RAM min (16 GB+ strongly recommended!) / 50–100 GB SSD**.
- **Dependencies:** Elasticsearch/OpenSearch, RabbitMQ, Redis, MinIO/S3, Node.js Platform, Python Workers & Connectors.
- **Complexity:** **Very High** (7+ cooperating containers; easily OOMs a 15.32 GB Windows host alongside browsers/IDE).
- **Free Without Paid Account?** Yes for Community Edition (enterprise features require paid EE key).
- **License (Verified Official GitHub):** **Dual Open-Core** — **Apache 2.0** (Community Edition core) + **Filigran Enterprise Edition License** (proprietary EE files inside same repo). *(Note: Corrects any secondary source claiming AGPL-3.0.)*
- **Interfaces / Sentinel Integration:** React UI, **GraphQL API**, STIX 2.1, Python Connectors. **Medium–High (integrate externally, don't co-host on 16 GB laptop).**

### 10. Security Onion 2.4 — **Group D (Defer — Exceeds Host Resources)**
- **Official Method:** Bare-metal or dedicated VM ISO installer (`x86-64` only). Not supported as native Windows or Docker Compose on WSL2.
- **Windows Support:** Dedicated Linux VM only (Hyper-V unavailable on Win 11 Home; would require VirtualBox/VMware).
- **Hardware (Official Docs):**
  - *Import node:* 2 cores / 4 GB RAM / 50 GB disk (offline PCAP/EVTX only).
  - *Eval node:* 4 cores / 8 GB RAM / 200 GB SSD.
  - *Standalone node:* **4 cores / 24 GB RAM min / 200 GB+ SSD**.
- **Fit on Current Host:** **NOT SUITABLE** for Standalone/Eval (`24 GB RAM` > `15.32 GB` installed RAM; `200 GB SSD` > largest free partition `92.28 GB` on `D:`). Only an offline *Import* node could barely fit, and even that strains disk/RAM.
- **License (Verified Official Docs):** **Elastic License 2.0 (ELv2)** for core Security Onion & Elastic components (plus FOSS licenses for Suricata/Zeek/etc.). Restricts commercial SaaS/MSP hosting.
- **Recommendation:** **DEFER** local installation; study via official docs/videos or revisit on a dedicated 32+ GB RAM lab server.

---

## 3. Resource Comparison & Group Classification

| Group | Products | Deployment Target on This Host | Est. Peak RAM | Est. Disk (on `D:`) | Docker Needed? |
|---|---|---|---|---|---|
| **Group A** (Direct Local) | **Nuclei**, **Trivy**, **OWASP ZAP**, **Nmap** | Native Windows (`D:\sentinel_lab\...` or `winget`) | 0.3–3 GB each | 0.1–2 GB each | **No** |
| **Group B** (WSL2 / Container) | **Semgrep** (WSL2 pipx), **OpenVAS / GVM** (WSL2 + Docker) | Existing `Ubuntu-24.04` WSL2 (+ Docker if approved) | 1–2 GB (Semgrep); **4–8 GB** (GVM) | 0.5 GB (Semgrep); **20–60 GB** (GVM) | No (Semgrep) / **Yes** (GVM) |
| **Group C** (Heavy Single-Node) | **Wazuh**, **MISP**, **OpenCTI** | Isolated WSL2+Docker on `D:` **one at a time**, or dedicated Linux VM | **8–16 GB** | **50–120 GB** | **Yes** |
| **Group D** (Defer) | **Security Onion 2.4** | Dedicated `x86-64` lab machine (24+ GB RAM, 200+ GB SSD) | **24+ GB** (Standalone) | **200+ GB** | N/A (ISO VM) |

---

## 4. Recommended Installation & Testing Sequence (Phase 4)

1. **Batch 1 — Web Security (Zero Docker Needed):**
   - **Nuclei** (native Windows binary on `D:`) → **OWASP ZAP** (native Windows installer, reuses existing Java 21 LTS).
   - *Why first:* Directly supports Sentinel's initial **Web Security Assessment** wedge, zero Docker/WSL2 overhead, minimal disk/RAM.
2. **Batch 2 — Code & Container Security (Zero Docker Needed):**
   - **Trivy** (native Windows binary on `D:`, `TRIVY_CACHE_DIR` on `D:`) → **Semgrep** (inside existing `Ubuntu-24.04` WSL2 via `pipx`/`venv`).
   - *Why second:* Fast, low-risk, validates SARIF normalization across DAST + SAST + SCA/IaC.
3. **Batch 3 — Network Security:**
   - **Nmap** (native Windows + Npcap, requires Admin UAC approval) first.
   - **OpenVAS / Greenbone CE** *only if* Docker is approved **and** configured to store its data/volumes on `D:` (`92.28 GB` free) with `.wslconfig` memory limit set (e.g., `8GB`).
4. **Batch 4 — Defensive & Threat Intel (Optional / One at a Time):**
   - Test **Wazuh** (single-node Docker on `D:`) or **MISP** *individually* (never simultaneously on 15.32 GB RAM).
   - **OpenCTI:** Recommend deferring local install unless RAM is upgraded or a cloud/lab VM is available (minimum 8 GB, 16 GB+ recommended).
5. **Batch 5 — Security Onion 2.4:**
   - **Defer local install** (exceeds both installed RAM and free disk on `D:` for Eval/Standalone).

---

## 5. Risks, Blockers & Unresolved Questions

1. **Critical `C:` Drive Risk (`11.99 GB` free):** Installing Docker Desktop, WSL2 vhdx growth, or scanner caches on `C:` could crash Windows or run out of space. All installs/caches/volumes **must** explicitly target `D:`.
2. **RAM Contention (`5.14 GB` free during audit):** Running Chrome + IDE + WSL2 + Docker OpenSearch/Postgres simultaneously risks OOM crashes. Close heavy background apps before running Group B/C containers.
3. **Win 11 Home / Admin Privileges:** Npcap (for Nmap) requires Administrator approval; Hyper-V Manager is unavailable on Windows 11 Home (WSL2 backend or VirtualBox required).
4. **Open-Source Licensing Nuances (Verify with Legal Before Commercializing Sentinel):**
   - **MIT / Apache 2.0** (`Nuclei`, `Trivy`, `OWASP ZAP`, `OpenCTI` CE core): Permissive.
   - **LGPL-2.1 + Semgrep Rules License v1.0** (`Semgrep`): Engine is fine; **bundled registry rules restrict commercial SaaS wrapping**.
   - **NPSL** (`Nmap`): Requires **OEM License** to embed in proprietary commercial products.
   - **GPLv2 / AGPLv3** (`OpenVAS`, `MISP`, `Wazuh` core): Copyleft obligations if modified/redistributed/network-served.
   - **ELv2** (`Security Onion 2.4`): Restricts third-party commercial SaaS/MSP hosting.
5. **Open Questions for Owner Approval Before Phase 4:**
   - Approve Batch 1 (**Nuclei** + **OWASP ZAP** on `D:\`) first?
   - Approve **Npcap** (Admin UAC) later for **Nmap**?
   - Approve installing **Docker Engine inside WSL2 Ubuntu-24.04** (with storage on `D:`) for **OpenVAS** / **Wazuh** / **MISP**, or skip Group B/C container stacks on this laptop?

---

## 6. Official References
- **OWASP ZAP:** `https://www.zaproxy.org/download/` · Apache 2.0: `https://github.com/zaproxy/zaproxy/blob/main/LICENSE`
- **Nuclei:** `https://github.com/projectdiscovery/nuclei` (MIT License)
- **Trivy:** `https://trivy.dev/docs/latest/` · `https://github.com/aquasecurity/trivy` (Apache 2.0)
- **Semgrep:** `https://semgrep.dev/docs/getting-started/quickstart/` · Rules License: `https://semgrep.dev/legal/rules-license` (LGPL-2.1 engine + Rules License v1.0)
- **Nmap:** `https://nmap.org/download.html` · NPSL: `https://nmap.org/npsl/`
- **OpenVAS / Greenbone:** `https://greenbone.github.io/docs/latest/22.4/container/index.html`
- **Wazuh:** `https://documentation.wazuh.com/current/quickstart.html` · Docker: `https://documentation.wazuh.com/current/deployment-options/docker/index.html`
- **MISP:** `https://github.com/MISP/misp-docker` · `https://www.misp-project.org/` (AGPLv3)
- **OpenCTI:** `https://github.com/OpenCTI-Platform/opencti` (Apache 2.0 CE + Filigran EE License)
- **Security Onion 2.4:** `https://docs.securityonion.net/en/2.4/hardware.html` · `https://securityonion.net/license` (ELv2)

---

**Phase 3 Status:** Complete. No software installed; original research preserved.  
**Next Step:** **STOPPED awaiting ChatGPT review and explicit owner approval before Phase 4 (Batch 1).**
