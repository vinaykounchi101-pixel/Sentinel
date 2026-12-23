# FINAL EXECUTIVE SUMMARY — SENTINEL COMPETITOR RESEARCH PROGRAMME

**Date:** 2026-12-21  
**Programme Scope:** Phase 1 (Audit) → Phase 2 (Playwright Audit) → Phase 3 (Install Planning) → Phase 4 (Batches 1–5 Open-Source Research & Hands-On Testing) → Phase 5 (Commercial Competitor Research) → Phase 6 (Sentinel Strategy, Security & Architecture Research) → Phase 7 (Final Package).  
**Implementation Status:** **Sentinel has NOT been implemented.** All findings are research and recommendations for independent review and project-owner decision-making.

---

## 1. What Was Genuinely Tested vs. Researched

| Evidence Level | Products / Tools | Summary |
|---|---|---|
| **Level 4 & 5 — Local Install + Security Test** (**5 tools**) | **Nuclei `v3.11.1`**, **OWASP ZAP `v2.17.1`**, **Trivy `v0.77.0`**, **Semgrep `1.190.0`**, **Nmap `7.92` (portable, no Npcap)** | Installed on `D:\sentinel_lab\` (**0.00 GB bloat on `C:`**, `3.75 GB` total on `D:`). Tested strictly against benign localhost HTTP lab (`127.0.0.1:18080`) and benign local vulnerable repository (`batch2_test_repo`). Raw JSON/JSONL/SARIF/XML/HTML outputs preserved. |
| **Level 2–3 — Public Live Interface** (**2 tools**) | **Shodan** (public search), **Wazuh** (`cti.wazuh.com` listing), **Semgrep** (online Playground `Run` clicked) | Public web interfaces accessed without authentication or paid credits. |
| **Level 2 — Unauthenticated Preview** | **ProjectDiscovery Cloud (Nuclei)** | Read-only preview of `cloud.projectdiscovery.io`. |
| **Level 1 — Documentation / Deferred Local Install** | **OpenVAS/GVM**, **Wazuh** (SIEM/Agent), **MISP**, **OpenCTI**, **Security Onion 2.4** | Deferred due to `C:` free space (`12.05 GB`), RAM (`15.32 GB` total / `4.94 GB` free), and no-Docker/no-VM constraints. |
| **Level 1 — Commercial / Blocked** | **Rapid7**, **Burp Suite Pro**, **Invicti**, **Nessus Pro**, **Qualys VMDR**, **Censys** (`search.censys.io` 403), **Microsoft Sentinel**, **Splunk ES**, **CrowdStrike Falcon NG-SIEM** | Researched via official docs, public pages, and verified primary pricing pages where published. No paid subscriptions or trials activated. |

---

## 2. Core Findings
1. **No Open-Source Platform Unifies Offensive + Defensive + Code + AI Workflows:** Every open-source tool excels in one silo (**ZAP/Nuclei** = Web, **Nmap/OpenVAS** = Network, **Trivy/Semgrep** = Code/Container, **Wazuh/Security Onion** = Defense, **OpenCTI/MISP** = CTI). Meanwhile, commercial leaders (**Rapid7 Command Platform**, **Invicti**, **Qualys VMDR**, **CrowdStrike Falcon NG-SIEM**) are rapidly bundling exposure management and AI triage at high enterprise prices.
2. **Real-World Testing Uncovered Crucial Engineering Nuances:**
   - **Nuclei (`0.21s`)** is ~100× faster than **OWASP ZAP (`<21s`)** and clustered 2 templates into 1 HTTP request — *but* hung for 60s on first run without `-duc -ni -ud`, and redacted cookies in `response` while **leaving raw cookies in `extracted-results`**.
   - **OWASP ZAP (`v2.17.1`)** caught **11 passive alert types** out of the box with Risk+Confidence — *but* emitted CP1252 byte `0x97` on Windows stdout, crashing default UTF-8 `subprocess.run`.
   - **Trivy (`v0.77.0`)** found **20 CVEs + 3 Dockerfile misconfigs** with **Apache 2.0** licensing — *but* its OCI DB cache actually consumed **`1.93 GB`** (higher than the `0.5–1.5 GB` estimate) and used `--skip-check-update` (not `--skip-check-bundle-update`).
   - **Semgrep (`1.190.0`)** proved **single-file `mode: taint` WORKS in free CE** (`5.74s`, 5 findings, 0 false positives), while generic `p/python` registry rules missed non-framework patterns (1 finding) and carry **Semgrep Rules License v1.0** restrictions!
   - **Nmap (`7.92` portable)** detected `18080/tcp open http BaseHTTPServer 0.6` + `http-title`/`http-headers` in **`7.00s`** with **zero Npcap and zero admin**, outputting clean DTD-validated XML (`-oX`).
3. **Licensing & Commercialization Guardrails Are Essential:**
   - **Permissive (Safe for Commercial Embedding):** `Nuclei` (**MIT**), `OWASP ZAP` (**Apache 2.0**), `Trivy` (**Apache 2.0**), `OpenCTI CE` (**Apache 2.0** core).
   - **Restricted / Review with Legal Before Commercializing:** `Semgrep Registry Rules` (**Rules License v1.0** — no SaaS resale), `Nmap` (**NPSL** — OEM license for proprietary embed), `MISP` (**AGPLv3**), `OpenVAS` (**GPLv2+/AGPLv3**), `Wazuh` (**GPLv2** core), `Security Onion 2.4` (**ELv2** — no SaaS/MSP resale).

---

## 3. Recommended Direction for Sentinel (Not Finalized)
- **Initial Wedge (Phase 1 Product):** Build a **modular, local-first Web Security Assessment workspace** wrapping **Nuclei** + **OWASP ZAP** behind a unified UI, strict SSRF/isolation guardrails, secret redaction, and AI-assisted triage/remediation.
- **Build Internally:** Unified UI & asset/finding graph, **common finding schema**, **composite risk scoring** (inspired by Qualys TruRisk + Invicti proof verification), **secret-redacted evidence store**, **AI triage/deduplication/remediation**, and secure subprocess orchestration.
- **Integrate (Subprocess / API):** **Nuclei**, **OWASP ZAP**, **Trivy** (optional/shared cache), **Semgrep** (engine with custom/permissive rules), **Nmap** (external BYO / license-compliant adapter), and later **Wazuh** / **MISP** / **OpenCTI** / **Shodan** / **Censys**.
- **Defer:** Heavyweight local SIEM/NSM/VM platforms (**OpenVAS**, **Wazuh Server**, **MISP**, **OpenCTI**, **Security Onion**) until dedicated lab hardware (`24–32+ GB RAM`, `200+ GB SSD`) is available.

---

## 4. Major Risks & Recommended Next Steps
- **Security Risk:** Orchestrating web/network scanners introduces severe **SSRF, DNS rebinding, private/metadata IP access, and malicious template/plugin execution** risks (see `SENTINEL_SECURITY_REQUIREMENTS.md`).
- **Next Steps:** Project owner reviews this package with ChatGPT → decides Sentinel's core license (MIT/Apache 2.0 vs open-core), Phase 1 scope (automated DAST+AI vs interactive Repeater workbench), and deployment target (local desktop/Docker vs SaaS) → **only then** authorize architecture design and implementation.
