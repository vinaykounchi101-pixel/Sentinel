# RESEARCH LIMITATIONS & UNVERIFIED CLAIMS

**Date:** 2026-12-21  

## 1. Environment & Policy Limitations
- **Deferred Local Installs (5 tools):** **OpenVAS/GVM**, **Wazuh Server/Indexer**, **MISP**, **OpenCTI**, and **Security Onion 2.4** were NOT installed locally due to `C:` free space (`12.05 GB`), RAM (`15.32 GB` total / `4.94 GB` free), and the prohibition against installing Docker, VMs, or moving WSL2.
- **Npcap Not Installed:** Nmap SYN stealth (`-sS`) and OS detection (`-O`) were NOT tested because Npcap requires Admin/UAC approval and was prohibited; Nmap was tested in `--unprivileged -sT -sV` portable mode (`7.92`).
- **Active Exploitation / External Scanning Not Performed:** All 5 local tools were tested strictly with **safe/passive/non-intrusive** checks against localhost (`127.0.0.1:18080`) or benign local test files.
- **Commercial Products Not Purchased/Logged In:** **Rapid7**, **Burp Suite Pro**, **Invicti**, **Nessus Pro**, **Qualys VMDR**, **Microsoft Sentinel**, **Splunk ES**, and **CrowdStrike Falcon NG-SIEM** were researched via public docs/pricing only (`INACCESSIBLE WITHOUT PAYMENT`). **OpenCTI demo** was `BLOCKED BY AUTHENTICATION`. **Censys Search** returned `403 Forbidden` to headless Playwright.

## 2. Corrections Made From Phases 1–2 Audit
1. **Wazuh CTI Explorer:** Downgraded from "working dropdowns" to **Level 2 (listing rendered, dropdowns not clicked)**.
2. **Qualys `03_qualys_trurisk.png`:** Identified as a **silent redirect** to `qualys.com/subscriptions/smb` (not a TruRisk overview page); `docs.qualys.com` failed TLS CN check.
3. **OpenCTI Demo:** Reclassified as **`BLOCKED BY AUTHENTICATION`** (login gate only).
4. **Previous Playwright Runs (Initial 17-product survey):** Executed with `headless=True` (invisible) and only 1 click (`semgrep.dev/playground`). Local ZAP HTML report screenshot (`04_zap_passive_localhost_report.png`) was later captured visibly with `headless=False, channel="chrome"`.
5. **Pricing Sources:** Figures marked `*` in `COMPLETE_COMPETITOR_COMPARISON.md` (e.g., Rapid7 InsightVM `$1.62/asset/mo`, Invicti `$7k–$100k+/yr`, Shodan paid tiers, Microsoft Sentinel `$4.30/GB` PAYG) rely partially on secondary/industry sources where official pricing is quote-gated; confirm directly with vendors before budgeting.
6. **Licensing Corrections:** Verified **OpenCTI CE = Apache 2.0** (+ Filigran EE dual license), **Semgrep = LGPL-2.1 engine + Rules License v1.0**, and **Security Onion 2.4 = ELv2**.
