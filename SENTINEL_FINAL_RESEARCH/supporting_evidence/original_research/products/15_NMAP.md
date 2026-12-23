# 15 — Nmap (Network Mapper)

**Research Date:** 2026-12-21  
**Batch:** 5 — Security Tool Integrations  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** Nmap (and Zenmap official GUI) `[Documented by the vendor]`
- **Official Website:** https://nmap.org/
- **Documentation:** https://nmap.org/book/man.html and https://nmap.org/zenmap/
- **Product Category:** Network Discovery, Port Scanning & Service/OS Fingerprinting Engine `[Documented by the vendor]`
- **Vendor / Maintainer:** Gordon Lyon (Fyodor) & Nmap Project `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Source-available under **Nmap Public Source License (NPSL)** (GPLv2-derived with commercial embedding restriction requiring **Nmap OEM License** for proprietary products) `[Reported by an independent source]`.

---

## 2. Purpose
- **Main Purpose:** Fast, flexible network mapping, host discovery, port scanning, OS/service version detection, and scriptable vulnerability/protocol checks via NSE `[Documented by the vendor]`.
- **Problems It Solves:** Establishes ground-truth network topology, open ports, and service banners across single hosts or large enterprise subnets `[Documented by the vendor]`.
- **Intended Audience:** Network administrators, penetration testers, security engineers, and vulnerability scanners `[Documented by the vendor]`.
- **Primary Specialization:** Low-level raw-packet network discovery (`-sS`, `-sU`, `-sV`, `-O`) and Lua-scripted NSE checks `[Reported by an independent source]`.

---

## 3. Features
### Core Features `[Documented by the vendor]` / `[Reported by an independent source]`
- **Host Discovery & Port Scanning:** SYN stealth, TCP connect, UDP, FIN/Xmas/Null, SCTP, and adaptive congestion/RTT timing templates (`-T0` to `-T5`).
- **Service & Version Detection (`-sV`):** Probes open ports against thousands of service signatures.
- **OS Fingerprinting (`-O`):** TCP/IP stack fingerprinting.
- **Nmap Scripting Engine (NSE):** Embedded **Lua 5.x** interpreter with `nselib` (HTTP, SMB, DNS, SSL/TLS, brute, vuln categories) running cooperative coroutines.
- **Zenmap GUI:** Cross-platform desktop GUI with interactive command builder, network topology graph, and scan diffing.

### Important Limitations `[Reported by an independent source]`
- **NPSL Commercial Embedding Restriction:** Cannot be bundled into closed-source commercial software/appliances without purchasing an Nmap OEM License (unlike MIT/Apache tools).
- **Raw Socket Privileges:** SYN/OS scans require root/Administrator privileges (or `CAP_NET_RAW`).
- **Not a Full Vulnerability Manager:** NSE scripts cover targeted checks, not a full enterprise CVE/compliance feed like OpenVAS/Nessus.

---

## 4. Interface Analysis
- **CLI:** Standard Unix-style CLI outputting normal text, grepable (`-oG`), and strict DTD-validated XML (`-oX`) `[Reported by an independent source]`.
- **Zenmap GUI:** Desktop interface featuring Target/Profile bar, Command preview, and tabs for `Nmap Output`, `Ports / Hosts`, `Topology`, `Host Details`, and `Scans` `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/nmap/01_nmap_homepage.png` — Official `nmap.org` homepage.
- `screenshots/nmap/02_nmap_reference_guide.png` — Official Nmap Reference Guide (`nmap.org/book/man.html`).
- `screenshots/nmap/03_zenmap_gui.png` — Official Zenmap GUI page showing action screenshots of Nmap Output, Topology, Profile Editor, and Scan Diffing.

---

## 5. Technical Analysis
- **Architecture:** Modular C/C++ raw-socket core + embedded **Lua** NSE interpreter + DTD-validated XML output (`-oX`) `[Reported by an independent source]`.
- **Integration Mechanisms:** Subprocess CLI invocation (`nmap -oX -`) parsed via `python-nmap` / `xml.etree.ElementTree` `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** Free for internal, personal, and open-source use under NPSL `[Reported by an independent source]`.
- **Paid Edition:** **Nmap OEM License** required for embedding Nmap in proprietary commercial products `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `nmap.org`, `nmap.org/book/man.html`, and `nmap.org/zenmap/`.
- **Limitations:** Local `nmap` binary was not installed; live packet scanning is `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **Strict XML Output (`-oX`):** Machine-readable, lossless scan output ideal for automated ingestion.
  - **Profile-Driven Command Builder (Zenmap):** Mapping simple UI presets ("Intense Scan", "Quick Scan") to transparent CLI flags.
- **Build vs. Integrate:**
  - **INTEGRATE:** Sentinel should integrate **Nmap** (via `-oX` XML parsing) as its primary active network/port/service discovery engine, keeping NPSL licensing terms in mind if Sentinel later ships a closed-source commercial edition.
