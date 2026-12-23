# 07 — Nuclei (ProjectDiscovery)

**Research Date:** 2026-12-21  
**Batch:** 2 — Web Application Security  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** Nuclei (and ProjectDiscovery Cloud Platform / PDCP) `[Documented by the vendor]`
- **Official Website:** https://projectdiscovery.io/ and https://cloud.projectdiscovery.io/
- **Documentation:** https://docs.projectdiscovery.io/tools/nuclei/overview
- **Repository:** https://github.com/projectdiscovery/nuclei
- **Product Category:** Template-Based Multi-Protocol Vulnerability Scanner `[Documented by the vendor]`
- **Vendor / Maintainer:** ProjectDiscovery, Inc. & open-source community `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Core engine & community templates are **Open Source (MIT License)**; ProjectDiscovery Cloud Platform (PDCP) is commercial SaaS `[Documented by the vendor]` / `[Reported by an independent source]`.

---

## 2. Purpose
- **Main Purpose:** Fast, customizable, YAML-template-driven vulnerability scanner for web apps, APIs, networks, DNS, SSL/TLS, and cloud configurations `[Documented by the vendor]`.
- **Problems It Solves:** Decouples scanning engine from vulnerability signatures so newly disclosed CVEs can be detected within hours via community YAML templates without recompiling the scanner `[Reported by an independent source]`.
- **Intended Audience:** Security researchers, bug bounty hunters, pentesters, and AppSec/DevSecOps teams `[Documented by the vendor]`.
- **Primary Specialization:** High-concurrency, deterministic CVE/misconfiguration/exposure detection across multiple protocols `[Documented by the vendor]`.

---

## 3. Features
### Core Features `[Documented by the vendor]`
- **YAML Template DSL:** Human-readable templates defining metadata, requests, **Matchers** (regex, word, status, DSL), and **Extractors**.
- **Multi-Protocol Engine:** Supports HTTP/HTTPS, DNS, TCP/UDP, SSL/TLS, WebSockets, Headless Browser (Chromium), File/Code, and `Interactsh` (OOB callbacks).
- **Workflow Engine:** Conditional chaining of templates (e.g., fingerprint tech -> run targeted exploit checks).
- **PDCP Cloud UI (`cloud.projectdiscovery.io`):** Web console with Dashboard, Vulnerabilities, Scans, Inventory, Asset Groups, Reports, Templates, Credential Monitoring, and Cloud Integrations (AWS, GCP, Azure, Cloudflare, DigitalOcean, Kubernetes, Vercel, Fastly, Alibaba Cloud) `[Observed in an official demonstration]`.
- **AI Template Generation:** Natural-language-to-YAML template authoring in PDCP `[Reported by an independent source]`.

### Important Limitations `[Reported by an independent source]`
- **Community Template Quality Variance:** Overly broad matchers can produce false positives; strict matchers can miss patched/customized targets.
- **Stateful Workflow Complexity:** Complex multi-step authenticated business-logic flows are awkward in YAML compared to Python/Go code.
- **Target DoS Risk:** High default concurrency can overwhelm fragile targets if rate limits aren't tuned.
- **Untrusted Template Security:** Running unverified third-party templates carries local execution/SSRF risks if not sandboxed.

---

## 4. Interface Analysis
- **CLI:** Unix-pipe friendly (`subfinder | httpx | nuclei -t cves/`), outputting JSONL, Markdown, SARIF, or stdout `[Documented by the vendor]`.
- **Cloud UI (`cloud.projectdiscovery.io`):** Clean, modern minimal web UI featuring a central `"What do you want to scan?"` search bar, left sidebar (`Dashboard`, `Vulnerabilities`, `Scans`, `Inventory`, `Asset Groups`, `Reports`, `Templates`, `Credential Monitoring`, `Integrations`, `Settings`), and one-click cloud provider discovery cards `[Observed in an official demonstration]`.

### Captured Screenshots
- `screenshots/nuclei/01_nuclei_docs_overview.png` — Official ProjectDiscovery Nuclei overview documentation.
- `screenshots/nuclei/02_projectdiscovery_cloud.png` — Live capture of `https://cloud.projectdiscovery.io/` showing the scan launcher, sidebar modules, and cloud discovery cards.
- `screenshots/nuclei/03_nuclei_github.png` — Official `projectdiscovery/nuclei` GitHub repository.

---

## 5. Technical Analysis
- **Architecture:** Written in **Go (Golang)** for high-concurrency async I/O; decoupled binary + `nuclei-templates` repository `[Reported by an independent source]`.
- **Ecosystem Composition:** Designed to pipe seamlessly with `subfinder` (subdomains), `naabu` (ports), `httpx` (HTTP probing), and `katana` (crawling) `[Documented by the vendor]`.
- **APIs & Integrations:** PDCP REST API (OpenAPI), SARIF/JSONL exports, GitHub Actions, Jira, Slack `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** Open-source CLI + community templates (`MIT`, $0); PDCP Free Tier ($0, 1 seat, limited cloud API calls) `[Reported by an independent source]`.
- **Paid Editions:** PDCP Pay-As-You-Go (**$100/seat/month**, up to 5 seats) and **Enterprise** (custom pricing, frontier AI cyber models, on-prem/VPC, SSO/SAML, unlimited seats) `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `docs.projectdiscovery.io`, `github.com/projectdiscovery/nuclei`, and live inspection of `cloud.projectdiscovery.io`.
- **Expected vs. Actual Behaviour:** All 3 pages loaded with HTTP 200; `cloud.projectdiscovery.io` rendered the full interactive workspace layout (unauthenticated preview).
- **Limitations:** Local CLI `nuclei` binary was not installed; live scan execution against a target is `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **PDCP UX:** The `"What do you want to scan?"` + cloud-provider card layout is exceptionally clean and approachable.
  - **Decoupled YAML Templates + OOB (`Interactsh`):** Rapidly extensible detection without core code changes.
- **Build vs. Integrate:**
  - **INTEGRATE (Core Engine Candidate):** Sentinel should integrate **Nuclei** as a primary automated vulnerability/CVE scanning engine behind Sentinel's own orchestration, AI triage, and unified reporting layer.
