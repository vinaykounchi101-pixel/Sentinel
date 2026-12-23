# 04 — Burp Suite

**Research Date:** 2026-12-21  
**Batch:** 2 — Web Application Security  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** Burp Suite (Community Edition, Professional, and Burp Suite DAST / Enterprise) `[Documented by the vendor]`
- **Official Website:** https://portswigger.net/burp
- **Documentation:** https://portswigger.net/burp/documentation/desktop
- **Product Category:** Web Application Security Testing (Intercepting Proxy & DAST) `[Documented by the vendor]`
- **Vendor / Maintainer:** PortSwigger Ltd. `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Proprietary Commercial (Community Edition is freeware; Pro and DAST/Enterprise are commercial) `[Documented by the vendor]`.

---

## 2. Purpose
- **Main Purpose:** Industry-standard toolkit for manual and automated web application & API security testing `[Documented by the vendor]`.
- **Problems It Solves:** Gives pentesters full request/response interception, replay, fuzzing, out-of-band (OAST) detection, and browser-powered crawling/auditing, while Burp Suite DAST scales automated scanning across CI/CD and large app portfolios `[Documented by the vendor]`.
- **Intended Audience:** Penetration testers, bug bounty hunters, AppSec engineers (Community/Pro), and enterprise AppSec/DevSecOps teams (DAST/Enterprise) `[Documented by the vendor]`.
- **Primary Specialization:** Deep manual HTTP/WebSocket testing + automated DAST scanning with OAST (`Burp Collaborator`) `[Documented by the vendor]`.

---

## 3. Features
### Core Features `[Documented by the vendor]`
- **Intercepting Proxy & Embedded Chromium Browser:** Intercepts, inspects, and modifies HTTP/HTTPS and WebSocket traffic.
- **Burp Scanner (Pro / DAST):** Automated browser-powered crawler + passive/active vulnerability auditor (SQLi, XSS, SSRF, prototype pollution, etc.).
- **Repeater & Intruder:** Manual request replay/modification and automated payload fuzzing (Sniper, Battering Ram, Pitchfork, Cluster Bomb; throttled in Community).
- **Burp Collaborator (Pro / DAST):** Built-in OAST server for detecting blind/asynchronous vulnerabilities (DNS, HTTP, SMTP interactions).
- **Burp AI (Pro):** LLM-assisted vulnerability analysis and extension hooks via PortSwigger AI credits `[Reported by an independent source]`.

### Secondary Features `[Documented by the vendor]`
- **Decoder, Comparer, Sequencer, Logger:** Built-in encoding/decoding, diffing, token-randomness analysis, and traffic logging.
- **BApp Store & Bambdas:** Community extensions and lightweight Java filter/action snippets.

### Unique Capabilities
- **Montoya API:** Modern Java/Kotlin extension SDK allowing custom scan checks (`AuditResult`), HTTP/WebSocket hooks, and UI tabs `[Reported by an independent source]`.
- **Seamless Manual + Automated Blend:** Analysts can crawl/scan automatically, then send any finding straight to Repeater for manual verification.

### Important Limitations `[Reported by an independent source]`
- **Desktop-Bound Pro Edition:** Pro is a single-user desktop Java Swing app; it lacks native multi-user collaboration or headless CI/CD orchestration (those require Burp Suite DAST).
- **Community Throttling & Paywalls:** Community Edition removes Burp Scanner, Collaborator, project saving, and heavily throttles Intruder.
- **Montoya API Scope:** Extensions written for Desktop (Montoya) cannot run inside Burp Suite DAST scanning agents (which use a GraphQL API instead).
- **Java/Kotlin Lock-in:** Primary extension API targets Java/Kotlin (JDK <= 21); heavy tasks on the Swing UI thread can freeze the GUI.

---

## 4. Interface Analysis
- **Dashboard Structure:** Tabbed desktop workspace (`Dashboard`, `Target`, `Proxy`, `Intruder`, `Repeater`, `Collaborator`, `Sequencer`, `Decoder`, `Comparer`, `Logger`, `Extensions`) `[Documented by the vendor]`.
- **User Workflows:**
  - *Manual:* Launch embedded browser -> Browse target -> Inspect `Proxy > HTTP history` & `Target > Site map` -> Send to `Repeater` or `Intruder`.
  - *Automated (Pro):* Select `Scan type` (`Crawl and audit`, `Crawl`, or `API scan`) -> Monitor `Dashboard > Tasks` & `Issue activity` -> Inspect `Issue` advisory, request/response evidence, and remediation `[Documented by the vendor]`.
- **Reporting:** Exports HTML/XML vulnerability reports in Pro and compliance/executive reports in DAST `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/burp-suite/01_burp_homepage.png` — Official PortSwigger Burp Suite overview page.
- `screenshots/burp-suite/02_burp_docs.png` — Burp Suite desktop editions documentation hub.
- `screenshots/burp-suite/03_burp_pro_features.png` — Burp Suite Professional page showing UI previews of Scan type, Poll Collaborator interactions, Intruder Pitchfork attack, and Issue types.

---

## 5. Technical Analysis
- **Architecture:**
  - *Community / Pro:* Standalone Java desktop application (Swing GUI + embedded Chromium + local proxy listener + local project file storage) `[Reported by an independent source]`.
  - *Burp Suite DAST (Enterprise):* Distributed **Enterprise Server** (RBAC, SSO, scheduling, GraphQL API) + scalable **Scanning Agents** (on-prem, Kubernetes/Helm, or PortSwigger Cloud) `[Documented by the vendor]` / `[Reported by an independent source]`.
- **APIs & Integrations:** Montoya API (Desktop Java/Kotlin), GraphQL API + CI/CD plugins (DAST/Enterprise), Jira/GitLab/GitHub integrations `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** Burp Suite Community Edition ($0, no Scanner, no Collaborator, no project save, throttled Intruder) `[Documented by the vendor]`.
- **Paid Editions:**
  - **Burp Suite Professional:** **$499 / user / year** (named-user subscription) `[Documented by the vendor]`.
  - **Burp Suite DAST (Enterprise):** Quote-based (typically ~$6,000/yr to $200,000+/yr), unlimited users, priced by scan concurrency/apps `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `portswigger.net/burp`, `portswigger.net/burp/pro`, and desktop documentation.
- **Limitations:** Local desktop binary was not installed (per boundary rules); live proxying and active scanning are `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - The **Proxy -> Site Map -> Repeater -> Scanner** workflow is the gold standard for interactive web testing.
  - **Collaborator (OAST)** pattern for detecting blind SSRF/SQLi/XXE.
- **Build vs. Integrate:**
  - **Build (Sentinel Core) + Integrate:** Sentinel's initial capability is web security assessment—it should build its own modern web-native HTTP workbench (Repeater/Interceptor equivalent) and OAST callback service, while optionally importing Burp XML/JSON findings.
