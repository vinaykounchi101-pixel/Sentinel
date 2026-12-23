# 06 — Invicti (formerly Netsparker)

**Research Date:** 2026-12-21  
**Batch:** 2 — Web Application Security  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** Invicti Platform (evolved from Netsparker and Acunetix) `[Documented by the vendor]`
- **Official Website:** https://www.invicti.com/
- **Platform Overview:** https://www.invicti.com/platform-overview
- **Product Category:** Commercial Enterprise DAST & Application Security Posture Management (ASPM) Platform `[Documented by the vendor]`
- **Vendor / Maintainer:** Invicti Security `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Proprietary Commercial SaaS & On-Premises `[Documented by the vendor]`.

---

## 2. Purpose
- **Main Purpose:** "Zero-noise" enterprise AppSec platform combining DAST, AI DAST, Agentic Penetration Testing, API security, SAST, SCA, Secrets, IaC, Container security, and ASPM `[Documented by the vendor]`.
- **Problems It Solves:** Eliminates alert fatigue and false positives in DAST via **Proof-Based Scanning** (automated non-destructive exploitation verification) and maps hidden backend routes via **Invicti Shark (IAST)** `[Documented by the vendor]` / `[Reported by an independent source]`.
- **Intended Audience:** Enterprise AppSec teams, DevSecOps organizations, and security engineering leaders `[Documented by the vendor]`.
- **Primary Specialization:** High-accuracy, proof-verified DAST and enterprise ASPM `[Documented by the vendor]`.

---

## 3. Features
### Core Features `[Documented by the vendor]`
- **DAST & AI DAST:** Black-box/gray-box crawler supporting SPAs (React/Angular/Vue) and REST/SOAP/GraphQL/gRPC APIs.
- **Proof-Based Scanning:** Safely executes non-destructive proof-of-exploit (e.g., extracting benign DB version/string) to prove SQLi/XSS/RCE exploitability and eliminate false positives.
- **Invicti Shark (IAST):** Runtime sensor (.NET, Java, PHP, Node.js) that uncovers unlinked endpoints and pinpoints exact file/line numbers.
- **Agentic Penetration Testing:** AI-driven automated attack techniques `[Documented by the vendor]`.
- **ASPM / SAST / SCA / Secrets / IaC / Container Security:** Unified AppSec posture management across code-to-runtime `[Documented by the vendor]`.

### Important Limitations `[Reported by an independent source]`
- **High Per-FQDN Cost:** Quote-gated enterprise pricing (starting ~$7k/yr, median $20k–$100k+/yr) scales by FQDN/target, becoming expensive for microservice/ephemeral subdomain estates.
- **Long Scan Durations:** Deep DAST + proof-based scans can take hours, complicating synchronous CI/CD blocking.
- **IAST Deployment Overhead:** Invicti Shark requires installing runtime agents into staging/pre-prod environments.

---

## 4. Interface Analysis
- **Dashboard Structure:** Multi-region Cloud UI (`platform.invicti.com`, `platform-eu.invicti.com`, `platform-ca.invicti.com`) with unified ASPM risk views `[Documented by the vendor]`.
- **User Workflows:** Configure target FQDN + auth -> Run DAST/API scan -> Review **Confirmed** (proof-verified) vs. unconfirmed findings -> Auto-ticket to Jira/ServiceNow `[Reported by an independent source]`.
- **Reporting:** Executive, compliance (OWASP Top 10, PCI DSS, HIPAA), and developer-focused remediation reports with reproduction proofs `[Reported by an independent source]`.

### Captured Screenshots
- `screenshots/invicti/01_invicti_homepage.png` — Official Invicti homepage.
- `screenshots/invicti/02_invicti_platform_overview.png` — Invicti Platform overview page showing unified SAST, SCA, Secrets, IaC, Container, DAST, Agentic Pentesting, and ASPM modules.
- `screenshots/invicti/03_invicti_dast.png` — Invicti DAST & AI DAST product page.

---

## 5. Technical Analysis
- **Architecture:** Cloud control plane + distributed Cloud or On-Premises/Air-gapped Scan Agents + optional runtime IAST sensors (`Invicti Shark`) `[Reported by an independent source]`.
- **APIs & Integrations:** Complete REST API for scan orchestration/reporting; native integrations with GitHub Actions, GitLab CI, Jenkins, Azure DevOps, Jira, ServiceNow `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** None (sales-gated demos only).
- **Paid Edition:** Quote-based annual subscriptions (AppSec Core, AppSec Enterprise, Enterprise DAST) priced primarily per FQDN/target `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `invicti.com`, `platform-overview`, and `product/dast`.
- **Limitations:** Live SaaS tenant (`platform.invicti.com`) requires commercial credentials; scanning and Proof-Based Scanning UI are `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **Proof-Based Verification:** Distinguishing *Confirmed (Proven)* findings from *Potential/Unverified* findings is the #1 way to earn developer trust.
  - **Agentic Pentesting + DAST:** Using AI to chain multi-step logic tests rather than just static fuzzing payloads.
- **Build vs. Integrate:**
  - **Build (Concept in Sentinel):** Sentinel should adopt a "Proof/Confidence Verification" badge on every finding (e.g., `Verified Exploitable` vs. `Heuristic`) rather than integrating Invicti (which is closed/expensive).
