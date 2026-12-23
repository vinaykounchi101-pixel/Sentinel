# 16 — Semgrep

**Research Date:** 2026-12-21  
**Batch:** 5 — Security Tool Integrations  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** Semgrep (Semgrep CLI, Semgrep AppSec Platform: Code, Supply Chain, Secrets) `[Documented by the vendor]`
- **Official Website:** https://semgrep.dev/
- **Documentation:** https://semgrep.dev/docs/
- **Interactive Playground:** https://semgrep.dev/playground
- **Product Category:** Developer-First Static Application Security Testing (SAST), SCA & Secrets Scanner `[Documented by the vendor]`
- **Vendor / Maintainer:** Semgrep, Inc. (formerly r2c) `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Core CLI engine is Open Source (**LGPL-2.1**); Semgrep Pro Engine (cross-file taint), Pro Rules, and AppSec Platform are Proprietary Commercial `[Reported by an independent source]`.

---

## 2. Purpose
- **Main Purpose:** Fast, structural code-pattern and dataflow analysis to detect security bugs, vulnerable dependencies (with reachability), and hardcoded secrets in 30+ languages `[Documented by the vendor]` / `[Reported by an independent source]`.
- **Problems It Solves:** Replaces brittle regex linters (high false positives) and slow legacy compilers/SAST tools with a YAML rule syntax that looks like the target programming language `[Reported by an independent source]`.
- **Intended Audience:** Software developers, AppSec engineers, and DevSecOps teams `[Documented by the vendor]`.
- **Primary Specialization:** Fast AST/CST-based SAST (`Semgrep Code`), reachable SCA (`Semgrep Supply Chain`), and secret detection (`Semgrep Secrets`) `[Reported by an independent source]`.

---

## 3. Features
### Core Features `[Documented by the vendor]` / `[Reported by an independent source]`
- **Semgrep Code (SAST):** Structural AST/CST matching with metavariables (`$X`), ellipsis (`...`), and taint mode (`sources` -> `sanitizers` -> `sinks`).
- **Semgrep Supply Chain (SCA):** Dependency vulnerability scanning with **reachability analysis** (verifies if vulnerable functions are actually called).
- **Semgrep Secrets:** Detects API keys/tokens with entropy + validation checks.
- **AI-Assisted Triage & Autofix:** LLM-powered noise filtering and suggested code fixes.
- **Interactive Playground (`semgrep.dev/playground`):** Browser-based rule editor supporting `YAML` and visual `Structure` modes, `search` vs `taint` modes, live test code, and instant `Run` execution `[Verified through hands-on testing]`.

### Important Limitations `[Reported by an independent source]`
- **Cross-File Taint is Commercial-Only:** Open-source Community Edition is limited to single-file analysis; cross-file/inter-procedural taint requires Semgrep Pro.
- **Per-Contributor Pricing:** Team/Enterprise licensing scales by active developer headcount (~$30–$40+/contributor/mo), which can grow quickly for large engineering orgs.
- **Registry Redistribution Restrictions:** Official Semgrep registry rules carry usage restrictions against commercial wrapping/redistribution.

---

## 4. Interface Analysis
- **Playground UI (`semgrep.dev/playground`):** Clean split-pane IDE: left `Library` sidebar (filterable by language), center Rule Editor (`YAML` / `Structure` tabs, `search` / `taint` toggle, `Rule info` metadata), right `Test code` / `Live code` editor with `Run` button `[Verified through hands-on testing]`.
- **CLI & Cloud Platform:** CLI outputs JSON, SARIF, GitLab SAST, and text; Cloud Platform centralizes findings, PR comments, and AI triage `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/semgrep/01_semgrep_homepage.png` — Official `semgrep.dev` homepage.
- `screenshots/semgrep/02_semgrep_docs.png` — Official Semgrep documentation portal.
- `screenshots/semgrep/03_semgrep_playground.png` — Live Semgrep Playground editor showing `Structure` rule builder and Python test code.
- `screenshots/semgrep/04_semgrep_playground_run.png` — Live Semgrep Playground execution output after clicking `Run`.

---

## 5. Technical Analysis
- **Architecture:** Core scanning engine written in **OCaml** parsing source into Concrete/Abstract Syntax Trees (CST/AST) for structural sub-tree matching `[Reported by an independent source]`.
- **Deployment & Integration:** Single CLI (`semgrep`), Docker, GitHub Actions, GitLab CI, pre-commit hooks, and IDE extensions (VS Code, IntelliJ) `[Documented by the vendor]`.

---

## 6. Commercial Analysis
- **Free Edition:** Semgrep CLI (LGPL-2.1, single-file, community rules) + limited free hosted tier `[Reported by an independent source]`.
- **Paid Editions:** Team (~$30–$40/contributor/mo) and Enterprise (custom, adds SSO, on-prem SCM, Pro Engine cross-file taint, SCA, Secrets) `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Live interactive rule execution in `https://semgrep.dev/playground` using Playwright (clicking `Run` on the default `print("...")` Python rule against test code).
- **Expected vs. Actual Behaviour:** Playground executed the rule and highlighted matching lines in the test code pane `[Verified through hands-on testing]`.
- **Limitations:** Cross-file Pro Engine taint and CLI repository scanning were not tested locally `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **Code-Like Rule Syntax + Visual Playground:** Letting users test rules live in-browser with `YAML` / `Structure` toggle lowers the barrier to custom security checks.
  - **Reachable SCA:** Filtering dependency CVEs by whether the vulnerable function is actually called.
- **Build vs. Integrate:**
  - **INTEGRATE:** Sentinel should integrate **Semgrep CLI** (SARIF/JSON output) for SAST when Sentinel expands into source-code security.
