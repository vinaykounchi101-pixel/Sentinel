# SENTINEL RECOMMENDED ROADMAP (RESEARCH PROPOSAL ONLY)

**Date:** 2026-12-21  
*This is a strategic proposal for project-owner decision-making — NOT an implementation plan or authorization to code.*

## Stage 0 — Owner Decisions (Before Any Code)
1. Choose Sentinel's own license (e.g., **Apache 2.0 / MIT** open-core vs AGPL/source-available).
2. Confirm Phase 1 focus: **Automated Web Assessment + AI Triage** vs **Interactive HTTP Repeater Workbench** (or combined).
3. Decide primary Phase 1 deployment: **Local-first desktop/CLI+Web UI** (lightweight, fits 16 GB RAM) vs **Hosted SaaS**.

## Stage 1 — Web Security Assessment MVP (Core Wedge)
- Modular monolith core + isolated subprocess worker runner (with SSRF/DNS-rebinding/redirect/redaction guardrails from day 1).
- Integrate **Nuclei** (MIT) + **OWASP ZAP** (Apache 2.0, passive-first, explicit opt-in for active local/authorized scans).
- Unified finding schema + deduplication + secret-redacted evidence store + SARIF/HTML/JSON export.
- Beginner preset profiles + optional BYOK AI explanation/remediation assistant.

## Stage 2 — Developer & Network Expansion
- Optional **Trivy** module (Apache 2.0, shared `TRIVY_CACHE_DIR` for SCA/IaC/Container/SBOM).
- Optional **Semgrep** module (LGPL-2.1 CLI with Sentinel's own/permissive rules; single-file taint).
- Optional **Nmap** BYO external adapter (`-oX` XML parser; respect NPSL).
- Interactive HTTP History/Repeater + OAST callback listener (`Interactsh`-style).

## Stage 3 — Exposure, CTI & Defensive Ecosystem (Dedicated Infra)
- BYOK **Shodan** / **Censys** passive enrichment.
- Optional **OpenCTI** / **MISP** threat-intel connectors (STIX 2.1 / GraphQL / `PyMISP`).
- Optional **Wazuh** / **Security Onion** alert ingestion + **OpenVAS** (`GMP` XML) for enterprise deployments.
