# SENTINEL COMPETITOR RESEARCH — LIMITATIONS & GAPS

**Research Date:** 2026-12-21  

## 1. Environment & Project Boundary Constraints
- **No Unapproved Software Installation:** Per Section 16, local tools (`docker`, `nmap`, `nuclei`, `semgrep`, `trivy`, `zap`, `burpsuite`, `nessus`, `openvas`, `wazuh`, `security-onion`, `misp`) were not installed on the host.
- **No Paid Subscriptions or Account Creation:** Commercial SaaS platforms (`Rapid7`, `Invicti`, `Qualys VMDR`) and account-gated demos (`demo.opencti.io`) were not accessed with unauthorized or newly created accounts.

## 2. URL & Access Issues Encountered
- `https://docs.qualys.com/` failed TLS verification (`net::ERR_CERT_COMMON_NAME_INVALID`); documentation was accessed via `https://www.qualys.com/documentation/` instead.
- `https://search.censys.io/` returned `403 Forbidden` to headless Playwright Chromium; not bypassed.
- `https://www.invicti.com/support/docs/` and `/product/proof-based-scanning/` returned 404 (site restructured around `/platform-overview` and `/product/dast`).

## 3. Features Not Hands-On Verified
- Live active DAST/network/container/SAST scanning against local targets (beyond Semgrep Playground, Shodan public search, and Wazuh CTI Explorer) remains `[Not verified]` via hands-on execution and is grounded in official vendor documentation and independent technical sources.
