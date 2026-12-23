# 07 — INTEGRATION ANALYSIS

**Research Date:** 2026-12-21  

---

## 1. Integration Mechanisms & Licensing Compatibility

| Product | Primary Integration Surface | Output Formats | Auth Required | Licensing / Commercial Friction | Complexity |
|---|---|---|---|---|---|
| **Nuclei** | CLI / Go SDK / PDCP OpenAPI | JSONL, SARIF, MD | None (CLI); API Key (PDCP) | **MIT** (Zero friction) | Low |
| **Trivy** | CLI / `trivy server` / K8s Operator | JSON, SARIF, CycloneDX, SPDX | None | **Apache 2.0** (Zero friction) | Low |
| **OWASP ZAP** | Docker + REST API + YAML AF | JSON, SARIF, XML, HTML | API Key (`-config api.key`) | **Apache 2.0** (Zero friction) | Medium |
| **Semgrep** | CLI / Docker | JSON, SARIF | None (CLI); Token (Pro) | **LGPL-2.1** (CLI free; Pro closed; Registry redistribution limits) | Low |
| **Nmap** | CLI subprocess (`-oX -`) | Strict DTD XML, Grepable | None (Root for `-sS`/`-O`) | **NPSL** (Free internal; **OEM license** required for proprietary embed) | Low–Medium |
| **OpenVAS** | `GMP` XML API (`python-gvm`) | XML, PDF, CSV | GVM user/pass | **GPLv2+** (Complex multi-daemon setup) | High |
| **Wazuh** | Server REST API (`55000`) + OpenSearch (`9200`) | JSON | JWT (`55000`) + TLS/Basic (`9200`) | **GPLv2 / Apache 2.0** | Medium |
| **Security Onion** | Elasticsearch API / Syslog | JSON | Certs / Elastic creds | **ELv2** (No commercial SaaS/MSP resale) | High |
| **OpenCTI** | GraphQL API + Python Connectors | STIX 2.1 JSON | Bearer Token | **Apache 2.0** (Core); EE paid | Medium |
| **MISP** | REST API / `PyMISP` | JSON, STIX, Suricata/Zeek | API Key (`Authorization`) | **AGPLv3** | Medium |
| **Shodan** | REST API / Python CLI | JSON | API Key (Credit-metered) | Commercial BYOK (`vuln:` needs $359/mo) | Low |
| **Censys** | REST API | JSON, PEM | API ID + Secret (Rate-limited) | Commercial BYOK (Free 250/mo) | Low |
| **Burp Suite** | Montoya API (Desktop) / GraphQL (DAST) | XML/HTML exports | Pro/DAST license | Proprietary (Import `.xml` only) | High (closed) |
| **Nessus** | REST API (`8834`) / `.nessus` XML | `.nessus` XML, CSV | `X-ApiKeys` | Proprietary (Import `.nessus` only) | Medium |
| **Rapid7 / Invicti / Qualys** | Vendor REST APIs | JSON, XML, CSV | Tenant API creds / OAuth | Enterprise SaaS Paywall | High (closed) |
