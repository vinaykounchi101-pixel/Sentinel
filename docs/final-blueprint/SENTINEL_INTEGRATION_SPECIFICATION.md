# Sentinel — Integration and Plugin Specification

**Version:** 0.2-proposal  
**Status:** Proposed integration contract for review; NOT implementation authorization  
**Related:** `SENTINEL_SRS.md` (`SRS-INT-*`), `SENTINEL_LICENSING_STRATEGY.md`, `SENTINEL_FINAL_RESEARCH/HANDS_ON_TESTING_RESULTS.md`

---

## 1. Purpose

Sentinel integrates proven specialist security tools while retaining ownership of orchestration, scope/security policy, assets, findings, redacted evidence, reporting, and UX. External tools are replaceable capabilities behind versioned adapters—never the Sentinel core.

## 2. Standard Adapter Lifecycle

`discover → preflight → validate_scope → validate_options → build_argument_array (shell=False) → execute_isolated → collect_bounded_output (UTF-8 replace) → parse → validate_schema → central_redact → normalize → persist → report`

Every adapter must declare: stable `adapter_id`, semantic version, supported tool version range, supported platforms, discovery rules, target types, required permissions/network access, safe defaults, disallowed flags, resource profile/timeout, output formats, parser version, error taxonomy, license metadata, and automated contract tests.

## 3. Research-Grounded External Tool Matrix

| Tool | Tested Version & Level | Executable / Deps | Windows Feasibility (No Docker/Npcap/Admin) | Measured Disk & Runtime | Output Formats | Known Operational Issues / Verified Flags | License & Redistribution | Status | Replaceable? |
|---|---|---|---|---|---|---|---|---|---|
| **Nuclei** | `v3.11.1` `[Tested]` Level 4/5 (localhost `127.0.0.1:18080`, 2 custom passive YAML) | Single binary (`nuclei.exe`), SHA-256 verified | **Yes** | `138.71 MB` (`D:`); `0.21s` (`7.47ms` scan) | JSONL (primary) | `[Tested]` Hung 60s without **`-duc -ni -ud`**. **Secret leak:** redacted `Set-Cookie` in `response` but **exposed raw value in `extracted-results`**. | **MIT** `[Documented]` (preserve notice) | **Mandatory** for proposed Web MVP `[Open decision]` | Yes (custom/alternative template engine) |
| **OWASP ZAP** | `v2.17.1` `[Tested]` Level 4/5 (localhost passive AF YAML) | Cross-platform JAR + Java runtime; SHA-256 recorded | **Yes** (`-Xmx1g`) | `614.19 MB` (`D:`); `<21s` | JSON, HTML, XML/SARIF | `[Tested]` Emitted **CP1252 byte `0x97`** on Windows stdout; workers **must** use `encoding="utf-8", errors="replace"`. | **Apache 2.0** `[Documented]` (preserve notice/NOTICE) | **Mandatory** for proposed Web MVP `[Open decision]` | Yes (other DAST engines) |
| **Trivy** | `v0.77.0` `[Tested]` Level 4/5 (`batch2_test_repo`) | Single binary (`trivy.exe`), SHA-256 verified | **Yes** (cache off `C:`) | **`2,098.57 MB`** (`172.55 MB` bin + **`1,925.76 MB`** OCI DB cache / `~1.88 GiB` / `~1.93 GB` decimal); `37.41s` 1st run | JSON, SARIF, Table | `[Tested]` `v0.77.0` flag is **`--skip-check-update`** (not `--skip-check-bundle-update`). Huge cache footprint. | **Apache 2.0** `[Documented]` (preserve notice) | **Optional** (on-demand) `[Recommended]` | Yes (OSV-Scanner, Grype, Syft) |
| **Semgrep CE** | `1.190.0` `[Tested]` Level 4/5 (`batch2_test_repo/app.py`) + Playground Level 3 | Python `venv` (PyPI wheel) | **Yes** | `445.07 MB` (`D:`); `5.74s` custom / `3.60s` registry | JSON, SARIF | `[Tested]` Single-file **`mode: taint` works in free CE**. `eval(user_expr)` line 24 fired both `pattern` and `taint` rules (needs dedup). `p/python` missed non-framework cases. | **LGPL-2.1** engine; **Rules License v1.0** on registry rules `[Documented]` (no commercial SaaS resale!) | **Optional** (Code MVP `[Open decision]`) | Yes (CodeQL/Bandit/custom AST rules) |
| **Nmap** | `7.92` portable `[Tested]` Level 4/5 (`-sT -sV -Pn`, localhost) | Portable ZIP binary + NSE scripts; SHA-256 & SHA-1 verified | **Yes** for `-sT -sV` (no Npcap/admin); SYN `-sS`/OS `-O` **not tested** | `41.21 MB` (`D:`); `7.00s` | `-oX` XML (DTD-validated), TXT | `[Tested]` Clean XML parsed via Python `ElementTree` (must disable XXE). Note: v0.1 docs mentioned `7.993` release; **unverified** in local research archive. | **NPSL** `[Documented]` (OEM required for proprietary embed); Npcap proprietary | **Optional BYO** (Stage 6, pending legal review) | Yes (Masscan/RustScan/custom probes) |
| **OpenVAS / GVM** | Deferred (`[Documented]` Level 1 only) | Multi-daemon Linux stack | **No** (local workstation constrained) | Est. `4–8 GB` RAM, `20–60 GB` SSD `[Documented]` | GMP XML | Deferred: requires dedicated Linux host/VM. | **GPLv2+ / AGPLv3** `[Documented]` | **Deferred** (Stage 6+ external connector) | Yes |
| **Wazuh** | Deferred (`[Documented]`; CTI listing Level 2 only) | Manager/Indexer/Dashboard | **No** (server stack too heavy) | Est. `8 GB` RAM, `50–120 GB` SSD `[Documented]` | REST JSON | Deferred: ingest alerts externally only. | **GPLv2** (mgr/agent) + **Apache 2.0** (indexer/UI) `[Documented]` | **Deferred** (Stage 6+) | Yes |
| **MISP** | Deferred (`[Documented]` Level 1) | Web/DB stack | **No** | Est. `4–16 GB` RAM, `80+ GB` SSD `[Documented]` | REST / PyMISP / STIX | Deferred: external connector only. | **AGPLv3** `[Documented]` | **Deferred** (Stage 6+) | Yes |
| **OpenCTI CE** | Deferred (`[Documented]`; demo blocked by auth) | Multi-service stack | **No** | Est. `8–16+ GB` RAM, `50–100 GB` SSD `[Documented]` | GraphQL / STIX 2.1 | Exclude Filigran EE enterprise files. | **Apache 2.0** (CE core) `[Documented]` | **Deferred** (Stage 6+) | Yes |
| **Security Onion 2.4** | Deferred (`[Documented]` Level 1) | Bare-metal/dedicated VM | **No** | Est. `24 GB+` RAM, `200 GB+` SSD `[Documented]` | Alert export | **Do NOT embed or host as SaaS.** | **ELv2** `[Documented]` | **Excluded / External ingest only** | Yes |
| **Shodan / Censys** | Shodan Level 2 public search `[Tested]`; Censys `403` blocked `[Documented]` | External SaaS REST API | N/A (cloud API) | Minimal | JSON | Require user BYOK keys; obey API terms & rate limits. | Proprietary API terms | **Optional BYOK** (Stage 6+) | Yes |
| **Burp / Nessus / Rapid7 / Invicti / Qualys** | Level 1 docs only `[Documented]` | Commercial products | N/A | N/A | `.nessus`, Burp XML, CSV | Import interoperability only where permitted; no licensing bypass. | Commercial proprietary | **Excluded (Import Only)** | N/A |

## 4. Plugin Architecture Direction `[Recommended]`

- Initial release uses **trusted first-party adapters only** inside isolated `scanner_worker` processes.
- Future third-party plugins must declare explicit capabilities/permissions (filesystem, network, secrets, process), run out-of-process/sandboxed, support cryptographic signing/verification, receive only scoped data, and be revocable centrally.

## 5. Output Handling & Normalization

- Parsers treat all raw scanner output as **untrusted input** (size, depth, schema, time, and XXE limits).
- All fields pass through central redaction before persistence, UI display, export, or AI submission.
- Adapters must never fabricate exploitability beyond deterministic source evidence.

## 6. Tool Lifecycle & Version Pinning

- Pin tested versions and verify official SHA-256 checksums/signatures on download.
- Separate scanner binary/DB/template updates from Sentinel application releases.
- Never auto-update rules/templates in a way that silently alters scan reproducibility.

## 7. Integration Acceptance Criteria

An adapter is not release-ready until it passes: (1) scope enforcement, (2) command injection (`shell=False`), (3) timeout & process-tree cancellation, (4) resource limits, (5) malformed output & CP1252 resilience, (6) recursive secret redaction (including `extracted-results`), (7) provenance recording, (8) compatibility/missing-binary handling, and (9) regression tests.
