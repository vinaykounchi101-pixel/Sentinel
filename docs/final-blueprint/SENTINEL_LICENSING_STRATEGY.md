# Sentinel — Licensing Strategy

**Version:** 0.2-proposal  
**Status:** Strategic proposal for project-owner review; **NOT legal advice**  
**Related:** `SENTINEL_INTEGRATION_SPECIFICATION.md`, `LICENSING_AND_COMMERCIAL_CONSIDERATIONS.md`

---

## 1. Strategic Direction

`[Recommended]` Agreed direction is an **open-source core** with optional commercial capabilities considered later. Exact Sentinel license, contributor policy, and commercial boundary are **`[Open decision]`**. No redistribution, bundling, hosted commercialization, or incompatible third-party code acceptance may occur before finalizing the license and completing legal review.

## 2. Core Principles

1. Prefer free/open-source dependencies compatible with the intended distribution model.
2. Maintain a complete SBOM and third-party notices for every release.
3. Distinguish internal use, subprocess invocation, bundling, modification, redistribution, and SaaS hosting—obligations differ.
4. **Never assume** an open-source engine's rules, templates, databases, or plugins share the engine's license (`[Documented]` Semgrep).
5. Do not bundle OEM-restricted tools without obtaining required permission.
6. Re-verify current official license texts before every release; obtain qualified legal counsel prior to commercial distribution.

## 3. Candidate Sentinel Core Licenses `[Open decision]`

- **MIT:** Short, permissive; lacks an express patent grant.
- **Apache 2.0:** Express patent grant and `NOTICE` file requirement; strong enterprise adoption.
- **Other OSI / Open-Core / DCO / CLA:** Evaluate transparently before accepting external contributions.

## 4. Research-Observed Third-Party License Matrix `[Documented]`

| Component | Research-Observed License | Internal Use | Proprietary Embedding / SaaS | Recommended Sentinel Pattern |
|---|---|---|---|---|
| **Nuclei engine** | MIT | Yes | Yes (preserve notice) | Safe to bundle or orchestrate |
| **OWASP ZAP** | Apache 2.0 | Yes | Yes (preserve notice/NOTICE) | Safe to bundle or orchestrate |
| **Trivy** | Apache 2.0 | Yes | Yes (preserve notice) | Optional subprocess / shared cache |
| **OpenCTI CE core** | Apache 2.0 | Yes | Yes (exclude Filigran EE!) | External GraphQL/STIX connector |
| **Semgrep engine** | LGPL-2.1 | Yes | Subprocess candidate; static linking triggers LGPL | Isolated CLI subprocess |
| **Semgrep registry rules (`p/...`)** | Semgrep Rules License v1.0 | Internal/personal | **RESTRICTED** (no commercial/SaaS resale) | **Do NOT bundle commercially**; use Sentinel/permissive rules |
| **Nmap** | NPSL (GPLv2-derived) | Yes | **RESTRICTED** (OEM license required) | User-installed **BYO external CLI** unless OEM bought |
| **Npcap (free)** | Proprietary freeware | Limited | **RESTRICTED** (OEM required) | **Do NOT bundle** |
| **Wazuh** | GPLv2 (mgr/agent) + Apache 2.0 | Yes | Copyleft if modifying/redistributing | External REST API integration only |
| **OpenVAS / GVM** | GPLv2+ / AGPLv3 | Yes | Network copyleft if modified/hosted | External `GMP` XML connector only |
| **MISP** | AGPLv3 | Yes | Strong network copyleft if modified/hosted | External REST / `PyMISP` connector only |
| **Security Onion 2.4** | ELv2 components | Internal | **RESTRICTED** (no SaaS/MSP resale) | **Do NOT embed or host as SaaS** |

*All entries are research observations from `LICENSING_AND_COMMERCIAL_CONSIDERATIONS.md` (2026-12-21), not legal advice. Subprocess invocation does not automatically eliminate all obligations—assess actual distribution and coupling.*

## 5. Commercial Boundary Candidates `[Open decision]`

Possible later paid capabilities: hosted infrastructure, team administration, enterprise SSO/identity, compliance packs, managed rule/update feeds, or support. Core local security functionality should remain genuinely useful without artificial crippling.

## 6. Release Compliance Gate

Before each release: (1) generate/review SBOM, (2) record dependency versions/sources/licenses/modifications, (3) preserve LICENSE/NOTICE files, (4) review rules/templates/DBs separately from engine binaries, (5) verify trademark usage, (6) confirm source-offer obligations if any, (7) obtain legal sign-off on exceptions, and (8) archive compliance evidence.

## 7. Open Licensing Decisions

`[Open decision]` Core license, DCO/CLA contributor policy, trademark ownership, commercial feature boundary, hosted-service terms, redistribution policy, and legal review schedule.
