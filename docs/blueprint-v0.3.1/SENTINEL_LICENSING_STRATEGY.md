# Sentinel — Licensing Strategy

**Version:** 0.3.1-proposal  
**Status:** Strategic proposal for project-owner review; **NOT legal advice**  
**Related:** `SENTINEL_INTEGRATION_SPECIFICATION.md`, `ADR-0010`, `LICENSING_AND_COMMERCIAL_CONSIDERATIONS.md`

---

## 1. Strategic Direction

`[Recommended]` Agreed direction is an **open-source core** with optional commercial capabilities considered later. Exact Sentinel license, contributor policy, commercial boundary, and distribution model remain **`[Open decision]`**.

**No unconditional licensing guarantees are made in this document.** Every third-party obligation depends on the specific usage scenario:
1. **Internal use** (running unmodified locally inside one organization).
2. **Modification** (changing upstream source code, rules, or templates).
3. **Bundling / redistribution** (shipping binaries, containers, installers, or rule packs to third parties).
4. **Subprocess invocation** (invoking a separately installed CLI binary — *does not automatically eliminate every license or distribution obligation; assess coupling and packaging*).
5. **Hosted-service / SaaS arrangements** (offering remote access to third parties over a network — triggers network-copyleft or source-available restrictions such as AGPLv3, ELv2, or Semgrep Rules License v1.0).

## 2. Core Compliance Principles

- Prefer dependencies compatible with the selected core license and intended distribution model.
- Maintain a complete SBOM and third-party notices (`LICENSE` / `NOTICE`) per release.
- **Never assume** an engine's rules, templates, add-ons, signatures, or vulnerability databases share the engine's license.
- Obtain qualified legal counsel verification against current official license texts before public redistribution, bundling, or commercial/hosted launch.

## 3. Candidate Sentinel Core Licenses `[Open decision]`

- **MIT:** Concise, permissive; lacks an express patent grant.
- **Apache 2.0:** Express patent grant and `NOTICE` requirement; strong enterprise adoption.
- **Other OSI / Open-Core / DCO / CLA:** Decide before accepting external contributions.

## 4. Qualified Third-Party License Matrix `[Documented — Not Legal Advice]`

| Component | Observed License | Internal Use | Modification / Redistribution / Bundling | Subprocess Invocation | Hosted Service / SaaS | Recommended Pattern (Subject to Legal Review) |
|---|---|---|---|---|---|---|
| **Nuclei engine** | MIT | Permitted (retain notice) | Permitted if copyright/license notice preserved | Generally low friction if unmodified & notices retained | Permitted for MIT engine; **verify template/feed licenses separately** | Subprocess or optional bundle (`Inc. A`) after template-license check |
| **OWASP ZAP** | Apache 2.0 | Permitted | Permitted if license, `NOTICE`, and change notices preserved | Generally low friction if unmodified | Permitted for Apache 2.0 core; **verify add-on licenses separately** | Subprocess or optional bundle (`Inc. A`) with full notice review |
| **Trivy** | Apache 2.0 | Permitted | Permitted if license/NOTICE preserved | Generally low friction | Permitted for Apache 2.0 engine; **verify DB/check-feed terms separately** | Optional/on-demand subprocess (`Inc. B`); user cache off `C:` |
| **Semgrep engine** | LGPL-2.1 | Permitted | Modifying/statically linking triggers LGPL source/relinking obligations | Candidate pattern; **confirm coupling & installer distribution with legal** | Review modified-engine & distribution obligations | Isolated CLI subprocess (`Inc. B`) — avoid static linking |
| **Semgrep registry rules (`p/...`)** | Semgrep Rules License v1.0 | Check current internal-use terms | **RESTRICTED** — verify before redistribution | **Do NOT auto-bundle restricted packs** | **RESTRICTED** (bars 3rd-party commercial/SaaS resale) | **Sentinel-owned or explicitly permissive rules only** |
| **Nmap** | NPSL (GPLv2-derived) | Permitted | **RESTRICTED** for proprietary embedding/bundling (**Nmap OEM License** typically required) | User-installed BYO CLI reduces bundling risk; **legal review still recommended** | Review redistribution/managed-service terms before hosting | Keep user-installed BYO (`Stage 6`); do NOT bundle without OEM |
| **Npcap (free)** | Proprietary freeware | Limited (check current terms) | **RESTRICTED** — **Npcap OEM** required for bundling | Not required for `-sT -sV` | **Do NOT bundle** | Do NOT bundle |
| **OpenCTI CE core** | Apache 2.0 | Permitted | Preserve notices; **strictly exclude Filigran EE files** | External API preferred | Permitted for CE core only; verify EE separation | External GraphQL/STIX connector (`Stage 6+`) |
| **Wazuh** | GPLv2 (mgr/agent) + Apache 2.0 | Permitted | Copyleft applies if modifying/redistributing GPLv2 components | External REST API preferred | Review GPLv2 distribution vs. SaaS boundaries | External REST ingestion (`Stage 6+`) |
| **OpenVAS / GVM** | GPLv2+ / AGPLv3 | Permitted | Copyleft/network-copyleft per component | External `GMP` XML connector preferred | **AGPLv3** source-offer risk if modified/hosted | External `GMP` connector (`Stage 6+`) |
| **MISP** | AGPLv3 | Permitted | Strong copyleft | External REST/`PyMISP` connector preferred | **AGPLv3** network-copyleft if modified/hosted | External connector (`Stage 6+`) |
| **Security Onion 2.4** | ELv2 components | Internal use | Restricted redistribution | External alert ingestion only | **RESTRICTED** (bars commercial SaaS/MSP resale) | **Do NOT embed or host as SaaS** |

## 5. Commercial Boundary Candidates `[Open decision]`

Possible later paid capabilities: hosted infra, team admin, enterprise SSO, compliance packs, managed rules/updates, or support—without artificially crippling core local security features.

## 6. Release Compliance Gate

Prior to each public release, redistribution, or hosted deployment: generate/review SBOM, confirm dependency versions/sources/licenses/modifications, preserve `LICENSE`/`NOTICE`, audit rules/templates/DBs separately from engine binaries, verify trademark usage, confirm any source-offer obligations, obtain legal counsel sign-off on exceptions, and archive compliance evidence.
