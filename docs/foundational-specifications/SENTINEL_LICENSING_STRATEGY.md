# Sentinel — Licensing Strategy

**Version:** 0.1-draft | **Status:** Strategic proposal; not legal advice

## 1. Strategic direction

The agreed direction is an open-source core with the possibility of optional commercial capabilities later. The exact Sentinel license and commercial boundary have not been selected.

The licensing model must be chosen before redistribution, bundling, hosted commercialization or accepting third-party contributions under incompatible terms.

## 2. Principles

1. Prefer free/open-source dependencies with licenses compatible with the intended distribution model.
2. Maintain a complete software bill of materials (SBOM) and third-party notices.
3. Distinguish internal use, subprocess invocation, bundling, modification, redistribution and SaaS hosting; these can have different obligations.
4. Do not assume that an open-source engine's rules, templates, databases or plugins share its license.
5. Do not bundle tools requiring OEM or commercial redistribution permission without obtaining it.
6. Recheck current official license texts and terms before each release.
7. Obtain qualified legal review before commercial distribution.

## 3. Candidate Sentinel core license

**Open decision:** MIT, Apache 2.0 or another OSI-approved license.

Considerations:
- MIT is short and permissive but lacks an express patent grant comparable to Apache 2.0.
- Apache 2.0 includes express patent provisions and NOTICE requirements.
- The project may prefer a contributor agreement or Developer Certificate of Origin process.
- A future commercial offering can coexist with an open-source core, but the exact feature boundary and trademark policy must be transparent.

No final choice is made in this draft.

## 4. Research-observed integration license considerations

| Component | Research-observed license | Main consideration |
|---|---|---|
| Nuclei engine | MIT | Preserve copyright/license notices |
| OWASP ZAP | Apache 2.0 | Preserve license and NOTICE obligations |
| Trivy | Apache 2.0 | Preserve notices |
| Semgrep engine | LGPL-2.1 | Subprocess integration is a candidate; review distribution obligations |
| Semgrep registry rules | Semgrep Rules License v1.0 | Certain rules have commercial/SaaS restrictions; do not bundle without review |
| Nmap | NPSL | OEM license may be required for proprietary embedding/redistribution |
| Npcap | Proprietary freeware / OEM terms | Do not bundle without confirming permitted use |
| OpenCTI CE core | Apache 2.0 | Exclude separately licensed enterprise components |
| MISP | AGPLv3 | Network-use and modification obligations require review |
| OpenVAS/GVM | GPLv2+ / AGPLv3 components | Review each component and network-use obligations |
| Wazuh | GPLv2 manager/agent plus Apache 2.0 components | Component-by-component compliance |
| Security Onion 2.4 | ELv2 components | Restrictions on hosted resale and managed services |

These are research findings, not a substitute for current legal verification. Tool versions, subcomponents, rules, templates, signatures and data feeds may have separate terms.

## 5. Integration patterns

Preferred patterns, subject to legal review:
- Invoke tools as separately installed subprocesses where bundling is not necessary.
- Keep Nmap BYO/user-installed initially.
- Use Semgrep engine with Sentinel-authored or explicitly permissive rules.
- Avoid embedding restricted Semgrep registry packs in a commercial service without permission.
- Connect to MISP/OpenCTI/Wazuh/OpenVAS externally rather than copying their code into Sentinel.
- Preserve notices, attribution and source availability obligations where applicable.

Subprocess use does not automatically eliminate all license obligations; assess the actual distribution and coupling model.

## 6. Commercial boundary candidates

Possible later paid capabilities could include hosted infrastructure, team administration, enterprise identity, compliance/reporting packs, managed updates or support. These are options only, not product commitments. Core security functionality should not be artificially crippled to force payment.

## 7. Required compliance process

Before each release:
- Generate and review SBOM.
- Record dependency version, source, license and modification status.
- Track license files and notices.
- Review scanner rules/templates and downloaded databases separately.
- Check trademark and logo usage.
- Review source distribution and offer obligations.
- Record approval for any exception.
- Archive the compliance evidence with the release.

## 8. Open decisions

Sentinel core license, contributor policy, trademark ownership, commercial feature policy, hosted-service terms, redistribution policy and legal review process remain open.
