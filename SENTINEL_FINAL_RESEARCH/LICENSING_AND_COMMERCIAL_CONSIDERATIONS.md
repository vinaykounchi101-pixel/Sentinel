# LICENSING & COMMERCIAL CONSIDERATIONS

**Date:** 2026-12-21  
*Research summary only — not legal advice. Obtain formal legal counsel before commercializing or redistributing Sentinel.*

| Tool / Component | Verified License | Commercial Internal Use | Proprietary Embedding / SaaS Resale | Recommended Sentinel Integration Pattern |
|---|---|---|---|---|
| **Nuclei Engine** | **MIT** | Yes | Yes (preserve notice) | Safe to bundle or orchestrate (`HYBRID`). |
| **OWASP ZAP** | **Apache 2.0** | Yes | Yes (preserve notice/NOTICE) | Safe to bundle or orchestrate (`HYBRID`). |
| **Trivy** | **Apache 2.0** | Yes | Yes (preserve notice) | Safe to bundle or orchestrate (`INTEGRATE`). |
| **OpenCTI (CE Core)** | **Apache 2.0** | Yes | Yes (exclude Filigran EE files!) | External API/GraphQL connector (`INTEGRATE`). |
| **Semgrep Engine** | **LGPL-2.1** | Yes | Dynamic/subprocess OK; static linking triggers LGPL | Invoke as isolated CLI subprocess (`INTEGRATE`). |
| **Semgrep Registry Rules (`p/...`)** | **Semgrep Rules License v1.0** | Internal business/personal OK | **RESTRICTED** (no 3rd-party commercial/SaaS resale) | **Do NOT bundle commercially**; author Sentinel's own/permissive rules. |
| **Nmap** | **NPSL** (GPLv2-derived) | Yes | **RESTRICTED** — requires **Nmap OEM License** | Keep as user-installed BYO external CLI unless buying OEM license. |
| **Npcap (Free)** | Proprietary Freeware | Up to 5 systems (unlimited w/ Nmap/Wireshark) | **RESTRICTED** — requires **Npcap OEM** | Do NOT bundle. |
| **Wazuh** | **GPLv2** (Manager/Agent) + **Apache 2.0** (Indexer/UI) | Yes | Copyleft if modifying/redistributing Manager/Agent | External REST API integration only. |
| **OpenVAS / GVM** | **GPLv2+ / AGPLv3** | Yes | Network copyleft if modified/hosted (AGPLv3) | External `GMP` XML connector only. |
| **MISP** | **AGPLv3** | Yes | Strong network copyleft if modified/hosted | External REST / `PyMISP` connector only. |
| **Security Onion 2.4** | **ELv2** (core/Elastic) | Yes (internal) | **RESTRICTED** (no commercial SaaS/MSP hosting) | Do NOT embed or host as SaaS. |

*Note: Official vendor license files were prioritized; secondary discrepancies (e.g., an erroneous blog claiming OpenCTI CE is AGPLv3) were corrected directly against official GitHub licensing.*
