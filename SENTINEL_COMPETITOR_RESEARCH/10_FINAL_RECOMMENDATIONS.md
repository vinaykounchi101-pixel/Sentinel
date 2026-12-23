# 10 — FINAL RECOMMENDATIONS

**Research Date:** 2026-12-21  

---

## 1. Most Important Competitors to Watch
- **Commercial Benchmarks:** **Invicti** (Proof-Based Scanning + ASPM), **Qualys VMDR** (TruRisk + QQL), **Rapid7 Command Platform** (inside-out Exposure Management), **Burp Suite** (manual web testing gold standard).
- **Open-Source / Hybrid Benchmarks:** **Nuclei / ProjectDiscovery Cloud** (composable YAML + clean scan-launcher UX), **Security Onion** (gold-standard SOC pivot UX), **Wazuh** (zero-cap XDR/SIEM), **Trivy** & **Semgrep** (dev-first SARIF/AST/container engines), **OpenCTI** (STIX 2.1 knowledge graph).

## 2. Top Features Worth Learning From
1. **Proof-Based Verification** (Invicti) & **Quality of Detection** (OpenVAS) to separate confirmed exploits from noise.
2. **TruRisk Composite Scoring** & **QQL Query Bar** (Qualys).
3. **Alert -> Hunt -> Case -> Artifact Pivot** (Security Onion).
4. **Search-First Scan Launcher** (ProjectDiscovery Cloud) & **Live Rule Playground** (Semgrep).
5. **Decoupled Artifact-Based Rule/DB Updates** (Nuclei YAML, Trivy OCI DB).

## 3. Initial Capability Recommendations (Phase 1 — Web Security Assessment)
1. **Target & Asset Intake:** Accept URL/domain, run passive OSINT enrichment (optional Shodan/Censys BYOK) + port/HTTP probing.
2. **Orchestrated Web Scanning:** Run **Nuclei** (MIT) + **OWASP ZAP** (Apache 2.0) in isolated, rate-limited workers, normalizing all outputs into a single Sentinel Finding Schema (with SARIF export).
3. **Web-Native HTTP Workbench:** Request/response history, manual replay (Repeater-style), and OAST callback receiver.
4. **AI-Assisted Triage & Proof Badges:** Deduplicate findings, assign *Verified vs. Heuristic* confidence + composite risk score, and generate actionable developer remediation.

## 4. Long-Term Capability Recommendations (Phase 2+)
- **Code & Cloud:** Integrate **Trivy** (containers/IaC/SBOM) and **Semgrep** (SAST) via SARIF ingestion.
- **Network & Threat Intel:** Integrate **Nmap** (`-oX`), **OpenCTI**/**MISP** (IOCs), and **Wazuh**/**Security Onion** (defensive telemetry ingestion).

## 5. Technical Risks & Remaining Questions for the Project Owner
- **Licensing Risk:** If Sentinel ever offers a closed-source commercial edition, **Nmap (NPSL)** requires an OEM license, **MISP (AGPLv3)** / **OpenVAS (GPLv2+)** have copyleft boundaries, and **Security Onion (ELv2)** forbids commercial SaaS hosting. Keeping scanners as loosely coupled external/BYO worker integrations mitigates license contamination.
- **Open Questions for Owner:**
  1. Will Sentinel's core be **Apache 2.0 / MIT** or **AGPL / BSL**?
  2. Should Phase 1 prioritize **automated DAST + AI triage** (PDCP/Invicti-like) or **interactive manual pentesting** (Burp-like) first?
  3. Will Sentinel run primarily as a **local Docker Compose stack** for individual researchers or a **multi-tenant SaaS**?
