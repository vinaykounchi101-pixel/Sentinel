# 05 — UI/UX ANALYSIS

**Research Date:** 2026-12-21  

---

## 1. Dashboard & Information Architecture Patterns
Across the 17 products, four distinct UI paradigms emerge:
1. **Search-First / Faceted Exploration (`Shodan`, `Wazuh CTI`, `ProjectDiscovery Cloud`):**
   - Places a prominent search/scan bar at the top (`"What do you want to scan?"` in `screenshots/nuclei/02_projectdiscovery_cloud.png`; faceted left sidebar in `screenshots/shodan/02_shodan_public_search.png`; CVSS/OS pills in `screenshots/wazuh/05_wazuh_cti_explorer.png`).
   - **UX Verdict:** Lowest time-to-value for new users; immediately answers "what can I do here?"
2. **Analyst Pivot Workspace (`Security Onion SOC`, `OpenCTI`):**
   - Organizes navigation around the investigation lifecycle (`Alerts -> Hunt -> Cases -> PCAP -> CyberChef` in `screenshots/security-onion/04_security_onion_soc_ui.png`).
   - **UX Verdict:** Best for SOC/IR depth, avoiding tab-switching across separate tools.
3. **Interactive Split-Pane Workbench (`Burp Suite`, `Semgrep Playground`):**
   - Side-by-side rule/request editor and live target/response output (`screenshots/semgrep/04_semgrep_playground_run.png`, `screenshots/burp-suite/03_burp_pro_features.png`).
   - **UX Verdict:** Essential for hands-on security engineers writing rules or replaying HTTP requests.
4. **Legacy Multi-Module Enterprise Consoles (`OpenVAS GSA`, `Qualys`, `MISP`, `OWASP ZAP Swing`):**
   - Dense nested menus, inconsistent visual styling across acquired/older modules, or desktop-only Java Swing constraints.
   - **UX Verdict:** High cognitive load and steep onboarding curve.

---

## 2. Configuration, Result Visualization & Reporting UX
- **Configuration:** **OWASP ZAP's YAML Automation Framework** and **Zenmap's Profile Editor** (`screenshots/nmap/03_zenmap_gui.png`) succeed by mapping simple presets to transparent, version-controllable configs. Conversely, **OpenVAS** requires multi-step object creation (Target + Port List + Credentials + Schedule + Task) before a single scan can run.
- **Result Visualization:** **Invicti** leads in signal-to-noise by visually separating *Confirmed (Proof-Based)* findings from *Potential* ones; **OpenVAS** uses *Quality of Detection (QoD)*; **Semgrep Playground** highlights exact source lines in `0.6s`.
- **Reporting:** Modern dev-centric tools (**Trivy**, **Semgrep**, **Nuclei**, **ZAP**) standardize on **SARIF** and **JSONL** for CI/CD, while compliance/pentest tools (**Burp**, **Nessus**, **Wazuh**) focus on **PDF/HTML** executive summaries.

---

## 3. Common Usability Problems Sentinel Should Avoid
1. **Wizard Fatigue:** Requiring 5+ prerequisite objects before running a quick scan.
2. **Raw CVSS Walls:** Presenting thousands of unsorted "Medium/High" alerts without exploitability or proof context.
3. **Desktop-Only Silos:** Locking manual HTTP testing into single-user desktop apps (like Burp Pro) instead of collaborative web-native workspaces.
4. **Fragmented Sub-Portals:** Bolting acquired modules together with mismatched UIs and query languages.
