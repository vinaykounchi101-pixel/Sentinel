# COMMERCIAL COMPETITOR RESEARCH (PHASE 5)

**Date:** 2026-12-21  
*Zero subscriptions purchased, zero paid trials activated, zero auth bypasses. Pricing shown only where publicly documented or flagged as secondary-reported; otherwise marked quote-based.*

## 1. Web Application Security
- **Burp Suite Professional (PortSwigger):** **$499/user/year** (publicly published). Industry-standard desktop Java intercepting proxy, Repeater, unthrottled Intruder, automated Scanner, Collaborator OAST, Montoya Java/Kotlin API, Burp AI credits. *Gap:* Single-user desktop app; multi-user CI/CD requires quote-based Burp Suite DAST.
- **Invicti (formerly Netsparker):** Quote-based (~$7k–$100k+/yr reported by secondary sources, per-FQDN). Core differentiator: **Proof-Based Scanning** (non-destructive exploit validation to eliminate false positives), **Invicti Shark (IAST)**, Agentic Pentesting, ASPM. *Gap:* Expensive for microservice/ephemeral subdomain estates; long deep-scan durations.

## 2. Vulnerability Management & Exposure
- **Rapid7 Command Platform (InsightVM / InsightIDR / InsightAppSec / Surface Command):** Commercial SaaS + local engines/Insight Agent. Connects internal CVEs with external reachability and Adversary-Aware AI. Pricing: quote-based (annual minimums apply; InsightVM reported ~$1.62/asset/mo). *Gap:* High entry minimums; rigid custom SIEM query syntax vs Splunk.
- **Tenable Nessus Professional / Expert:** Publicly published list prices — **Nessus Pro `$4,790/yr`** (2-yr `$9,331`, 3-yr `$13,638`), **Nessus Expert `$6,790/yr`** (adds WAS + EASM), Advanced Support `+$400/yr`. Essentials free tier (non-commercial IP-limited). *Gap:* Standalone instances don't aggregate centrally; closed NASL ecosystem.
- **Qualys VMDR (with TruRisk):** Multi-tenant cloud platform + Cloud Agent + Scanner Appliances + QQL query language + **TruRisk** contextual risk scoring (CVSS + KEV + active exploit + asset criticality). Pricing: per-asset / Qualys Units (quote-based). *Gap:* Add-on module silos (WAS, Patch, FIM, EDR cost extra); API rate/concurrency limits.

## 3. Code Security & OSINT
- **Commercial Semgrep (Team / Enterprise):** Free tier up to 10 monthly contributors on hosted platform (60 AI credits/mo); **Team ~$30–$40/contributor/month** (90-day rolling contributor count) unlocks Pro rules, cross-file taint, Reachable SCA, Secrets, AI triage/autofix; Enterprise custom-quoted. *Gap:* Headcount-based pricing grows fast for large dev orgs.
- **Shodan & Censys (OSINT / ASM):** Shodan offers basic free search, `$49` one-time membership, and credit-metered paid tiers (`vuln:`/`tag:` gated higher); Censys offers free tier (`~250 calls/mo`) and paid Search/ASM tiers with deep X.509 certificate transparency and `LZR` non-standard-port detection.

## 4. Commercial SIEM Benchmarks (Added in Phase 5)
- **Microsoft Sentinel:** Azure-native Log Analytics + low-cost **Data Lake Tier** (~`$4.30/GB` PAYG analytics, lower commitment tiers ~$2.05–$3.23/GB; M365 E5 ingestion offsets). Strong cloud integration; complex cost forecasting.
- **Splunk Enterprise Security (ES):** Hybrid/Cloud platform with ingest (`GB/day`), workload (`SVC`/`vCPU`), and entity/activity licensing + ES add-on. Best-in-class SPL query flexibility; high TCO.
- **CrowdStrike Falcon Next-Gen SIEM:** Built on index-free **LogScale** streaming engine; **native Falcon EDR/Cloud/Identity telemetry is free from extra SIEM ingest charges**, billing third-party data by GB/day + retention (via **Falcon Flex** multi-product commitments).

## 5. Cross-Market Gaps Sentinel Can Target
1. **Affordable Unified Workflow** for individuals, researchers, and SMBs priced out of $15k–$100k+/yr enterprise suites.
2. **Proof-verified, low-noise findings** without Invicti's per-FQDN cost.
3. **Web-native collaborative workbench** bridging Burp's manual UX and ZAP/Nuclei automation.
