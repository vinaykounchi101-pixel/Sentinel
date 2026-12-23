# 14 — Censys

**Research Date:** 2026-12-21  
**Batch:** 4 — Threat Intelligence and OSINT  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** Censys (Censys Search & Censys Attack Surface Management / ASM) `[Documented by the vendor]`
- **Official Website:** https://censys.com/
- **Search Portal:** https://search.censys.io/
- **Documentation:** https://docs.censys.com/
- **Product Category:** Internet Intelligence, Certificate Transparency & Attack Surface Management (ASM) `[Documented by the vendor]`
- **Vendor / Maintainer:** Censys, Inc. (originated from the ZMap Project at University of Michigan) `[Reported by an independent source]`.
- **Open-Source / Proprietary Status:** Proprietary Commercial SaaS (underlying scanners **ZMap**, **LZR**, and **ZGrab2** are open-source) `[Reported by an independent source]`.

---

## 2. Purpose
- **Main Purpose:** Map and monitor all internet-facing hosts, web properties, and X.509 certificates to power threat hunting, adversary infrastructure tracking, and enterprise attack surface management `[Documented by the vendor]`.
- **Problems It Solves:** Detects services running on non-standard ports (via `LZR`), tracks Certificate Transparency (CT) logs, and discovers shadow IT/cloud assets across subsidiaries `[Reported by an independent source]`.
- **Intended Audience:** Threat intelligence teams, SOCs, incident responders, and enterprise EASM programs `[Documented by the vendor]`.
- **Primary Specialization:** Deep X.509 certificate intelligence, non-standard port protocol identification (`LZR`), and enterprise ASM `[Reported by an independent source]`.

---

## 3. Features
### Core Features `[Documented by the vendor]` / `[Reported by an independent source]`
- **Censys Search:** Query Hosts, Web Properties, and X.509 Certificates using structured Censys Query Language (e.g., TLS cipher suites, SANs, PQC readiness, software fingerprints).
- **Censys ASM:** Automated external asset discovery linking AWS/Azure/GCP, domains, subsidiaries, and shadow IT.
- **LZR + ZGrab2 Protocol Discovery:** Identifies 35+ protocols even on non-IANA ports, followed by full Layer 7 handshakes.
- **Certificate Intelligence:** Raw JSON/PEM certificate retrieval and CT log monitoring.

### Important Limitations `[Reported by an independent source]` / `[Verified through hands-on testing]`
- **Strict Free-Tier Quotas & Throttling:** Free tier is capped (~250 calls/month, ~1 call/2.5s) with truncated/locked enterprise fields and HTTP 429 rate-limiting.
- **Bot/Automation WAF on Web Search:** `search.censys.io` returned `403 Forbidden` to headless Playwright Chromium `[Verified through hands-on testing]`.
- **Periodic Scan Windows:** Ephemeral/short-lived cloud assets can appear or disappear between scan cycles.

---

## 4. Interface Analysis
- **Dashboard Structure:** Web search portal (`search.censys.io`) and ASM console featuring structured query bar, Hosts/Certificates tabs, and risk/exposure dashboards `[Documented by the vendor]`.
- **Reporting & Exports:** JSON/PEM exports via REST API and ASM risk reports `[Reported by an independent source]`.

### Captured Screenshots
- `screenshots/censys/01_censys_homepage.png` — Official `censys.com` homepage.
- `screenshots/censys/02_censys_search.png` — Capture of `search.censys.io` returning `403 Forbidden` security filter block to headless browser.
- `screenshots/censys/03_censys_docs.png` — Official `docs.censys.com` documentation portal.

---

## 5. Technical Analysis
- **Architecture:** Open-source high-speed scanning pipeline (**ZMap** Layer 4 -> **LZR** protocol shim -> **ZGrab2** Layer 7 handshakes) + Certificate Transparency ingestion -> normalized into **Elasticsearch/OpenSearch** (real-time) and **Google BigQuery** (historical) `[Reported by an independent source]`.
- **APIs & Integrations:** REST API (Host, Certificates, Search), Splunk, Microsoft Sentinel, Palo Alto XSOAR connectors `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** Censys Free (~250 API calls/mo, limited endpoints/fields) `[Reported by an independent source]`.
- **Paid Editions:** Starter / Pro / Enterprise Search & Censys ASM (custom/tiered subscriptions) `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `censys.com`, `docs.censys.com`, and `search.censys.io`.
- **Expected vs. Actual Behaviour:** `censys.com` and `docs.censys.com` returned HTTP 200; `search.censys.io` blocked headless Chromium with HTTP 403 Forbidden (we did not attempt to bypass it).
- **Limitations:** Interactive `search.censys.io` query UI and REST API endpoints are `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **ZMap -> LZR -> ZGrab2 Pipeline:** Fast L4 sweep -> minimal-packet protocol identification on non-standard ports -> targeted L7 banner/TLS grab.
  - **Certificate-Driven Discovery:** Using X.509 SANs and CT logs to uncover shadow subdomains and related infrastructure.
- **Build vs. Integrate:**
  - **INTEGRATE:** Sentinel should integrate Censys Search API (BYOK) alongside Shodan for passive OSINT and certificate intelligence.
