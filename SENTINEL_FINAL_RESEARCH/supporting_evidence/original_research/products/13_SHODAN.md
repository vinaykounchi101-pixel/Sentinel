# 13 — Shodan

**Research Date:** 2026-12-21  
**Batch:** 4 — Threat Intelligence and OSINT  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** Shodan `[Documented by the vendor]`
- **Official Website:** https://www.shodan.io/
- **Developer / API Docs:** https://developer.shodan.io/api
- **Product Category:** Internet-Wide Asset & Exposure Search Engine (OSINT / Attack Surface Intelligence) `[Documented by the vendor]`
- **Vendor / Maintainer:** Shodan (founded by John Matherly) `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** Proprietary Commercial SaaS (with free unauthenticated/basic web search and open-source CLI/Python wrappers) `[Documented by the vendor]` / `[Reported by an independent source]`.

---

## 2. Purpose
- **Main Purpose:** Continuously crawl the public IPv4/IPv6 internet to index exposed services, banners, open ports, SSL certificates, IoT/ICS devices, and known vulnerabilities `[Documented by the vendor]`.
- **Problems It Solves:** Gives defenders and researchers instant visibility into what is publicly exposed on an IP, ASN, domain, or organization without running noisy active scans themselves `[Documented by the vendor]`.
- **Intended Audience:** Security researchers, pentesters, threat intel analysts, SOC teams, and EASM programs `[Documented by the vendor]`.
- **Primary Specialization:** Internet-wide service banner indexing, exposed IoT/ICS discovery, and continuous IP monitoring (`Shodan Monitor`) `[Documented by the vendor]`.

---

## 3. Features
### Core Features `[Verified through hands-on testing]` / `[Documented by the vendor]`
- **Faceted Banner Search:** Filter across millions of hosts by `country`, `port`, `org`, `product`, `os`, `asn`, `http.title`, `ssl.cert`, and (on paid tiers) `vuln` (CVE).
- **Host & DNS Lookups:** `/shodan/host/{ip}` and `/dns/domain/{domain}` endpoints.
- **View Report / Browse Images / View on Map:** Built-in visual facets (Top Countries choropleth map, Top Ports, Top Organizations, screenshot/webcam image browser).
- **On-Demand Scanning & Shodan Monitor:** Trigger fresh crawls on specific IPs or monitor IP ranges for new port/service exposures.
- **Streaming API:** Real-time firehose of newly crawled banners (Corporate/Enterprise tiers).

### Important Limitations `[Reported by an independent source]`
- **Credit-Metered Usage & Filter Paywalls:** Query credits (1 credit per 100 results / filtered page) and scan credits meter usage; key filters like `vuln:` require Small Business ($359/mo) and `tag:` requires Corporate ($1,099/mo).
- **Periodic Crawl Latency:** Data reflects the last crawler sweep rather than guaranteed instantaneous state unless on-demand scan credits are spent.
- **No Deep Application Logic Testing:** Indexes service banners and HTTP headers, not authenticated web app vulnerabilities.

---

## 4. Interface Analysis
- **Dashboard Structure:** Clean, high-density search interface (`shodan.io/search?query=...`) with top search bar, left-hand aggregation sidebar (`Total Results`, `Top Countries` map, `Top Ports`, `Top Organizations`), and main result cards showing IP, hostname, org, geolocation, timestamp, and raw service banner `[Verified through hands-on testing]`.
- **Navigation:** Top bar (`Shodan`, `Maps`, `Images`, `Monitor`, `Developer`) + result view tabs (`View Report`, `Browse Images`, `View on Map`, `Advanced Search`) `[Verified through hands-on testing]`.
- **Reporting:** Built-in `View Report` summary generator and JSON/CSV/XML exports (for logged-in/credit-holding accounts) `[Documented by the vendor]`.

### Captured Screenshots
- `screenshots/shodan/01_shodan_homepage.png` — Official Shodan homepage.
- `screenshots/shodan/02_shodan_public_search.png` — Live hands-on capture of `shodan.io/search?query=apache` (13,424,407 results, country/port/org facets, raw HTTP banners).
- `screenshots/shodan/03_shodan_api_docs.png` — Shodan Developer REST API documentation.

---

## 5. Technical Analysis
- **Architecture:** Globally distributed network crawlers feeding an indexed search backend, exposed via **REST API** (`api.shodan.io`), **Streaming API** (`stream.shodan.io`), and official **Python/CLI** (`shodan`) `[Documented by the vendor]` / `[Reported by an independent source]`.
- **API Credit Model:** Direct IP lookups (`/shodan/host/{ip}`) consume 0 query credits; filtered searches/pagination consume 1 query credit per 100 results `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free / Basic:** $0 (very limited search pages, minimal API) `[Reported by an independent source]`.
- **Membership (One-Time):** **$49 one-time** (100 query credits/mo, 100 scan credits/mo, ~16 monitored IPs) `[Reported by an independent source]`.
- **Freelancer:** **$69/month** (10,000 query credits/mo, 5,120 scan IPs/mo) `[Reported by an independent source]`.
- **Small Business ($359/mo) / Corporate ($1,099/mo) / Enterprise (Custom):** Unlocks `vuln` filter, `tag` filter, bulk data, and Streaming API `[Reported by an independent source]`.

---

## 7. Testing Results
- **What Was Tested:** Live unauthenticated web search on `https://www.shodan.io/search?query=apache` and inspection of `developer.shodan.io/api`.
- **Expected vs. Actual Behaviour:** Returned 13,424,407 results with live timestamps (`2026-12-21`), country/port/org breakdowns, and raw HTTP response headers `[Verified through hands-on testing]`.
- **Limitations:** Authenticated API key queries, `View Report` export, and `Shodan Monitor` alerts were not tested `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **Faceted Left-Sidebar + Raw Banner Cards:** Instantly showing `Top Ports`, `Top Countries`, and `Top Orgs` alongside raw protocol banners makes attack-surface triage effortless.
- **Build vs. Integrate:**
  - **INTEGRATE:** Sentinel should integrate Shodan's REST API (BYOK — Bring Your Own Key) for passive OSINT, IP enrichment, and external attack-surface discovery.
