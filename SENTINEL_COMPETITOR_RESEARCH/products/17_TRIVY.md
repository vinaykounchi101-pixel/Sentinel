# 17 — Trivy (Aqua Security)

**Research Date:** 2026-12-21  
**Batch:** 5 — Security Tool Integrations  
**Evidence Classification Key:**
- `[Verified through hands-on testing]` / `[Observed in an official demonstration]` / `[Documented by the vendor]` / `[Reported by an independent source]` / `[Not verified]`

---

## 1. Product Identification
- **Product Name:** Trivy `[Documented by the vendor]`
- **Official Website:** https://trivy.dev/
- **Documentation:** https://trivy.dev/docs/latest/
- **Repository:** https://github.com/aquasecurity/trivy
- **Product Category:** All-in-One Cloud-Native Vulnerability, IaC, Secret & SBOM Scanner `[Documented by the vendor]`
- **Vendor / Maintainer:** Aqua Security & open-source community `[Documented by the vendor]`
- **Open-Source / Proprietary Status:** 100% Open Source — **Apache License 2.0** (relicensed from AGPL) `[Reported by an independent source]`.

---

## 2. Purpose
- **Main Purpose:** Single-binary, stateless scanner for vulnerabilities (OS packages & app dependencies), IaC misconfigurations, hardcoded secrets, licenses, and SBOM generation across containers, filesystems, Git repos, and Kubernetes `[Documented by the vendor]`.
- **Problems It Solves:** Consolidates container CVE scanning, Terraform/Kubernetes IaC linting, secret detection, and CycloneDX/SPDX SBOM generation into one fast, zero-dependency CLI `[Reported by an independent source]`.
- **Intended Audience:** DevSecOps engineers, Kubernetes/cloud platform teams, developers, and CI/CD pipelines `[Documented by the vendor]`.
- **Primary Specialization:** Container image & SBOM scanning, IaC misconfiguration checks (Rego/OPA), and CI/CD SARIF reporting `[Reported by an independent source]`.

---

## 3. Features
### Core Features `[Documented by the vendor]` / `[Reported by an independent source]`
- **Targets:** Container images (Docker/OCI), filesystems, Git repositories, VM images, Kubernetes clusters (`trivy k8s`), and AWS.
- **Scanners:** Vulnerabilities (`vuln`), Misconfigurations/IaC (`misconfig` for Terraform, K8s, Dockerfile, CloudFormation, Helm via Rego), Secrets (`secret`), and Licenses (`license`).
- **SBOM Generation & Scanning:** Generates and scans **CycloneDX** and **SPDX** SBOMs.
- **Output Formats:** Table, JSON, **SARIF**, CycloneDX, SPDX, and Go templates.
- **Distributed Caching:** Local OCI-artifact DB cache (`trivy-db`, `trivy-java-db`, `trivy-checks`) with optional Redis backend cache.

### Important Limitations `[Reported by an independent source]`
- **Point-in-Time / Stateless Only:** No native historical dashboard, trend tracking, or runtime threat detection (requires an upstream platform like Aqua CNAPP or Sentinel).
- **Static Dependency False Positives:** Cannot always determine runtime reachability inside compiled binaries or nested dependency trees.
- **Air-Gap DB Bootstrap:** Needs pre-cached/mirrored OCI vulnerability DBs in firewalled CI environments.

---

## 4. Interface Analysis
- **CLI & Ecosystem:** Clean subcommand CLI (`trivy image`, `trivy fs`, `trivy repo`, `trivy config`, `trivy k8s`) plus Kubernetes **Trivy Operator** (stores scan reports as Kubernetes CRDs) `[Documented by the vendor]`.
- **Reporting:** Native **SARIF** (`--format sarif`) for GitHub Advanced Security / GitLab / IDE integration, plus JSON and HTML templates `[Reported by an independent source]`.

### Captured Screenshots
- `screenshots/trivy/01_trivy_homepage.png` — Official `trivy.dev` homepage.
- `screenshots/trivy/02_trivy_docs.png` — Official Trivy documentation overview (`trivy.dev/docs/latest/`).
- `screenshots/trivy/03_trivy_github.png` — Official `aquasecurity/trivy` GitHub repository.

---

## 5. Technical Analysis
- **Architecture:** Single static **Go** binary separating *Targets* from *Scanners*, backed by locally cached OCI-distributed databases (`trivy-db`, `trivy-java-db`, `trivy-checks`) `[Reported by an independent source]`.
- **APIs & Integrations:** Client-server mode (`trivy server` / `trivy client`), Kubernetes Operator CRDs, Harbor registry integration, GitHub Actions, and JSON/SARIF output `[Documented by the vendor]` / `[Reported by an independent source]`.

---

## 6. Commercial Analysis
- **Free Edition:** 100% free and open-source under **Apache 2.0** (permissive for commercial embedding) `[Reported by an independent source]`.
- **Paid Edition:** None for Trivy itself (Aqua Security sells commercial **Aqua Platform / CNAPP** for enterprise runtime/dashboarding).

---

## 7. Testing Results
- **What Was Tested:** Browser inspection of `trivy.dev`, `trivy.dev/docs/latest/`, and `github.com/aquasecurity/trivy`.
- **Limitations:** Local `trivy` binary was not installed; live container/IaC scanning is `[Not verified]`.

---

## 8. Sentinel Relevance
- **Worth Learning From:**
  - **Target × Scanner Matrix Architecture:** Clean separation of *what* is scanned (image/repo/fs/k8s) from *which checks* run (vuln/misconfig/secret/license).
  - **OCI-Distributed Vulnerability DBs + Apache 2.0:** Frictionless, zero-DB-server architecture with permissive licensing.
- **Build vs. Integrate:**
  - **INTEGRATE:** Sentinel should integrate **Trivy** natively (Apache 2.0, JSON/SARIF output) for container, SBOM, IaC, and secret scanning.
