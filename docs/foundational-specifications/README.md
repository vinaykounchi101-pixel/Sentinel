# Sentinel Foundational Documentation

**Version:** 0.1-draft  
**Status:** For project-owner review; not implementation authorization

This package contains the foundational specification suite for Sentinel, prepared from the VK101 project discussions and the uploaded `SENTINEL_FINAL_RESEARCH.zip` research package.

## Documents

1. `SENTINEL_PRD.md` — product vision, goals, scope and boundaries.
2. `SENTINEL_SRS.md` — functional and non-functional software requirements.
3. `SENTINEL_ARCHITECTURE.md` — proposed technical architecture.
4. `SENTINEL_SECURITY_SPECIFICATION.md` — threat model and mandatory security controls.
5. `SENTINEL_DATA_ARCHITECTURE.md` — conceptual data model and lifecycle.
6. `SENTINEL_INTEGRATION_SPECIFICATION.md` — scanner adapter and plugin contracts.
7. `SENTINEL_DEPLOYMENT_ARCHITECTURE.md` — local, self-hosted and cloud deployment profiles.
8. `SENTINEL_LICENSING_STRATEGY.md` — licensing direction and third-party considerations.
9. `SENTINEL_DEVELOPMENT_ROADMAP.md` — staged delivery proposal and gates.

## How to read this package

- PRD defines the product intent.
- SRS translates intent into testable requirements.
- The remaining specifications define the proposed design constraints and delivery approach.
- Decisions not yet made are marked Open, TBD or Proposed.
- Research observations are distinguished from product decisions.
- This package does not authorize Antigravity or any other agent to implement Sentinel.

## Research provenance and important caveats

The final research package documented local testing of Nuclei v3.11.1, OWASP ZAP v2.17.1, Trivy v0.77.0, Semgrep 1.190.0 CE and portable Nmap 7.92. Tests were conducted against a benign localhost lab and a benign local repository. Other products were researched, previewed, blocked or deferred as documented in that package.

Nmap version note: portable 7.92 was the version actually tested. A newer official version, 7.993, was identified during subsequent review. The tested 7.92 evidence remains valid, but it is not represented as the latest release. No upgrade or Npcap installation is authorized by this documentation.

The research identified important implementation hazards, including Nuclei cookie leakage in `extracted-results`, ZAP Windows output encoding variation, and Trivy's approximately 1.93 GB cache footprint. These are carried into the specifications.

## Review workflow

1. Review the PRD and SRS first.
2. Resolve product-level open decisions.
3. Review the technical specifications for consistency.
4. Approve a baseline version.
5. Only after explicit approval, prepare implementation instructions and a requirements traceability plan.

No Sentinel implementation has been started as part of preparing this documentation.
