# Windows Worker-Isolation Feasibility Harness (`ISO-01..ISO-08`)

**Status:** Stage 1 placeholder / boundary documentation. **NO real scanner binaries are executed in Stage 1.**

Per `docs/blueprint-v0.3.1/SENTINEL_SECURITY_SPECIFICATION.md` §4.2 and `ADR-0004`:
- Windows Job Objects (`backend/src/sentinel/workers/job_objects.py`) provide **resource and lifecycle containment only** — **NOT** filesystem, DPAPI, Credential Manager, or secret-store isolation.
- Before Stage 3+ enables real `Nuclei`, `OWASP ZAP`, `Semgrep`, or `Trivy` execution, execute the `ISO-01..ISO-08` feasibility matrix using synthetic canary files/tokens and record OS error codes, hashes, and per-tool compatibility results here.
- If Restricted Tokens or AppContainer cannot adequately isolate workers while preserving tool compatibility, document the residual risk and require an explicit project-owner decision before enabling real scanners.
