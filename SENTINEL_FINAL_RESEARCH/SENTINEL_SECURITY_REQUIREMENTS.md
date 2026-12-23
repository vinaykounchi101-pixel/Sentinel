# SENTINEL SECURITY REQUIREMENTS

**Date:** 2026-12-21  
*Because Sentinel will orchestrate active web/network scanners against user-supplied targets, security isolation is a Phase 1 prerequisite — not an afterthought.*

## 1. Target Validation & SSRF Prevention
- **Strict Allow/Deny Policy:** Block loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.169.254`, `fe80::/10`, `fd00:ec2::254`), and unspecified/multicast ranges **unless explicitly enabled in a local-lab profile**.
- **DNS Rebinding Protection:** Resolve target hostnames **at execution time**, validate every resolved IP against policy, and pin the validated IP or re-validate on connect (never rely solely on pre-scan DNS checks).
- **Redirect Validation:** Validate every HTTP `3xx` redirect target against the same scope + IP policy (preventing `public.example.com` → `302 http://169.254.169.254/`).
- **Rate Limiting & Safe Defaults:** Enforce per-target concurrency caps, request-rate ceilings, and default **passive/non-destructive** profiles so users cannot accidentally DoS targets.

## 2. Subprocess, Worker & Plugin Isolation
- **No Shell String Interpolation:** Always pass arguments as strict arrays (`shell=False`) to prevent command injection via target URLs, headers, or branch names.
- **Process Sandboxing & Resource Limits:** Run scanners in bounded, unprivileged containers/workers with CPU, RAM (`-Xmx` for ZAP!), disk, and wall-clock timeouts (`nuclei -duc -ni`).
- **Windows Encoding Hygiene:** Always decode subprocess stdout/stderr with `encoding="utf-8", errors="replace"` (verified against ZAP `0x97` crash!).
- **Untrusted Template / Plugin Safety:** Never execute unreviewed third-party Nuclei YAML or Semgrep rules with network/local-file access without sandboxing (Nuclei explicitly warns on unsigned templates!).

## 3. Secret Redaction, Auth & Evidence Integrity
- **Mandatory Redaction Layer:** Strip/mask `Authorization`, `Cookie`, `Set-Cookie`, API keys, bearer tokens, and private keys **across ALL output fields** (`response`, `request`, `curl-command`, and **`extracted-results`** — verified Nuclei redaction gap!) before persisting or sending anything to LLMs.
- **Auth & Multi-User RBAC:** API authentication (short-lived tokens/JWT), project-scoped authorization, and strict separation of user-supplied BYOK keys (encrypted at rest).
- **Immutable Audit Logs & Evidence Hashes:** Log who started every scan, target scope, exact tool version, rule hash, timestamp, exit code, and SHA-256 of raw artifacts.
