# HARDWARE & DEPLOYMENT REQUIREMENTS

**Date:** 2026-12-21  

## 1. Current Research Host (Verified Read-Only)
- **OS:** Windows 11 Home Single Language, v`10.0.26300` (64-bit, `HypervisorPresent: True`, no Hyper-V Manager).
- **CPU:** AMD Ryzen 7 170 (8 Cores / 16 Logical Processors, 3.2 GHz).
- **RAM:** `15.32 GB` total (`~4.94–5.14 GB` free during normal desktop usage).
- **Disk (After All 5 Local Installs):** `C:` **`12.05 GB` free** (WSL2 `Ubuntu-24.04` sits on `C:`!) | `D:` **`88.59 GB` free** | `E:` **`23.78 GB` free**.

## 2. Measured Disk Footprints on `D:\sentinel_lab\`
| Folder / Tool | Measured Size | Notes |
|---|---|---|
| `downloads\` | `407.81 MB` | Official ZIPs (`nuclei`, `zap`, `trivy`, `nmap`) |
| `nuclei\` (`v3.11.1`) | `138.71 MB` | Binary + custom templates + config/reports |
| `zap\` (`v2.17.1`) | `614.19 MB` | Cross-platform JAR + add-ons + home + reports (`-Xmx1g` RAM cap) |
| `trivy\` (`v0.77.0`) | **`2,098.57 MB`** | `172.55 MB` binary + **`1,925.76 MB` OCI DB/checks cache** |
| `semgrep\` (`1.190.0`) | `445.07 MB` | Isolated Python `venv` + pip cache + reports |
| `nmap\` (`7.92` portable) | `41.21 MB` | Portable binary + NSE scripts + XML/TXT reports |
| **Total Lab Footprint** | **`3,745.56 MB` (`~3.66 GB`)** | **`0.00 GB` net bloat on `C:`** |

## 3. Recommended Dedicated Hardware for Deferred Platforms
| Deferred Tool | Min RAM / Rec RAM | Min Disk / Rec Disk | Deployment Model |
|---|---|---|---|
| **OpenVAS / Greenbone CE** | `4 GB` / **`8 GB`** | `20 GB` / **`60 GB` SSD** | Linux VM / Docker Compose (dedicated) |
| **Wazuh All-in-One (1–25 agents)** | **`8 GB`** | **`50–120 GB` SSD** | Ubuntu 24.04 VM or Docker Compose |
| **MISP** | `4 GB` / **`8–16 GB`** | **`80+ GB` fast NVMe/SSD** | Ubuntu VM / Docker Compose |
| **OpenCTI** | `8 GB` / **`16 GB+`** | **`50–100 GB` SSD** | Dedicated Linux VM / K8s |
| **Security Onion 2.4 (Standalone)** | **`24 GB` min** | **`200 GB+` SSD** | Bare-metal or dedicated x86-64 VM |
