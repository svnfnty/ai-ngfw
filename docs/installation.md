# Installation & Phase 1 Environment Setup

Target workstation baseline:
- Windows OS with AMD Ryzen 5 5600GT (6 cores / 12 threads), 8 GB RAM, 1 TB NVMe SSD
- WSL2 + Ubuntu 24.04
- Docker Desktop with WSL2 backend

## 1. Install WSL2 and Ubuntu (Windows PowerShell as Administrator)

```powershell
wsl --install -d Ubuntu
```

*(Note: On Windows builds where `Ubuntu-24.04` is not listed in `wsl --list --online`, the default `Ubuntu` distro installs the current Ubuntu LTS release.)*

Reboot if prompted, then complete the Ubuntu username/password setup.

## 2. Configure WSL2 Memory & CPU Limits (8 GB Host Constraint)

Copy `infrastructure/docker/wslconfig.example` to `%USERPROFILE%\.wslconfig`:

```powershell
Copy-Item .\infrastructure\docker\wslconfig.example "$env:USERPROFILE\.wslconfig"
wsl --shutdown
```

Recommended initial contents:

```ini
[wsl2]
memory=4GB
processors=4
swap=2GB
autoMemoryReclaim=gradual
```

> **Windows 10 Compatibility Note (WSL 2.7.11+ / `rdclientax.dll`)**:
> On Windows 10 (builds below `22000`), WSL 2.7.11+ ships `C:\Program Files\WSL\rdclientax.dll` with a static import of `kernel32!GetTempPath2W` (a Windows 11+ API), causing WSLg startup errors (*"The Remote Desktop Services ActiveX Control could not be loaded. Make sure the path includes rdclientax.dll."*). Command-line `wsl.exe` still works.
> - **Option A (No GUI apps needed — supported):** Add `guiApplications=false` under `[wsl2]` in `%USERPROFILE%\.wslconfig` and run `wsl --shutdown`.
> - **Option B (Keep WSLg GUI apps):** Apply the `GetTempPath2W` → `GetTempPathW` PE import patch from [`Sukairo-02/win10-wsl-rdclientax.dll-patch`](https://github.com/Sukairo-02/win10-wsl-rdclientax.dll-patch) (see [`HAL9000RELOADED/wsl-win10-rdclientax-fix`](https://github.com/HAL9000RELOADED/wsl-win10-rdclientax-fix/blob/master/README.en.md)); re-run after WSL updates.

## 3. Install Docker Desktop & Wireshark

1. Install **Docker Desktop for Windows** and enable **Use the WSL 2 based engine** plus WSL integration for `Ubuntu`.
2. Install **Wireshark** on Windows for manual packet inspection.

## 4. Install Development Tooling inside Ubuntu 24.04

```bash
sudo apt update && sudo apt install -y git python3 python3-venv python3-pip curl jq
```

(Node.js, PHP, and Composer can be installed when entering Phase 8 control-plane development, or inside dedicated containers to keep the host clean.)

## 5. Move / Clone Active Workspace into WSL2 Linux Filesystem (Recommended)

For Docker volume performance with Suricata/Zeek PCAP replay, keep your active working copy in the Ubuntu filesystem:

```bash
mkdir -p ~/projects
# Clone from GitHub once pushed, or copy from Windows mount
```

## 6. Verify Environment

- On Windows PowerShell: `.\infrastructure\docker\verify-env.ps1`
- Inside Ubuntu WSL2: `./infrastructure/docker/verify-env.sh`

Record verified tool versions below once installed:

| Component | Expected | Verified Version |
|---|---|---|
| WSL2 Kernel | >= 5.15 | 6.18.40.1-microsoft-standard-WSL2 |
| Ubuntu | >= 24.04 LTS | Ubuntu 26.04.1 LTS |
| Docker Engine | >= 24.x | 29.10.2 (Docker Desktop) |
| Docker Compose | >= v2.x | v5.8.1 |
| Git | >= 2.40 | 2.55.0 (Windows host) |
| Node.js | >= 20.x | 24.21.0 (Windows host) |
| Python | >= 3.11 | 3.14.4 (Ubuntu WSL2) |
| Wireshark | Latest stable | _Pending install_ |

## 7. Phase 8 Local Endpoints

| Endpoint | Service | Notes |
|---|---|---|
| `http://127.0.0.1:8080` | **API WAF → Laravel control plane** | All `/api/v1/*` traffic is inspected and blocked on SQLi/XSS/path traversal. `/health` reports the WAF itself. |
| `http://127.0.0.1:5173` | React dashboard | Proxies `/api/` through the API WAF; never talks to Laravel directly. |
| `http://127.0.0.1:8090` | **App WAF → NovaCart demo store** | NovaCart app runs internally (no host port); WAF inspects every request, blocks attacks, ships telemetry. |

Start the lab with:

```bash
# Core control plane + API WAF
docker compose --profile phase8 up -d --build

# NovaCart demo store + its App WAF (replaces old waf-sensor)
docker compose -f docker-compose.yml -f sensors/novacart/novacart-waf.fragment.yml up -d novacart novacart-waf
```

The Laravel container (`control-plane-api:8080`) has **no host port**. If the WAF is unavailable and you need an emergency bypass, add a temporary `ports: ["127.0.0.1:8081:8080"]` mapping to `control-plane-api` and reach it on `:8081`, then remove it afterwards.

