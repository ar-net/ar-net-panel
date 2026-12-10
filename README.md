# Ar-Net Control Panel

**Open-source MSP / IT operations console** — Network, Inventory, Users / SmartTime, DataGuard, HelpDesk, alerts & reports.

[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)
[![GitHub](https://img.shields.io/badge/github-ar--net%2Far--net--panel-blue.svg)](https://github.com/ar-net/ar-net-panel)

**Free to use** under the [MIT License](LICENSE). Optional paid MSP hosting/support from  is separate and not required to run the software.

Product pages: [site/](site/) (GitHub Pages) · Legal independence notice: [NOTICE.md](NOTICE.md) · [docs/LEGAL.md](docs/LEGAL.md)

> Ar-Net is **independent** software. It is **not** affiliated with or derived from Axence / nVision. Feature design was informed by publicly documented capabilities of commercial tools in the same class — without copying proprietary code or materials.

## What you get

| Layer | Stack |
|---|---|
| Panel | SPA + Go API, TLS via Caddy, PostgreSQL 16 |
| Agents | Windows .NET 8, outbound mTLS on `:9443`, signed OTA |
| Deploy | Docker Compose on Ubuntu Server 22.04+ LTS (amd64) |
| Access | IP allowlists, email + password + mandatory TOTP, RBAC |

### Modules (summary)

| Module | Scope |
|---|---|
| **Network** | Discovery, maps, PING/TCP/HTTP/SNMP, Syslog/traps, NetFlow/IPFIX/sFlow |
| **Inventory** | HW/SW, licenses, MSI deploy, Windows Update, remote HTML5 + Cloud Relay |
| **Users / SmartTime** | Work time, apps, WWW, blocks, prints, productivity |
| **DataGuard** | USB / media policy, file audit, ACL (+ AD) |
| **HelpDesk** | Tickets, SLA, KB, chat, ACK messages |
| **Extra** | Nakivo read-only backup view, light MDM, multi-tenant MSP |

## Quick start (panel)

```bash
# 1. Copy package to the server and unpack
scp ar-net-control-panel-ubuntu.zip admin@SERVER:~
ssh admin@SERVER
sudo apt-get install -y unzip && unzip ar-net-control-panel-ubuntu.zip && cd ar-net-control-panel

# 2. Optional checksums
sha256sum -c checksums.sha256

# 3. Install (prompts for missing values)
sudo ./install.sh --domain panel.example.com --admin-email admin@example.com \
     --allow "YOUR.PUBLIC.IP/32" --agent-allow "CLIENT.LAN/24" --tls internal

# 4. Save the one-time admin password printed at the end

# 5. Open https://panel.example.com from an allowlisted IP → login → scan TOTP QR
#    → save recovery codes → set a new password (min. 12 characters)
```

Demo sample data: add `--demo`. Lab without DNS: `--domain SERVER.IP` or `--domain localhost`.

## Windows agent (3 steps)

```powershell
# 1. Panel → Agents → reveal client LICENSE_KEY (AR-…)
# 2a. MSI (recommended):
msiexec /i ArNetAgent-x64.msi /qn SERVER_URL=https://panel.example.com:9443 LICENSE_KEY=AR-XXXXX-XXXXX-XXXXX-XXXXX
# 2b. Or ZIP + Install-ArNetAgent.ps1 (Administrator)
# 3. Agent appears within ~1 minute; heartbeat every 60 s
```

Build: `agent-windows/scripts/build.ps1` (ZIP+MSI) or `build.sh` (ZIP on Linux). Guide: [docs/AGENT-INSTALL.md](docs/AGENT-INSTALL.md).

## Documentation

| Topic | Doc |
|---|---|
| Index | [docs/README.md](docs/README.md) |
| Install / Admin / Security | [INSTALL-GUIDE](docs/INSTALL-GUIDE.md) · [ADMIN-GUIDE](docs/ADMIN-GUIDE.md) · [SECURITY-GUIDE](docs/SECURITY-GUIDE.md) |
| Features | [FUNKCJE.md](docs/FUNKCJE.md) · [FEATURE-MATRIX](docs/FEATURE-MATRIX.md) · [PRODUKT](docs/PRODUKT.md) |
| Changelog | [CHANGELOG.md](CHANGELOG.md) / [docs/CHANGELOG.md](docs/CHANGELOG.md) |

Polish operator docs remain under `docs/` (legacy language). Public product copy for GitHub Pages is English-first under [`site/`](site/).

## Day-to-day ops

```bash
sudo arnetctl status
sudo arnetctl logs server
sudo arnetctl backup
sudo arnetctl audit-verify
sudo arnetctl admin create --email jane@example.com --role operator
sudo arnetctl agent list
sudo arnetctl server-pin
```

## Repository layout

| Path | Role |
|---|---|
| `install.sh`, `compose.yaml`, `Dockerfile` | Docker Compose install |
| `src/server/` | Go API + embedded SPA |
| `agent-windows/` | Windows agent (.NET 8) |
| `deploy/` | Caddy, `arnetctl`, backup/restore |
| `docs/` | Operator & product documentation |
| `site/` | Public English product + open-source pages (GitHub Pages) |
| `website/arnet/` | Polish marketing site for ar-net.info (separate host) |

## License & trademarks

- Software: [MIT](LICENSE) — free use, modification, redistribution
- Independence / trademarks: [NOTICE.md](NOTICE.md)
- Contact: [biuro@ar-net.info](mailto:biuro@ar-net.info) · , Szczecin
