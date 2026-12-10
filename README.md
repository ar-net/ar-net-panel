# Ar-Net Control Panel

**EN:** Open-source MSP / IT operations console — Network, Inventory, Users / SmartTime, DataGuard, HelpDesk, alerts & reports.

**PL:** Otwarta konsola MSP / utrzymania IT — Network, Inventory, Users / SmartTime, DataGuard, HelpDesk, alerty i raporty.

[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)
[![GitHub](https://img.shields.io/badge/github-ar--net%2Far--net--panel-blue.svg)](https://github.com/ar-net/ar-net-panel)

| | |
|---|---|
| **EN** | **Free to use** under the [MIT License](LICENSE). Optional paid support is separate and not required. |
| **PL** | **Bezpłatne użycie** na [licencji MIT](LICENSE). Opcjonalne płatne wsparcie jest osobne i niewymagane. |

Product site (EN / PL): [site/](site/) · [EN](https://ar-net.github.io/) · [PL](https://ar-net.github.io/pl/)  
Legal: [NOTICE.md](NOTICE.md) · [docs/LEGAL.md](docs/LEGAL.md)

> **EN:** Ar-Net is **independent** software. It is **not** affiliated with or derived from Axence or other third-party commercial IT consoles. Feature design was informed by publicly documented capabilities of commercial tools in the same class — without copying proprietary code or materials.  
> **PL:** Ar-Net to **niezależne** oprogramowanie. **Nie** jest powiązane z Axence ani innymi komercyjnymi konsolami IT, ani od nich pochodne. Zakres funkcji powstawał z odniesieniem do publicznie udokumentowanych możliwości narzędzi z tej samej klasy — bez kopiowania kodu ani materiałów chronionych.

---

## English

### What you get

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

### Quick start (panel)

```bash
scp ar-net-control-panel-ubuntu.zip admin@SERVER:~
ssh admin@SERVER
sudo apt-get install -y unzip && unzip ar-net-control-panel-ubuntu.zip && cd ar-net-control-panel
sudo ./install.sh --domain panel.example.com --admin-email admin@example.com \
     --allow "YOUR.PUBLIC.IP/32" --agent-allow "CLIENT.LAN/24" --tls internal
```

Windows agent: see [docs/AGENT-INSTALL.md](docs/AGENT-INSTALL.md). Docs index: [docs/README.md](docs/README.md).

---

## Polski

### Co dostajesz

| Warstwa | Stack |
|---|---|
| Panel | SPA + API Go, TLS przez Caddy, PostgreSQL 16 |
| Agenci | Windows .NET 8, wychodzące mTLS na `:9443`, podpisane OTA |
| Wdrożenie | Docker Compose na Ubuntu Server 22.04+ LTS (amd64) |
| Dostęp | Allowlista IP, e-mail + hasło + obowiązkowe TOTP, RBAC |

### Moduły (skrót)

| Moduł | Zakres |
|---|---|
| **Network** | Discovery, mapy, PING/TCP/HTTP/SNMP, Syslog/traps, NetFlow/IPFIX/sFlow |
| **Inventory** | HW/SW, licencje, MSI, Windows Update, remote HTML5 + Cloud Relay |
| **Users / SmartTime** | Czas pracy, app, WWW, blokady, wydruki, produktywność |
| **DataGuard** | USB / nośniki, audyt plików, ACL (+ AD) |
| **HelpDesk** | Tickety, SLA, KB, chat, komunikaty z ACK |
| **Extra** | Nakivo (podgląd), lekki MDM, MSP multi-tenant |

### Szybki start (panel)

```bash
scp ar-net-control-panel-ubuntu.zip admin@SERWER:~
ssh admin@SERWER
sudo apt-get install -y unzip && unzip ar-net-control-panel-ubuntu.zip && cd ar-net-control-panel
sudo ./install.sh --domain panel.firma.pl --admin-email admin@firma.pl \
     --allow "TWOJE.IP.PUBLICZNE/32" --agent-allow "SIEC.KLIENTOW/24" --tls internal
```

Agent Windows: [docs/AGENT-INSTALL.md](docs/AGENT-INSTALL.md). Indeks docs: [docs/README.md](docs/README.md).

---

## Docs & layout

| Path | Role |
|---|---|
| `docs/` | Operator & product documentation (mostly PL historically) |
| `site/` | Public product pages — EN + PL (GitHub Pages) |
| `website/arnet/` | Separate Polish marketing host for ar-net.info |
| `agent-windows/` | Windows agent (.NET 8) |
| `src/server/` | Go API + embedded SPA |

## License

- [MIT](LICENSE) — free use / bezpłatne użycie
- [NOTICE.md](NOTICE.md) — independence / niezależność od Axence
- Contact: [biuro@ar-net.info](mailto:biuro@ar-net.info)
