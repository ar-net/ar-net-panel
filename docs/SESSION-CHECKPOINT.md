# Session checkpoint — Ar-Net Control Panel

**Date:** 2026-12-08  
**Panel VERSION:** `0.15.25` (production deployed)  
**Git:** `main` @ `55908c44c145a59deb8f85ac9011b0a4e80e0abd`  
**Remote:** `https://github.com/ArqTras/agent-panel`

## Where we stopped

Last shipped wave: **network service detection** (Fala 27).

| Item | Status |
|---|---|
| `POST /network/devices/{id}/detect-services` | Done — probe `tcp_services`, seed `network_checks` + `last_ok` |
| `POST /network/sites/{id}/detect-services` | Done — batch (default 40, max 100) |
| SPA „Wykryj serwisy” | Done — device list, properties, check modal, site row |
| Map service chips | Done — ping/dns/http/snmp/rdp/ssh/smb/**print** |
| Password-hash guard on deploy | OK (unchanged) |
| GPG push (ArqTras) | Done |

## Recent waves (same day)

| Ver | Topic |
|---|---|
| 0.15.21 | Main ribbon + Options depth |
| 0.15.22 | HelpDesk CSAT + SLA auto-escalation |
| 0.15.23 | Network map icons + device properties |
| 0.15.24 | Users properties + Activity coverage |
| 0.15.25 | Service detection + map chips |

## Coverage snapshot

See [FEATURE-GAP.md](FEATURE-GAP.md) (panel ≥ 0.15.25). Network / Inventory / HelpDesk checklist depth is high; conscious **Out**: MIB RFC compiler, netTools, kernel MITM, speech/XML, Nakivo restore, Play listing.

## Sensible next residuals (not started)

1. Smart map of **online agents** (group by OS) — FEATURE-GAP §8.2 P0  
2. Further Users WWW-block depth (PAC path only; MITM stays Out)  
3. Product polish only — no open P0 on detect-services path

## Do not commit

Local `tmp_*` deploy/smoke scripts and agent build outs stay untracked.
