# Session checkpoint — Ar-Net Control Panel

**Date:** 2026-12-08  
**Panel VERSION:** `0.15.27` (production deployed)  
**Remote:** `https://github.com/ArqTras/agent-panel`

## Where we stopped

Last shipped wave: **readable top ribbon** (0.15.26), after **service detection** (0.15.25 / Fala 27).

| Item | Status |
|---|---|
| Top ribbon readability (contrast, type size, wrap, shorter labels) | Done **0.15.26** |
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
| 0.15.26 | Readable top ribbon menu |

## Coverage snapshot

See [FEATURE-GAP.md](FEATURE-GAP.md) (panel ≥ 0.15.25). Network / Inventory / HelpDesk checklist depth is high; conscious **Out**: MIB RFC compiler, netTools, kernel MITM, speech/XML, Nakivo restore, Play listing.

## Sensible next residuals (not started)

From live nVision 18 walk ([NVISION-LIVE-AUDIT.md](NVISION-LIVE-AUDIT.md)):

1. ~~Connected agents / Missing agent / atlas badges~~ → **0.15.27**  
2. ~~Site workspace pack~~ → done 0.15.31 (Mapa/Lista/Agenty/Sprzęt/Historia/Bezpieczeństwo)
3. ~~BitLocker / app-version smart maps~~ → done 0.15.30
4. Device counters wizard (P1)
5. WWW-block depth stays PAC-only (MITM Out)

## Do not commit

Local `tmp_*` deploy/smoke scripts and agent build outs stay untracked.
