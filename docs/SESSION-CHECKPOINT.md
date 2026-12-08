# Session checkpoint — Ar-Net Control Panel

**Date:** 2026-12-08  
**Panel VERSION:** `0.15.38` (shipping)  
**Remote:** `https://github.com/ArqTras/agent-panel`

## Where we stopped

Last wave: **map workspace tabs + Oddziały atlas** (0.15.38), after detect-services timeout fix (0.15.37).

| Item | Status |
|---|---|
| Map workspace tabs + `/network/maps/{id}/workspace` | Done **0.15.38** |
| Atlas Oddziały grouping | Done **0.15.38** |
| Site detect-services proxy timeout | Done **0.15.37** |
| Counters / statusbar / importance | Done **0.15.36** |
| Password-hash guard on deploy | OK (unchanged) |

## Recent waves (same day)

| Ver | Topic |
|---|---|
| 0.15.35 | Client = operator powers |
| 0.15.36 | Counters + statusbar + importance |
| 0.15.37 | Site detect-services 502 fix |
| 0.15.38 | Map workspace + Oddziały atlas |

## Coverage snapshot

See [NVISION-LIVE-AUDIT.md](NVISION-LIVE-AUDIT.md). Conscious **Out**: MIB RFC compiler, netTools, kernel MITM, speech/XML, Nakivo restore, Play listing.

## Sensible next residuals

1. Users · Assets as atlas root modes (IA parity)
2. WWW-block depth stays PAC-only (MITM Out)

## Do not commit

Local `tmp_*` deploy/smoke scripts and agent build outs stay untracked.
