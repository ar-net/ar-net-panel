# Session checkpoint — Ar-Net Control Panel

**Date:** 2026-12-08  
**Panel VERSION:** `0.15.36` (shipping)  
**Remote:** `https://github.com/ArqTras/agent-panel`

## Where we stopped

Last wave: **device counters + statusbar / importance** (0.15.36), after client=operator (0.15.35).

| Item | Status |
|---|---|
| Device counters wizard (`/network/counter-presets`, `/counters`) | Done **0.15.36** |
| Statusbar devices / services / alarms + event drawer | Done **0.15.36** |
| Device importance + smart map „Ważne” | Done **0.15.36** |
| Client org admin = operator (tenant-scoped) | Done **0.15.35** |
| Password-hash guard on deploy | OK (unchanged) |

## Recent waves (same day)

| Ver | Topic |
|---|---|
| 0.15.30 | BitLocker / app smart maps |
| 0.15.31 | Site workspace tabs |
| 0.15.32–33 | TOTP QR + Authenticator label |
| 0.15.34 | Sieć `tree` crash fix |
| 0.15.35 | Client = operator powers |
| 0.15.36 | Counters + statusbar + importance |

## Coverage snapshot

See [NVISION-LIVE-AUDIT.md](NVISION-LIVE-AUDIT.md). Conscious **Out**: MIB RFC compiler, netTools, kernel MITM, speech/XML, Nakivo restore, Play listing.

## Sensible next residuals

1. Map-level workspace pack deepen (beyond site tabs)
2. Oddziały / Users·Assets atlas UX parity
3. WWW-block depth stays PAC-only (MITM Out)

## Do not commit

Local `tmp_*` deploy/smoke scripts and agent build outs stay untracked.
