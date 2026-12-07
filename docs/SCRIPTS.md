# Biblioteka skryptów Ar-Net (parity Axence)

Odpowiednik **Axence nVision → Remote PowerShell / Remote command execution / Script library** oraz akcji korekcyjnych Alarmowanie.

## Dostęp

| Rola | Lista biblioteki | Uruchomienie na agencie | Własne skrypty tenanta |
|---|---|---|---|
| admin MSP | tak | tak (TOTP) | tak (po wyborze klienta Atlas) |
| operator | tak | tak (TOTP) | tak |
| admin klienta (`client`) | tak (swój tenant + builtins) | tak (tylko swoje hosty) | tak (swój tenant) |

Wszystkie uruchomienia są **podpisane** (`run_script`) i izolowane **per tenant SaaS**.

## UI

- **Computers / Agenci → host → zakładka Skrypty**
- Wybór z biblioteki Axence (★) lub własne
- Silnik: `cmd` | `PowerShell`
- Wynik: kolejkowanie → zakładka **Komendy** (`log_tail` po heartbeat)

## API

| Metoda | Ścieżka | Opis |
|---|---|---|
| GET | `/api/v1/scripts` | Builtiny Axence + `script_library` tenanta |
| POST | `/api/v1/scripts` | Dodaj skrypt tenanta (`slug`, `name`, `engine`, `body`, TOTP) |
| POST | `/api/v1/scripts/run` | `agent_id` + `slug` lub `body` → komenda `run_script` |

## Builtiny (jak przykłady z dokumentacji Axence)

`systeminfo`, `ipconfig /all`, `netsh wlan show all`, `netstat -abfo`, `tracert` (`%PANEL_HOST%`), `query user`, `tasklist /v`, `tasklist /svc`, usługi Running, dyski FreeGB, błędy System, Security 4625, Firewall, BitLocker, HotFix, ARP, route, DNS cache, `gpresult /r`, `whoami /all`, Downloads, restart Spooler, flush DNS, self-check ArNetAgent.

## Akcje korekcyjne (Alarmowanie)

Już wspierane w `alert_rules.actions`:

- `create_alert`, `email`, `webhook`, `teams`
- `restart_service` (domyślnie Spooler)
- `run_command` (ścieżka EXE + args)
- biblioteka skryptów → preferuj `run_script` z panelu Skrypty

## Agent

- Typy: `run_script`, `reboot_host`, `shutdown_host` (migracja `00039`)
- Implementacja: `CorrectiveActions.RunScript` / `PowerHost`
- Wymagana wersja: **≥ 0.11.1** (skrypty + power); tray od 0.11.0

## Power / WoL API

| Metoda | Ścieżka | Opis |
|---|---|---|
| POST | `/api/v1/agents/{id}/reboot` | Restart (timeout_sec, force, TOTP) |
| POST | `/api/v1/agents/{id}/shutdown` | Wyłączenie |
| POST | `/api/v1/agents/{id}/wake` | Wake-on-LAN (`mac` opcjonalnie z inventory) |

## Axence — mapa funkcji skryptów / akcji

| Axence | Ar-Net |
|---|---|
| Remote PowerShell console | Zakładka Skrypty + `run_script` |
| Remote command execution | to samo (cmd) |
| Script library | Builtiny + `script_library` per tenant |
| Run remote program | `run_command` / `deploy_msi` |
| Start/stop/pause/resume service | `service_control` + legacy `restart_service` |
| Add Windows Event Log entry | `write_event_log` |
| Shutdown/restart | `POST /agents/{id}/reboot|shutdown` · komendy `reboot_host`/`shutdown_host` · agent ≥ 0.11.1 |
| Wake on LAN | `POST /agents/{id}/wake` — magic packet UDP/9 z panelu (MAC z inventory lub ręcznie) |
| E-mail / webhook alert | Powiadomienia |
| Desktop notification | Tray balloon (agent ≥ 0.11.0) |
