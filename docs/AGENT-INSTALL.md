# Instalacja agenta Windows — Ar-Net Control Panel

**Wersja:** agent ≥ **0.12.1** (zalecane) · panel ≥ **0.14.0** (licencja produktu `AR-…`)  
**Odbiorca:** administrator MSP / technik wdrażający hosty Windows  
**Szczegóły PKI/mTLS:** [AGENT-F2.md](AGENT-F2.md) · budowa: [agent-windows/README.md](../agent-windows/README.md)

---

## 1. Model rejestracji (docelowy flow 0.14.x)

Od **0.14.0** każdy **klient (tenant)** ma jeden **klucz produktu** w formacie:

```text
AR-XXXXX-XXXXX-XXXXX-XXXXX
```

(alfabet bez mylących znaków `0/O/1/I` — normalizacja w panelu i agencie).

| Sposób | Kiedy | Zachowanie |
|---|---|---|
| **`LICENSE_KEY` (zalecane)** | Wdrożenie produkcyjne per klient | Enroll wiąże host z tenantem; zużywa **seat** z puli `agent_seats` |
| **`ENROLL_TOKEN` (`arnet-enr-…`)** | Legacy / awaryjnie | Jednorazowy token ≤ 24 h, też przypisany do tenanta |

Klucz pełny jest maskowany w listach (`AR-••••-…-XXXXX`). Podgląd: `#/o-programie` lub `#/agenci` → **Podgląd klucza** (TOTP) → `POST /api/v1/clients/{id}/product-license/reveal`.  
Klucze sprzed 0.14.1 bez `license_key_enc` wymagają jednorazowego **rotate**, zanim podgląd zadziała.

Instalator per klient (komendy gotowe do skopiowania):  
`GET /api/v1/clients/{id}/agent-installer` → pola `msi_command`, `powershell`, linki MSI/ZIP.

**Spersonalizowane paczki (zalecane od 0.14.3):**  
`GET /api/v1/clients/{id}/agent-installer.msi` oraz `…/agent-installer.zip` — w pliku są już `server_url` i `license_key` tenanta (wymaga revealable key).  
ZIP: uruchom `Install-Client.cmd` (czyta `install-config.json`). MSI po patchu: `msiexec /i … /qn` bez dodatkowych properties.  
UI: `#/o-programie` / `#/agenci` → **Pobierz MSI/ZIP dla klienta**.

---

## 2. Wymagania hosta

- Windows 10/11 lub Windows Server 2016–2025 (**x64**)  
- Uprawnienia **Administrator** (instalacja usługi LocalSystem)  
- Wyjście **TCP 8443** do panelu; publiczny/NAT adres hosta w **allowliście agentów** (`--agent-allow` + *Ustawienia → Allowlist*, zakres `agent`)  
- TLS 1.2+ (SChannel)  

Katalog instalacji: `C:\Program Files\ArNet\Agent`  
Dane: `%ProgramData%\ArNet\Agent`  
Usługa: `ArNetAgent`

---

## 3. Przygotowanie w panelu

1. Utwórz klienta (`#/klienci`) — jeśli jeszcze nie istnieje.  
2. Upewnij się, że ma licencję: `#/o-programie` lub `#/agenci` → karta licencji (moduły, seats).  
3. **Instalator** / **Pobierz MSI/ZIP dla klienta** — paczka z wbudowanym kluczem (albo Podgląd klucza + ręczna komenda).  
4. Alternatywnie bazowa paczka: `#/agenci` → MSI / ZIP (`GET /api/v1/agent-packages/latest.msi` · `…/latest`) + ręczne `LICENSE_KEY`.  
5. Przy TLS `internal`: CA jest w MSI/ZIP; opcjonalnie pobierz `caddy-local-root.crt` i pin (`sudo arnetctl server-pin`).

Paczki muszą leżeć na serwerze w `/opt/arnet/downloads` (wgraj wynik `build.ps1` / `build.sh`). Brak pliku → komunikat w UI „Brak paczki na serwerze”.

---

## 4. Instalacja MSI (zalecane)

```powershell
# Silent — klucz produktu klienta
msiexec /i ArNetAgent-<wersja>-x64.msi /qn `
  SERVER_URL=https://panel.firma.pl:8443 `
  LICENSE_KEY=AR-XXXXX-XXXXX-XXXXX-XXXXX

# Opcjonalnie pin SPKI (TLS internal) / bez TPM:
msiexec /i ArNetAgent-<wersja>-x64.msi /qn `
  SERVER_URL=https://panel.firma.pl:8443 `
  LICENSE_KEY=AR-XXXXX-XXXXX-XXXXX-XXXXX `
  SERVER_PIN=<hex-spki> `
  USE_TPM=0
```

| Parametr MSI | Wymagany | Opis |
|---|---|---|
| `SERVER_URL` | tak (1. instalacja) | `https://HOST:8443` |
| `LICENSE_KEY` | tak\* | `AR-…` (Hidden w logu MSI) |
| `ENROLL_TOKEN` | alternatywa\* | `arnet-enr-…` (legacy) |
| `SERVER_CA_FILE` | nie | nadpisanie osadzonego CA |
| `SERVER_PIN` | nie | SHA-256 SPKI (hex) |
| `USE_TPM` | nie | `1` (domyślnie) / `0` |

\* Przy pierwszej instalacji wymagane: `LICENSE_KEY` **lub** `ENROLL_TOKEN`. Upgrade bez tych parametrów zachowuje tożsamość.

Kreator UI (msiexec bez `/qn`) pyta o URL i klucz. Konfiguracja: `HKLM\SOFTWARE\ArNet\Agent`.

Odinstalowanie: `msiexec /x … /qn` **oraz** odwołanie agenta w panelu.

---

## 5. Instalacja ZIP + PowerShell

```powershell
cd C:\Temp\ArNetAgent-<wersja>-win-x64
powershell -ExecutionPolicy Bypass -File .\Install-ArNetAgent.ps1 `
  -ServerUrl https://panel.firma.pl:8443 `
  -LicenseKey AR-XXXXX-XXXXX-XXXXX-XXXXX
# opcjonalnie: -ServerPin …  -ServerCaFile '' (publiczne CA)
```

Legacy:

```powershell
.\Install-ArNetAgent.ps1 -ServerUrl https://panel.firma.pl:8443 -EnrollToken arnet-enr-XXXX
```

Skrypt kopiuje exe, tworzy ProgramData (ACL), `agent.json`, usługę, czeka na rejestrację i sprawdza brak nasłuchu na portach. Po udanym enroll klucz/token jest usuwany z pliku konfiguracyjnego.

---

## 6. Weryfikacja w panelu

1. `#/agenci` — host pojawia się zwykle w ciągu **~1 minuty** (heartbeat co ~60 s).  
2. Status `active`, wersja agenta, tenant = wybrany klient.  
3. Seats: `agents_used / agent_seats` na karcie licencji.  
4. `#/computers/{id}` — inventory (start + co 6 h), komendy, Activity (gdy polityka włączona).

Diagnostyka na hoście (Administrator):

```powershell
& 'C:\Program Files\ArNet\Agent\ArNetAgent.exe' --check-config
& 'C:\Program Files\ArNet\Agent\ArNetAgent.exe' --version
Get-Service ArNetAgent
# Podgląd zdarzeń → Dzienniki aplikacji → źródło ArNetAgent
```

### Typowe problemy

| Objaw | Co sprawdzić |
|---|---|
| Brak hosta w panelu | Allowlista agentów (Caddy + aplikacja); firewall wyjściowy 8443 |
| `403` / enroll fail | Zły klucz, wyczerpane seats, CA agentów nieskonfigurowane (`ARNET_AGENT_CA_*`) |
| TLS internal | `caddy-local-root.crt` + `SERVER_PIN` |
| `agent_revoked` | Odwołany w panelu — nowa instalacja z `LICENSE_KEY` |

Test bez Windows (Linux w allowliście): `tools/test-agent-enroll.sh` — patrz [AGENT-F2.md](AGENT-F2.md).

---

## 7. OTA (aktualizacja zdalna)

- Panel: `#/aktualizacje/ota` — paczki ZIP **podpisane** ECDSA P-256 wydawcy (`update-publisher.pem` lokalnie u agenta).  
- OTA używa **ZIP**, nie MSI.  
- Rollouty canary / min. wersja — według konfiguracji panelu.  
- Lokalna aktualizacja: ten sam MSI/skrypt **bez** `LICENSE_KEY` / tokena.

Szczegóły podpisu: [agent-windows/README.md](../agent-windows/README.md).

---

## 8. Out of scope

- Osobny MSI „per klient” z wbudowanym kluczem w binarium — **nie**; klucz podajesz przy instalacji (`LICENSE_KEY`) lub w bundlu UI instalatora (`/agent-installer`). Paczka MSI/ZIP na serwerze jest wspólna.  
- Agent macOS / Linux produkcyjny jako usługa MSP — poza zakresem (Linux tylko tryb deweloperski).  
- Authenticode obowiązkowy w paczce dystrybucyjnej — wymagany produkcyjnie; build bez `-SignThumbprint` ostrzega w skrypcie instalacji.
