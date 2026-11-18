# Ar-Net Agent (Windows) — 0.2.0 / F2

Usługa Windows `ArNetAgent` (.NET 8, self-contained, jeden plik `ArNetAgent.exe`). Łączy się **wyłącznie wychodząco** z panelem
(`https://PANEL:8443`, mTLS) — nie otwiera żadnych portów. Wspierane: Windows Server 2016/2019/2022/2025, Windows 10/11 (x64).

Funkcje F2: rejestracja jednorazowym tokenem, klucz ECDSA P-256 nieeksportowalny (CNG, magazyn maszynowy; TPM 2.0 gdy dostępny),
certyfikat klienta w `LocalMachine\My`, heartbeat co 60 s (±10 s), inwentaryzacja (host, OS, wersja agenta, CPU/RAM, dyski, IPv4, domena)
przy starcie i co 6 h, pobieranie komend (F2: `collect_inventory`), odnowienie certyfikatu 14 dni przed wygaśnięciem,
reakcja na odwołanie (zatrzymanie pracy). Logi: *Podgląd zdarzeń → Dzienniki aplikacji → źródło ArNetAgent*.

## Instalacja (PowerShell, bez MSI) — zalecana w F2

1. Panel → **Agenci → Generuj token** (TOTP). Token `arnet-enr-…` jest jednorazowy i ważny ≤ 24 h.
2. Skopiuj na komputer rozpakowany `ArNetAgent-*-win-x64.zip` z panelu (`/opt/arnet/downloads/` albo `agent-windows/dist/`). **Paczka zawsze zawiera `caddy-local-root.crt`.**
3. PowerShell **jako Administrator**:

```powershell
cd C:\Temp\ArNetAgent-0.2.0-win-x64
# CA jest już w paczce — Install-ArNetAgent.ps1 używa .\caddy-local-root.crt domyślnie.
# Pin: koniec install.sh panelu albo: sudo arnetctl server-pin
powershell -ExecutionPolicy Bypass -File .\Install-ArNetAgent.ps1 -ServerUrl https://panel.kolbaskowo.local:8443 -EnrollToken arnet-enr-XXXX -ServerPin 375e0cfc…
# TLS publiczny (bez pliku CA z paczki): -ServerCaFile ''
```

Skrypt: kopiuje exe do `C:\Program Files\ArNet\Agent`, tworzy `C:\ProgramData\ArNet\Agent` (ACL: SYSTEM + Administratorzy),
zapisuje `agent.json`, rejestruje usługę (LocalSystem, autostart, restart po awarii), uruchamia ją, czeka na rejestrację
i sprawdza, że proces **nie nasłuchuje** na żadnym porcie. Token jest usuwany z `agent.json` zaraz po udanej rejestracji.

- Aktualizacja binarki: ten sam skrypt bez `-EnrollToken` (tożsamość agenta zostaje).
- Ponowna rejestracja (np. po odwołaniu): skrypt z nowym `-EnrollToken` — poprzedni wpis w panelu zostanie odwołany automatycznie (ten sam MachineGuid).
- Odinstalowanie: `.\Uninstall-ArNetAgent.ps1` (usuwa usługę, exe, certyfikat i klucz). Odwołaj agenta także w panelu.
- Diagnostyka: `& 'C:\Program Files\ArNet\Agent\ArNetAgent.exe' --check-config` (jako Administrator), `--version`.

### Wymagania sieciowe
- Wyjście TCP 8443 do panelu; adres publiczny/NAT komputera w **allowliście agentów** (instalacja panelu `--agent-allow` + *Ustawienia → Allowlist*, zakres `agent`).
- TLS 1.2 lub 1.3 (Windows Server 2019 / Windows 10 używają TLS 1.2 — serwer to wspiera na 8443).
- Proxy: używane jest proxy domyślne .NET (zmienne `HTTPS_PROXY`/`NO_PROXY` lub ustawienia systemowe konta SYSTEM).

## MSI (WiX v5) — przygotowane, budowa na Windows

```powershell
.\scripts\build.ps1 -Msi                               # test, bez podpisu
.\scripts\build.ps1 -Msi -SignThumbprint <SHA1>         # produkcyjnie: Authenticode exe + msi
msiexec /i ArNetAgent-0.2.0-x64.msi /qn SERVER_URL=https://panel.firma.pl:8443 ENROLL_TOKEN=arnet-enr-XXXX
msiexec /i ArNetAgent-0.2.0-x64.msi /qn SERVER_URL=https://10.0.0.5:8443 ENROLL_TOKEN=arnet-enr-XXXX SERVER_CA_FILE="C:\Temp\caddy-local-root.crt" SERVER_PIN=375e0cfc…
```

MSI zapisuje parametry w `HKLM\SOFTWARE\ArNet\Agent` (ACL: SYSTEM + Administratorzy; `ENROLL_TOKEN` oznaczony jako Hidden — nie trafia do logu MSI).
**Status: projekt nie był budowany na boxie Linux** (WiX wymaga Windows) — przed wdrożeniem zbuduj i przetestuj na Windows Server 2019/2022 i Windows 10/11.

## Budowanie

| Gdzie | Polecenie | Wynik |
|---|---|---|
| Linux/macOS (.NET SDK 8) | `./scripts/build.sh` | testy xUnit + `dist/ArNetAgent-0.2.0-win-x64/` (exe niepodpisany) + `.zip` |
| Windows (.NET SDK 8, Windows SDK) | `.\scripts\build.ps1 [-SignThumbprint …] [-Msi]` | + podpis Authenticode, + MSI |
| ręcznie | `dotnet publish src/ArNet.Agent -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o out` | exe |

Podpis Authenticode — patrz `docs/AGENT-F2.md` §7 w paczce panelu.

## Konfiguracja (priorytet: zmienne środowiskowe > rejestr > agent.json)

| agent.json | Rejestr (MSI) | Zmienna (dev) | Opis |
|---|---|---|---|
| `server_url` | `ServerUrl` | `ARNET_AGENT_SERVER_URL` | `https://HOST:8443` |
| `enroll_token` | `EnrollToken` | `ARNET_AGENT_ENROLL_TOKEN` | jednorazowy, usuwany po rejestracji |
| `server_ca_file` | `ServerCaFile` | `ARNET_AGENT_SERVER_CA_FILE` | CA certyfikatu serwera (kopiowane do ProgramData) |
| `server_pin` | `ServerPin` | `ARNET_AGENT_SERVER_PIN` | SHA-256 SPKI (hex), wiele — po przecinku |
| `use_tpm` | `UseTpm` | `ARNET_AGENT_USE_TPM` | `false` = bez TPM (Software KSP) |
| — | — | `ARNET_AGENT_DATA_DIR`, `ARNET_AGENT_HEARTBEAT_SEC` | tylko dev/testy |

## Tryb deweloperski (Linux/macOS)

```bash
ARNET_AGENT_SERVER_URL=https://127.0.0.1:8443 ARNET_AGENT_ENROLL_TOKEN=arnet-enr-… \
ARNET_AGENT_SERVER_CA_FILE=./caddy-local-root.crt ARNET_AGENT_DATA_DIR=/tmp/arnet-agent \
dotnet run --project src/ArNet.Agent
```
Klucz i certyfikat jako pliki PEM 0600 w `ARNET_AGENT_DATA_DIR` (tylko do testów — na Windows klucz nigdy nie opuszcza CNG/TPM).

## Struktura

```
src/ArNet.Agent/           Program.cs, AgentWorker.cs (pętla), Api/ (klient /agent/v1), Security/ (CNG/TPM, walidacja serwera),
                           Inventory/, Configuration/ (agent.json + rejestr + env)
tests/ArNet.Agent.Tests/   xUnit (piny, walidacja łańcucha/pinu, nazwy pól API)
installer/                 WiX v5 (Package.wxs, .wixproj)
scripts/                   Install-/Uninstall-ArNetAgent.ps1, build.sh, build.ps1
dist/                      gotowy build win-x64 (niepodpisany)
```

## TODO (kolejne fazy)
F3: kolektor Security Event Log (4624/4625/4740/4672/4720/4732/1102, bookmark) → `/telemetry`.
F3 (0.4.1+): telemetria — Security Event Log (4624/4625/4740/4672/4720/4732/1102) + System/Application Error/Critical, bookmark, skan WUA (pending KB → panel).
F3/OTA light (0.4.2+): komenda `self_update` z panelu — agent pobiera ZIP po mTLS (`/agent/v1/package/download`), weryfikuje SHA-256, podmienia exe (`--apply-update`).
F5: weryfikacja podpisów Ed25519 komend + nonce + okno serwisowe, WUA install, pełne OTA z rollback n-1,
rozdział uprawnień (virtual account + uprzywilejowany updater).
