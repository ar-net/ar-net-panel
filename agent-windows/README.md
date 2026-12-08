# Ar-Net Agent (Windows)

Usługa Windows `ArNetAgent` (.NET 8, self-contained, jeden plik `ArNetAgent.exe`). Łączy się **wyłącznie wychodząco** z panelem
(`https://PANEL:9443`, mTLS) — nie otwiera żadnych portów. Wspierane: Windows Server 2016/2019/2022/2025, Windows 10/11 (x64).

Funkcje F2: rejestracja jednorazowym tokenem, klucz ECDSA P-256 nieeksportowalny (CNG, magazyn maszynowy; TPM 2.0 gdy dostępny),
certyfikat klienta w `LocalMachine\My`, heartbeat co 60 s (±10 s), inwentaryzacja (host, OS, wersja agenta, CPU/RAM, dyski, IPv4, domena)
przy starcie i co 6 h, pobieranie komend (F2: `collect_inventory`), odnowienie certyfikatu 14 dni przed wygaśnięciem,
reakcja na odwołanie (zatrzymanie pracy). Logi: *Podgląd zdarzeń → Dzienniki aplikacji → źródło ArNetAgent*.

## Instalacja — MSI (zalecane) lub PowerShell (ZIP)

Obie ścieżki instalują do **`C:\Program Files\ArNet\Agent`**, dane w **`%ProgramData%\ArNet\Agent`**,
usługę `ArNetAgent` (LocalSystem). Paczka zawiera `caddy-local-root.crt` (CA panelu).

1. Panel → **Agenci → Generuj token** (TOTP). Token `arnet-enr-…` jest jednorazowy i ważny ≤ 24 h.
2. Pobierz **MSI** lub **ZIP** z zaufanego źródła i zweryfikuj podpis wydawcy. Nie ufaj samemu panelowi przy instalacji kodu LocalSystem.

### MSI (`ArNetAgent-<wersja>-x64.msi`)

Administrator (cmd / PowerShell):

```powershell
# CA jest w MSI → %ProgramData%\ArNet\Agent\server-ca.crt (nie trzeba podawać SERVER_CA_FILE)
msiexec /i ArNetAgent-0.5.0-x64.msi /qn `
  SERVER_URL=https://panel.kolbaskowo.local:9443 `
  ENROLL_TOKEN=arnet-enr-XXXX

# Opcjonalnie pin SPKI i wyłączenie TPM:
msiexec /i ArNetAgent-0.5.0-x64.msi /qn `
  SERVER_URL=https://panel.kolbaskowo.local:9443 `
  ENROLL_TOKEN=arnet-enr-XXXX `
  SERVER_PIN=375e0cfc… `
  USE_TPM=0

# Własny plik CA zamiast osadzonego:
msiexec /i ArNetAgent-0.5.0-x64.msi /qn `
  SERVER_URL=https://panel.firma.pl:9443 `
  ENROLL_TOKEN=arnet-enr-XXXX `
  SERVER_CA_FILE="C:\Temp\other-ca.crt"
```

| Parametr | Wymagany | Opis |
|---|---|---|
| `SERVER_URL` | tak (1. instalacja) | `https://HOST:9443` |
| `ENROLL_TOKEN` | przy rejestracji | `arnet-enr-…` (Hidden w logu MSI) |
| `SERVER_CA_FILE` | nie | domyślnie osadzony CA w ProgramData; nadpisanie ścieżką zewnętrzną |
| `SERVER_PIN` | nie | SHA-256 SPKI CA (hex) |
| `USE_TPM` | nie | `1` (domyślnie) / `0` |

MSI zapisuje konfigurację w `HKLM\SOFTWARE\ArNet\Agent` (ACL: SYSTEM + Administratorzy).
Odinstalowanie: `msiexec /x ArNetAgent-0.5.0-x64.msi /qn` (albo Apps & Features). Odwołaj agenta także w panelu.

### Scan Server (Windows Server w LAN klienta)

Osobny MSI (`ArNetScanServer-…-x64.msi`) — ta sama binarka, usługa `ArNetScanServer`,
rejestr `HKLM\SOFTWARE\ArNet\ScanServer`, katalog `C:\Program Files\ArNet\ScanServer`.
Rola `scan_server`: discovery/SNMP, bez Activity/WWW/USB/tray. Spersonalizowany download
z panelu: Agenci → **Scan** / `…/clients/{id}/scan-server-installer.msi`.

Budowa MSI:

**Produkcja / panel MDR:** zawsze buduj na serwerze MDR (`/opt/arnet/build/agent-windows` +
`scripts/build-linux.sh` → `/opt/arnet/downloads`). Nie wgrywaj lokalnie zbudowanych ZIP/MSI
jako release produkcyjny.

Na MDR wymagane:
- Microsoft .NET SDK 8 w `/usr/share/dotnet` (z `Microsoft.NET.Sdk.WindowsDesktop` — AgentTray)
- env: `/opt/arnet/build/dotnet-windowsdesktop.env` + `agent-build.env`
- Docker image `jkroepke/wixtoolset` (MSI), `zip`

```bash
# Na MDR (źródło w /opt/arnet/build/agent-windows)
source /opt/arnet/build/agent-build.env   # ARNET_PANEL_URL, PIN, DOWNLOADS_DIR, DOTNET_ROOT, …
./scripts/build-linux.sh
# SKIP_MSI=1 ./scripts/build-linux.sh   # ZIP only
# Wynik: ArNetAgent-…-win-x64.zip, ArNetAgent-…-x64.msi, ArNetScanServer-…-x64.msi
```

```powershell
# Windows — tylko lokalny smoke / dev (nie na produkcję MDR)
.\scripts\build.ps1                # exe + zip + MSI (gdy WiX OK)
.\scripts\build.ps1 -Msi -SignThumbprint <SHA1>
.\scripts\build.ps1 -SkipMsi       # tylko katalog + zip
```

### ZIP + Install-ArNetAgent.ps1

```powershell
cd C:\Temp\ArNetAgent-0.5.0-win-x64
powershell -ExecutionPolicy Bypass -File .\Install-ArNetAgent.ps1 `
  -ServerUrl https://panel.kolbaskowo.local:9443 `
  -EnrollToken arnet-enr-XXXX `
  -ServerPin 375e0cfc…
# -UpdatePublisherKey C:\Zaufane\public.pem
# TLS publiczny: -ServerCaFile ''
```

Spersonalizowany ZIP z panelu (`…/clients/{id}/agent-installer.zip`) zawiera `install-config.json`
i `Install-Client.cmd` — wtedy `-ServerUrl` / `-LicenseKey` nie są wymagane.

Skrypt: kopiuje exe, tworzy ProgramData (ACL), `agent.json`, usługę, czeka na rejestrację
i sprawdza brak nasłuchu na portach. Token usuwany z `agent.json` po udanej rejestracji.

- Aktualizacja binarki: ten sam skrypt/MSI bez `ENROLL_TOKEN` (tożsamość zostaje).
- Ponowna rejestracja: nowy token — poprzedni wpis w panelu zostanie odwołany (ten sam MachineGuid).
- Diagnostyka: `& 'C:\Program Files\ArNet\Agent\ArNetAgent.exe' --check-config` (Administrator), `--version`.

### Wymagania sieciowe
- Wyjście TCP 9443 do panelu; adres publiczny/NAT komputera w **allowliście agentów** (instalacja panelu `--agent-allow` + *Ustawienia → Allowlist*, zakres `agent`).
- TLS 1.2 lub 1.3 (Windows Server 2019 / Windows 10 używają TLS 1.2 — serwer to wspiera na 9443).
- Proxy: używane jest proxy domyślne .NET (zmienne `HTTPS_PROXY`/`NO_PROXY` lub ustawienia systemowe konta SYSTEM).

## Budowanie

| Gdzie | Polecenie | Wynik |
|---|---|---|
| Linux (.NET SDK 8 + Docker WiX) | `./scripts/build-linux.sh` | testy + ZIP + MSI (`mszip`; MSI via `/tmp` then copy) |
| Linux/macOS (.NET SDK 8) | `./scripts/build.sh` | testy + katalog + ZIP (bez MSI) |
| Windows (.NET SDK 8) | `.\scripts\build.ps1 [-SignThumbprint …] [-Msi\|-SkipMsi]` | katalog + ZIP + MSI (WiX) + opcjonalnie Authenticode |
| ręcznie | `dotnet publish src/ArNet.Agent -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o out` | exe |

Podpis Authenticode — patrz `docs/AGENT-F2.md` §7 w paczce panelu.

## Podpis wydawcy i zdalna aktualizacja

Od wersji 0.4.3 agent wymaga podpisu **ECDSA P-256 / SHA-256** całego ZIP-a,
w formacie DER tworzonym przez OpenSSL. Podpis jest niezależny od TLS, certyfikatu
klienta i opcjonalnego Authenticode. SHA-256 otrzymany z panelu wykrywa błędy
transferu, ale nie jest źródłem zaufania. Bez lokalnego klucza lub poprawnego
podpisu aktualizacja nie ruszy. Weryfikacja odbywa się przed rozpakowaniem.
Podpisany ZIP musi zawierać `update-format.txt` z dokładną treścią
`arnet-signed-update-v1` (bez BOM i znaku nowej linii); skrypty budowania
umieszczają go w paczce 0.4.3+. To zabezpieczenie przed wgraniem starych
podpisanych paczek bez obsługi weryfikacji, a nie niezależny dowód wersji EXE:
wydawca musi przed podpisaniem sprawdzić, jaki kod i znacznik pakuje.

### Klucz i wydanie

Na zaufanym stanowisku wydawcy, **poza panelem i repozytorium**, z OpenSSL:

```sh
# Jednorazowo; -aes-256-cbc chroni klucz hasłem podawanym interaktywnie.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -aes-256-cbc -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
openssl pkey -pubin -in public.pem -outform DER | openssl dgst -sha256
```

Zachowaj `private.pem` offline, z chronioną kopią zapasową; nie wysyłaj go na
serwer, do CI ani do repozytorium. Odcisk publicznego klucza przekaż i sprawdź
osobnym, zaufanym kanałem na każdym komputerze. Klucz wydawcy jest inny niż
CA TLS panelu i klucze agentów.

Zbuduj i przejrzyj wydanie na zaufanym stanowisku. `scripts/build.sh` wymaga
`.NET SDK 8`, `zip` lub Pythona oraz CA panelu w `ARNET_CADDY_ROOT_CRT`.
CA również musi pochodzić z zaufanego źródła. W Windows `scripts/build.ps1`
tworzy katalog, nie ZIP: po ewentualnym podpisaniu Authenticode utwórz ZIP,
np. `Compress-Archive -Path .\dist\ArNetAgent-0.4.3-win-x64 -DestinationPath .\dist\ArNetAgent-0.4.3-win-x64.zip`.
Podpisz **ostateczny** ZIP na stanowisku wydawcy:

```sh
ZIP=dist/ArNetAgent-0.4.3-win-x64.zip
openssl dgst -sha256 -sign private.pem -out "$ZIP.sig" "$ZIP"
openssl dgst -sha256 -verify public.pem -signature "$ZIP.sig" "$ZIP"
```

Przenieś dokładnie te dwa pliki do `/opt/arnet/downloads/` panelu (lub do
skonfigurowanego `ARNET_AGENT_DIST_DIR`): np. `ArNetAgent-0.4.3-win-x64.zip`
oraz `ArNetAgent-0.4.3-win-x64.zip.sig`. Pliki muszą być czytelne dla serwera.
Przy publikacji przenieś je najpierw pod tymczasowymi nazwami, potem
przemianuj podpis na docelowy, a na końcu ZIP; w trakcie wymiany podpis może
chwilowo nie pasować i aktualizacja zostanie odrzucona. Panel wybiera ZIP
według czasu modyfikacji, nie numeru wersji. Nie podpisuj bez sprawdzenia ZIP-a
pobranego z potencjalnie skompromitowanego panelu. Jakakolwiek zmiana ZIP-a
unieważnia podpis. `install.sh` panelu przepakowuje ZIP, może nadać mu wersję
panelu zamiast agenta i usuwa stary `.sig`; po takim przepakowaniu potrzebne
jest nowe, niezależne sprawdzenie i podpisanie ostatecznych bajtów. Najlepiej
publikować oryginalny ZIP wydawcy po zakończeniu `install.sh`.
Wydanie panelu musi również zawierać serwer z tymi zmianami: domyślny build
`source` kompiluje go ze źródeł, natomiast `--prebuilt` i automatyczny fallback
używają `bin/arnet-server`, który trzeba wcześniej przebudować z tej wersji.
Sprawdź tryb w logu instalatora. Przed publikacją paczki panelu wygeneruj
aktualny `checksums.sha256` dla jej zawartości; istniejący manifest w repozytorium
może dotyczyć wcześniejszego wydania i instalator odrzuci niezgodne sumy.

### Wdrożenie i migracja

1. Dostarcz `public.pem`, jego odcisk i podpisaną paczkę przez niezależne,
   zaufane kanały. Na stanowisku administratora przed rozpakowaniem uruchom
   `openssl dgst -sha256 -verify public.pem -signature PLIK.zip.sig PLIK.zip`
   i porównaj odcisk DER z zaufanym odciskiem wydawcy. Nie uruchamiaj
   skryptów ani EXE z paczki, której nie zweryfikowano.
2. Agenty poniżej 0.4.3 **nadal są podatne**: nie potrafią sprawdzić podpisu.
   Odizoluj je od niezaufanego panelu na czas migracji; usuń/anuluj wcześniej
   wysłane lub oczekujące komendy aktualizacji. Zainstaluj ręcznie
   zweryfikowany agent 0.4.3+ ze zweryfikowanej paczki, np. skryptem
   `Install-ArNetAgent.ps1` z `-UpdatePublisherKey C:\Zaufane\public.pem`.
   Panel nie pozwoli zlecić nowego `self_update` starszej lub nieznanej
   wersji i anuluje jej oczekujące komendy przy odpytywaniu, ale nie może
   cofnąć komendy już dostarczonej ani ochronić przed przejętym panelem.
3. Dla istniejącej instalacji 0.4.3+ lub MSI zatrzymaj usługę i uruchom
   **z zaufanej, zweryfikowanej paczki** jako administrator:

   ```powershell
   Stop-Service ArNetAgent
   .\Set-UpdatePublisherKey.ps1 -PublicKeyFile C:\Zaufane\public.pem
   Start-Service ArNetAgent
   ```

Skrypt zapisuje `%ProgramFiles%\ArNet\Agent\update-publisher.pem` i ogranicza
ACL katalogu instalacji, EXE, klucza oraz istniejącego katalogu `update` do
SYSTEM i Administratorów. Agent Windows zawsze używa tego katalogu także do
plików tymczasowych aktualizacji. Niestandardowe `-InstallDir` nie jest
obsługiwane przez self-update. Dla MSI wykonaj ten krok osobno: MSI nie instaluje klucza.
Zadbaj o zaufane konto administratora, brak punktów przekierowania i brak
uprawnień zapisu dla zwykłych użytkowników także w katalogach nadrzędnych,
instalacji i konfiguracji usługi. Bez tego lokalny atakujący może podmienić
klucz lub pliki aktualizacji. Po zmianie klucza wymagane jest ponowne
niezależne wdrożenie klucza na hostach; serwer nie może go rotować.

Podpis ZIP-a nie uwierzytelnia komend panelu ani ich parametrów, nie zapewnia
ochrony przed odtworzeniem starszej poprawnie podpisanej wersji (rollback) ani
przed odmową usługi. Nie podpisuj wydań zawierających agenty bez weryfikacji.
Podpis Authenticode i polityki Windows pozostają osobnymi zabezpieczeniami.

## Konfiguracja (priorytet: zmienne środowiskowe > rejestr > agent.json)

| agent.json | Rejestr (MSI) | Zmienna (dev) | Opis |
|---|---|---|---|
| `server_url` | `ServerUrl` | `ARNET_AGENT_SERVER_URL` | `https://HOST:9443` |
| `enroll_token` | `EnrollToken` | `ARNET_AGENT_ENROLL_TOKEN` | jednorazowy, usuwany po rejestracji |
| `server_ca_file` | `ServerCaFile` | `ARNET_AGENT_SERVER_CA_FILE` | CA certyfikatu serwera (kopiowane do ProgramData) |
| `server_pin` | `ServerPin` | `ARNET_AGENT_SERVER_PIN` | SHA-256 SPKI (hex), wiele — po przecinku |
| `use_tpm` | `UseTpm` | `ARNET_AGENT_USE_TPM` | `false` = bez TPM (Software KSP) |
| — | — | `ARNET_AGENT_DATA_DIR`, `ARNET_AGENT_HEARTBEAT_SEC` | tylko dev/testy |

## Tryb deweloperski (Linux/macOS)

```bash
ARNET_AGENT_SERVER_URL=https://127.0.0.1:9443 ARNET_AGENT_ENROLL_TOKEN=arnet-enr-… \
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
OTA: `self_update` (0.4.3+) sprawdza podpis wydawcy przed podmianą EXE.
F5: weryfikacja podpisów Ed25519 komend + nonce + okno serwisowe, WUA install, pełne OTA z rollback n-1,
rozdział uprawnień (virtual account + uprzywilejowany updater).
