# Bezpieczeństwo — Ar-Net Control Panel 0.5.0

**Podręcznik bezpieczeństwa (operatorski):** [docs/SECURITY-GUIDE.md](docs/SECURITY-GUIDE.md) · indeks: [docs/README.md](docs/README.md).

Zgłaszanie podatności: security@ar-net.info (). Nie publikuj szczegółów przed poprawką.

## Model zagrożeń (skrót)

Panel ma wgląd w zdarzenia bezpieczeństwa, kopie i aktualizacje wielu klientów MSP — przejęcie panelu = ryzyko dla wszystkich klientów. Dlatego: minimalna ekspozycja sieciowa, silne MFA, rozdział ról, niezmienialny audyt, potwierdzanie operacji krytycznych.

## Warstwy ochrony

| Obszar | Implementacja |
|---|---|
| **Ekspozycja sieciowa** | Allowlist IP w **dwóch warstwach**: Caddy (`remote_ip`, 403) + aplikacja (fail-closed: pusta lista / błąd DB / nieprawidłowy IP = odmowa). Odrzucane prefiksy szersze niż /8 (IPv4) i /16 (IPv6). Ochrona przed odcięciem własnego adresu. Nagłówek `X-Real-IP` ufany wyłącznie od zaufanego proxy (stały adres Caddy w sieci wewnętrznej). |
| **Docker a firewall** | ⚠️ **Docker omija `nftables`/`ufw` w łańcuchu INPUT** dla opublikowanych portów. Zalecane `--firewall` (łańcuch `DOCKER-USER`). Allowlist Caddy + aplikacji działa niezależnie. SSH nie jest modyfikowany. |
| **TLS** | Panel: tylko TLS 1.3, HSTS (1 rok), certyfikat Let's Encrypt / własne CA Caddy / firmowy. API agentów: TLS 1.2+ (zgodność z Windows Server 2019 / Windows 10). |
| **Agenci (F2/F5)** | Rejestracja jednorazowym tokenem (hash SHA-256 w bazie, ≤ 24 h, blokada `FOR UPDATE` — brak podwójnego użycia) + CSR; klucz agenta ECDSA P-256 **nieeksportowalny** (CNG, maszynowy magazyn; TPM 2.0 gdy dostępny). Certyfikat 90 dni, wyłącznie `clientAuth`, SAN `urn:arnet:agent:{id}`; temat/rozszerzenia z CSR są ignorowane. mTLS w Caddy (`client_auth verify_if_given`, trust_pool = CA agentów), backend przy **każdym** żądaniu sprawdza odcisk SHA-256 certyfikatu w bazie → odwołanie działa od następnego żądania (< 60 s, bez cache). Nagłówek z odciskiem ufany tylko od adresu Caddy; Caddy zawsze go nadpisuje. Agent weryfikuje serwer (własne CA serwera i/lub pin SPKI), nie otwiera portów nasłuchujących. Od 0.5.0 przyjmuje tylko **podpisane** komendy (`self_update`, `wu_scan`/`wu_install`, `network_probe`, `collect_events`). Rate limit: enroll 10/min/IP, API agenta 120/min/IP. |
| **Hasła** | Argon2id (m=64 MiB, t=3, p=1), min. 12 znaków, hasło jednorazowe z wymuszoną zmianą. |
| **MFA** | TOTP (RFC 6238) **obowiązkowe** dla każdego konta, ochrona przed powtórzeniem kodu, 10 kodów odzyskiwania (HMAC), sekret TOTP szyfrowany AES-256-GCM kluczem `master_key`. |
| **Brute force** | Logowanie 5/min/IP, API 600/min/IP, blokada konta po 5 błędach na 15 min (+ alert w panelu). |
| **Sesje** | Ciasteczko `__Host-` (Secure, HttpOnly, SameSite=Strict), 8 h absolutnie / 15 min bezczynności, sesja pre-MFA 5 min, rotacja po MFA, unieważnienie przy zmianie hasła / reset MFA / wyłączeniu konta. |
| **CSRF** | Token synchronizujący (`X-CSRF-Token`) + weryfikacja `Origin` / `Sec-Fetch-Site`. |
| **RBAC** | `readonly` (podgląd MSP), `operator` (alerty, plany aktualizacji, wnioski o przywrócenie), `admin` (użytkownicy, allowlist, tokeny agentów, Nakivo, polityki, akceptacja przywracania, klienci/oddziały), `client` (podgląd **tylko** przypisanego tenanta / opcjonalnie jednego oddziału — bez operacji MSP). |
| **Operacje krytyczne** | Ponowny kod TOTP: allowlist, użytkownicy, tokeny, odwołanie agenta, poświadczenia Nakivo, polityka agentów, potwierdzenie planu aktualizacji, akceptacja/odrzucenie przywracania. |
| **Zasada czterech oczu** | Przywracanie wymaga akceptacji **dwóch różnych administratorów**, żaden nie może być wnioskodawcą. |
| **Okno serwisowe** | Instalacja aktualizacji i przywracanie tylko w oknie 20:00–02:00 (Europe/Warsaw), walidowane po stronie serwera. |
| **Audyt** | Tabela append-only, łańcuch hashy SHA-256 (`prev_hash ‖ kanoniczny JSON`), triggery blokujące UPDATE/DELETE/TRUNCATE, rola aplikacyjna ma tylko INSERT/SELECT. Weryfikacja: panel (Ustawienia → Audyt) lub `arnetctl audit-verify`. Eksport CSV. |
| **Baza danych** | Rozdział ról: `arnet_owner` (migracje, DDL) / `arnet_app` (aplikacja, bez DDL). PostgreSQL tylko w wewnętrznej sieci Docker (bez portu na hoście). |
| **Sekrety** | Generowane lokalnie (`openssl rand`), pliki 0400/0440 w `/opt/arnet/secrets`, przekazywane jako Docker secrets (nie w zmiennych środowiskowych). Hasło Nakivo — write-only, szyfrowane, nigdy nie zwracane przez API. Hasło admina wyświetlane tylko na terminalu, nie w logu. |
| **Kontenery** | `server`: distroless/static, użytkownik nonroot 65532, `read_only`, `cap_drop: ALL`, `no-new-privileges`, brak powłoki. Sieci wewnętrzne `proxy` / `backend` bez dostępu do Internetu. |
| **Nagłówki** | CSP `default-src 'self'` (bez inline JS), `frame-ancestors 'none'`, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `Permissions-Policy`. SPA nie używa `innerHTML` dla danych. |
| **Healthcheck** | `/healthz` dostępny tylko z loopback w kontenerze; Caddy zwraca 404 z zewnątrz. |
| **Kopie** | Szyfrowane (AES-256, PBKDF2 300 000 iteracji), klucz poza archiwum, suma kontrolna, retencja 14 dni. |

## Obowiązki administratora

1. Przechowuj `backup_passphrase` i kopię `master_key` **poza serwerem** (sejf haseł).
2. Ogranicz allowlist do stałych adresów (VPN/biuro), nie używaj szerokich zakresów.
3. Włącz `--firewall` lub zewnętrzny firewall (np. w chmurze) przed panelem.
4. Aktualizuj system (`unattended-upgrades`) i panel (nowe paczki).
5. Regularnie weryfikuj łańcuch audytu i testuj odtwarzanie kopii (`arnetctl restore` na serwerze testowym).
6. Konto break-glass: `arnetctl` wymaga roota na serwerze — chroń dostęp SSH (klucze, MFA).

## Znane ograniczenia wersji 0.5.0

- Agent: build w paczce **nie jest podpisany Authenticode** (podpis: `agent-windows/scripts/build.ps1 -SignThumbprint …`). MSI (WiX) przygotowany, niezbudowany na Linuksie.
- Komendy agentów (≥ 0.5.0) wymagają podpisu ECDSA P-256 (`command_sign.key`) + anti-replay nonce; paczki OTA wymagają ZIP.sig wydawcy.
- Odwołanie agenta działa w aplikacji (każde żądanie); Caddy nie sprawdza CRL — odwołany certyfikat nadal przejdzie handshake TLS, ale nie uzyska żadnej odpowiedzi poza 403.
- Klucz CA agentów i klucz podpisu komend leżą na serwerze panelu (Docker secrets 0400) — kompromitacja serwera pozwala wystawiać certyfikaty i komendy (agent nadal nie przyjmuje połączeń przychodzących).
- Konektor Nakivo: HTTP client z pinowaniem TLS; ścieżki API wymagają weryfikacji względem konkretnego Director przed produkcją.
- Portal klienta izoluje odczyty po `tenant_id` / `branch_id`; zapis operacji MSP jest blokowany RBAC (rola `client` = ranga readonly bez uprawnień operator/admin).
- Przywracanie przez Nakivo nadal wymaga zasady czterech oczu i okna serwisowego.
- Tryb `internal` TLS = certyfikat własnego CA — trzeba go zaimportować na stacjach administratorów.
- SIEM/eksport syslog, SSO (Entra ID), WebAuthn — w planie (F6/F7).
- Honesty (świadomie poza zakresem): zapis GPO na Domain Controller, oficjalny listing Google Play, kernel-mode WFP callout / pełny TLS MITM bez CA użytkownika, sniffer DPI line-rate. Odpowiedniki produktowe: lokalne LGPO/RSoP, `agent-android/` w repo, PAC+proxy+deny-default, UIA enrichment.
