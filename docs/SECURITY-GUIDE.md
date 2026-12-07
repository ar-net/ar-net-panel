# Instrukcja bezpieczeństwa — Ar-Net Control Panel

**Wersja:** panel ≥ 0.14.x · agent ≥ 0.12.x  
**Odbiorca:** administrator MSP odpowiedzialny za hardening i sekrety  
**Rozszerzenie techniczne:** [SECURITY.md](../SECURITY.md) · PKI agentów: [AGENT-F2.md](AGENT-F2.md)

Zgłaszanie podatności: `security@ar-net.info` (). Nie publikuj exploitów przed poprawką.

---

## 1. Zasada ogólna

Panel ma wgląd w bezpieczeństwo, Activity i kopie wielu klientów. Przejęcie panelu = ryzyko dla wszystkich tenantów. Dlatego:

1. Minimalna ekspozycja sieciowa (allowlist)  
2. Obowiązkowe MFA (TOTP)  
3. Rozdział ról RBAC  
4. Niezmienialny audyt  
5. Potwierdzanie operacji krytycznych kodem TOTP  
6. Agenci tylko wychodząco (mTLS), bez otwartych portów na hoście

---

## 2. Allowlista IP

Dwie niezależne warstwy (obie muszą przepuścić adres):

| Warstwa | Konfiguracja | Zachowanie |
|---|---|---|
| Caddy | `ARNET_ALLOWLIST_CIDRS` (panel 443), `ARNET_AGENT_ALLOWLIST_CIDRS` (9443/8443) | `remote_ip` → 403 |
| Aplikacja | *Ustawienia → Allowlist* | Fail-closed: pusta lista / błąd DB = odmowa |

- Prefiksy szersze niż `/8` IPv4 / `/16` IPv6 — odrzucane.  
- Ochrona przed odcięciem własnego IP w UI.  
- `X-Real-IP` ufany wyłącznie od zaufanego proxy (Caddy).  
- Docker omija INPUT — użyj `--firewall` (DOCKER-USER) lub firewall chmurowy. SSH nie jest ruszany.

Break-glass: `sudo arnetctl allowlist add --cidr …`.

---

## 3. TLS i mTLS

| Powierzchnia | Wymaganie |
|---|---|
| Panel :443 | TLS **1.3**, HSTS, CSP, `frame-ancestors 'none'` |
| Agenci :9443 (legacy :8443) | TLS **1.2+**, **mTLS** (CA agentów), allowlista agentów |

### Rejestracja agenta

1. Jednorazowy token **lub** klucz `AR-…` + CSR (ECDSA P-256)  
2. Certyfikat klienta 90 dni, wyłącznie `clientAuth`  
3. Tożsamość = SHA-256 certyfikatu w bazie; odwołanie → 403 od następnego żądania  
4. Agent weryfikuje serwer: publiczne CA **lub** `ServerCaFile` + `ServerPin` (tryb `internal`)

Klucz prywatny agenta: CNG magazyn maszynowy; TPM 2.0 gdy dostępny (nieeksportowalny).

Komendy z panelu: podpis ECDSA P-256 (`command_sign.key`) + anti-replay (nonce / not_before / expires).

---

## 4. Role (RBAC)

| Rola | Typowy zakres |
|---|---|
| `readonly` | Podgląd MSP |
| `operator` | Alerty, plany aktualizacji, wnioski restore, operacje dzienne |
| `admin` | Użytkownicy, allowlist, tokeny/licencje, połączenie API Nakivo (odczyt), polityki, klienci |
| `client` | Podgląd **tylko** swojego tenanta / oddziału; bez operacji MSP |

Sesja: cookie `__Host-` (Secure, HttpOnly, SameSite=Strict), 8 h absolutnie / 15 min idle; rotacja po MFA. CSRF: `X-CSRF-Token` + Origin.

---

## 5. TOTP (MFA)

- Obowiązkowe przy **każdym** koncie.  
- Sekret w bazie: AES-256-GCM (`master_key` / secretbox).  
- 10 kodów odzyskiwania (HMAC) — pokazywane raz.  
- Ponowny kod przy: allowliście, użytkownikach, tokenach, odwołaniu agenta, rotacji `AR-…`, polityce agentów, planach aktualizacji.  
- Logowanie: **konta panelu nie są blokowane** (0.15.6) — bez lockoutu po złych hasłach/TOTP.  
- Rate limit 5/min/IP dotyczy tylko **nieznanych** e-maili (ogranicza szum / enumerację).  
- Historycznie lockout 5×/15 min służył ochronie przed brute-force; wyłączony na życzenie operatorskie.

Reset: `arnetctl admin reset-mfa` / `reset-password --force` / `unlock`.
Update/restart **never** rewrites `password_hash` (DB guard + install assert). Smoke/deploy scripts must not call `reset-password` or raw `UPDATE users SET password_hash`.

---

## 6. Secretbox / klucze na serwerze

Pliki w `/opt/arnet/secrets/` (0400/0440), przekazywane jako Docker secrets — **nie** w zmiennych środowiskowych w plaintext do logów.

| Sekret | Zastosowanie |
|---|---|
| `master_key` | AES — TOTP, hasła konektorów, **`license_key_enc`** (klucze `AR-…`) |
| `agent_ca.key` + `pki/agent-ca.pem` | CA mTLS agentów (ECDSA P-256, 10 lat) |
| `command_sign.key` | Podpis komend do agentów |
| `backup_passphrase` | Szyfrowanie archiwów `arnetctl backup` |
| Hasła DB | `arnet_owner` (DDL) / `arnet_app` (bez DDL) |

**Obowiązki:**

1. Trzymaj `backup_passphrase` i kopię `master_key` **poza serwerem** (sejf haseł).  
2. Bez `master_key` nie odszyfrujesz TOTP ani zapisanych kluczy licencji.  
3. Bez CA agentów po restore — agenci muszą się zarejestrować ponownie (CA jest w backupie).  
4. Rotate klucza `AR-…` unieważnia stary plaintext przy nowych enrollach; hash w DB.

Podgląd klucza produktu: wyłącznie admin + TOTP → reveal (plaintext tylko w odpowiedzi, nie w listach).

---

## 7. Audyt

- Tabela append-only, łańcuch SHA-256 (`prev_hash ‖ kanoniczny JSON`).  
- Triggery blokują UPDATE/DELETE/TRUNCATE.  
- Weryfikacja: UI *Ustawienia → Audyt* lub `sudo arnetctl audit-verify`.  
- Eksport CSV.

---

## 8. Operacje krytyczne i cztery oczy

| Operacja | Kontrola |
|---|---|
| Allowlist / użytkownicy / tokeny / revoke | TOTP |
| Rotate `LICENSE_KEY` | TOTP |
| Nakivo restore | Później (MVP = tylko podgląd statusu kopii) |
| Instalacja WU / restore | Okno serwisowe walidowane serwerem |

---

## 9. Checklist hardeningu

- [ ] Allowlista panelu = VPN/biuro (wąskie CIDR)  
- [ ] `--firewall` lub równoważny filtr przed Dockerem  
- [ ] TLS `acme`/`custom` w produkcji publicznej; `internal` tylko LAN + import CA  
- [ ] MFA wymuszone; kody odzyskiwania offline  
- [ ] `unattended-upgrades` na Ubuntu; aktualizacje paczki panelu  
- [ ] Regularny `arnetctl audit-verify` + test `restore` na stagingu  
- [ ] Authenticode na MSI/EXE agenta (`-SignThumbprint`)  
- [ ] OTA tylko z podpisem wydawcy; klucz prywatny wydawcy **offline**  
- [ ] SSH: klucze + MFA; ograniczenie konta break-glass  

---

## 10. Znane ograniczenia (uczciwość)

- Odwołany cert agenta: Caddy może przepuścić handshake; aplikacja zwraca 403 (brak CRL w Caddy).  
- Kompromitacja serwera panelu = możliwość wystawiania certów i komend (agent nadal nie nasłuchuje).  
- SSO / WebAuthn / SIEM syslog export — w planie.  
- Honesty Out (GPO DC, kernel MITM, DPI sniffer, Play Store) — [FEATURE-MATRIX.md](FEATURE-MATRIX.md).

Pełny model zagrożeń: [SECURITY.md](../SECURITY.md).
