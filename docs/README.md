# Dokumentacja Ar-Net Control Panel

**Wersja produktu:** panel ≥ **0.15.12** · agent Windows ≥ **0.13.5**  
**Marka:** Ar-Net / ArNet Control Panel ()

Komplet instrukcji operacyjnych — od instalacji serwera, przez wdrożenie agentów, po codzienną administrację MSP i scenariusze „jak zrobić X”.

---

## Ścieżka onboarding (od zera)

Czytaj w tej kolejności przy pierwszym wdrożeniu:

| Krok | Dokument | Cel |
|:---:|---|---|
| 1 | [INSTALL-GUIDE.md](INSTALL-GUIDE.md) | Wymagania, Docker Compose, TLS/Caddy, pierwsze logowanie, TOTP, allowlista IP |
| 2 | [SECURITY-GUIDE.md](SECURITY-GUIDE.md) | Model bezpieczeństwa: mTLS, role, sekrety, obowiązki admina |
| 3 | [AGENT-INSTALL.md](AGENT-INSTALL.md) | MSI/ZIP per klient, klucz `AR-…`, enroll, weryfikacja w panelu |
| 4 | [USER-GUIDE.md](USER-GUIDE.md) | **Instrukcja użytkownika** — mapa modułów (operator / client) |
| 5 | [ADMIN-GUIDE.md](ADMIN-GUIDE.md) | Podręcznik administratora — wszystkie moduły konsoli |
| 6 | [HOWTO.md](HOWTO.md) | Krótkie scenariusze (dodać klienta, mapa, raport, QR, HelpDesk…) |

Potem — według potrzeby: katalog funkcji, macierz statusów, skrypty, architektura.

---

## Spis treści

### Podręczniki (instrukcje produktowe)

| Dokument | Opis |
|---|---|
| [INSTALL-GUIDE.md](INSTALL-GUIDE.md) | **Instrukcja instalacji** panelu (serwer Ubuntu + Compose) |
| [AGENT-INSTALL.md](AGENT-INSTALL.md) | **Instalacja agenta** Windows (LICENSE_KEY / legacy token) |
| [USER-GUIDE.md](USER-GUIDE.md) | **Instrukcja użytkownika** (mapa modułów, HelpDesk, raporty) |
| [board-bulletin/](board-bulletin/) | Wizualizacje sprzedażowe (RTF generowany lokalnie, nie w git) |
| [ADMIN-GUIDE.md](ADMIN-GUIDE.md) | **Podręcznik administratora** (klienci, licencje, agenci, mapa, Users, HD, DG, raporty…) |
| [HOWTO.md](HOWTO.md) | **Scenariusze „jak zrobić X”** |
| [SECURITY-GUIDE.md](SECURITY-GUIDE.md) | **Instrukcja bezpieczeństwa** |

### Katalog i status funkcji

| Dokument | Opis |
|---|---|
| [FUNKCJE.md](FUNKCJE.md) | Katalog funkcji wg modułów (opis biznesowy) |
| [FEATURE-MATRIX.md](FEATURE-MATRIX.md) | Macierz OK / Partial / Out + wskazówki API/UI |
| [FEATURE-AUDIT.md](FEATURE-AUDIT.md) | Audyt pokrycia funkcji |
| [PRODUKT.md](PRODUKT.md) | Dokumentacja operatorska (moduł → trasa SPA) |
| [SCRIPTS.md](SCRIPTS.md) | Biblioteka skryptów remote cmd/PowerShell |

### Techniczne / zgodność

| Dokument | Opis |
|---|---|
| [ARCHITEKTURA.md](ARCHITEKTURA.md) | ADR, komponenty, przepływy |
| [AGENT-F2.md](AGENT-F2.md) | Agent: mTLS, PKI, endpointy `/agent/v1` |
| [ZGODNOSC.md](ZGODNOSC.md) | Mapowanie NIS2 / ISO 27001 |
| [AUDYT-FUNKCJONALNY.md](AUDYT-FUNKCJONALNY.md) | Protokół weryfikacji API/UI |
| [CHANGELOG.md](CHANGELOG.md) | Historia zmian (EN/PL mieszane — konwencja changelog) |

### Poza `docs/` (repo root)

| Dokument | Opis |
|---|---|
| [../INSTALL.md](../INSTALL.md) | Pełna instrukcja instalacji (flagi `install.sh`, `arnetctl`, natywny) |
| [../SECURITY.md](../SECURITY.md) | Model zagrożeń i warstwy ochrony (techniczny) |
| [../README.md](../README.md) | Szybki start paczki |
| [../agent-windows/README.md](../agent-windows/README.md) | Budowa i parametry agenta Windows |
| [../website/arnet/](../website/arnet/) | Oferta WWW (osobny produkt, nie w Docker Compose panelu) |

**Publicznie w panelu (bez logowania):** `/dokumentacja` · `/changelog`.

---

## Konwencje

- Trasy SPA: `#/…` (np. `#/agenci`, `#/o-programie`).
- API panelu: `/api/v1/…` (sesja + CSRF); API agentów: `https://HOST:9443/agent/v1/…` (mTLS).
- Role: `admin` · `operator` · `readonly` · `client` (portal klienta).
- **Poza zakresem** — sekcje „Out of scope” w podręcznikach i w [FEATURE-MATRIX.md](FEATURE-MATRIX.md); nie obiecujemy funkcji marketingowych spoza monorepo.
