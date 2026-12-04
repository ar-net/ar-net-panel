# Mapowanie wymagań bezpieczeństwa (orientacyjne)

| Wymaganie | NIS2 / KSC (art. 21) | ISO 27001:2022 (Zał. A) | Implementacja |
|---|---|---|---|
| Kontrola dostępu, MFA | 21(2)(i),(j) | 5.15, 5.17, 8.5 | TOTP obowiązkowe, RBAC (w tym rola `client` z izolacją tenanta), re-auth TOTP |
| Rejestrowanie zdarzeń | 21(2)(b) | 8.15, 8.16 | audyt append-only z łańcuchem hashy |
| Ochrona sieci | 21(2)(e) | 8.20, 8.22 | allowlist 2 warstwy, sieci wewnętrzne, DOCKER-USER |
| Kryptografia | 21(2)(h) | 8.24 | TLS 1.3, Argon2id, AES-256-GCM, szyfrowane kopie |
| Ciągłość działania, kopie | 21(2)(c) | 8.13, 5.30 | backup panelu, monitoring RPO Nakivo, planer przywracania z 4 oczami |
| Zarządzanie podatnościami | 21(2)(e) | 8.8 | brakujące KB, plany aktualizacji w oknie serwisowym |
| Zarządzanie zmianą | 21(2)(e) | 8.32 | plany wymagają potwierdzenia TOTP, audyt każdej zmiany |

Mapowanie ma charakter pomocniczy i nie stanowi opinii prawnej.
