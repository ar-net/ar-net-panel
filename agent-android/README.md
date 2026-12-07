# Ar-Net Mobile Agent (Android)

Minimalny klient Kotlin / Jetpack Compose dla lekkiego MDM w panelu Ar-Net.

## API (publiczne, bez sesji panelu)

| Metoda | Ścieżka | Opis |
|--------|---------|------|
| POST | `/api/v1/mobile/public/enroll` | `enrollment_token`, metadane urządzenia |
| POST | `/api/v1/mobile/public/heartbeat` | `tenant_id`, `device_id` → `pending_commands` |
| POST | `/api/v1/mobile/public/commands/{id}/ack` | `status`: `done` \| `failed`, `result_message` |
| POST | `/api/v1/mobile/public/inventory/scan` | `tenant_id`, `device_id`, `barcode`, opcjonalnie `audit_label` |

Komendy z panelu: `lock`, `unlock`, `wipe`.

## Funkcje aplikacji

- **Rejestracja** — URL panelu + jednorazowy token.
- **Status** — tenant/device, ostatni heartbeat, liczba oczekujących komend.
- **Heartbeat** — pętla WorkManager (~60 s) lub wariant foreground (powiadomienie).
- **Inventory (0.2.0)** — skan kodu kreskowego kamerą (ML Kit) lub ręcznie → `POST /api/v1/mobile/public/inventory/scan` (match do assets tag/serial).
- **lock** — `DevicePolicyManager.lockNow()` (wymaga włączonego administratora urządzenia).
- **wipe** — dialog potwierdzenia, potem `wipeData(0)` jeśli admin aktywny.
- **unlock** — ack z informacją, że odblokowanie PIN nie jest wspierane bez Device Owner.

## Wymagania

- JDK 17+
- Android SDK (API 35) — Android Studio lub `sdkmanager`
- Urządzenie/emulator z API 26+

## Budowa

```bash
cd agent-android

# pierwszy raz: wrapper (jeśli brak gradlew)
gradle wrapper --gradle-version 8.9

# wskaż SDK (jeśli nie masz local.properties)
echo "sdk.dir=$HOME/Library/Android/sdk" > local.properties   # macOS
# echo "sdk.dir=$ANDROID_HOME" > local.properties             # Linux

./gradlew assembleDebug
```

APK: `app/build/outputs/apk/debug/app-debug.apk`

Instalacja na podłączonym urządzeniu:

```bash
./gradlew installDebug
```

## Użycie

1. W panelu wygeneruj token rejestracji mobilnej.
2. W aplikacji podaj bazowy URL panelu (np. `https://panel.example.com`, bez końcowego `/`).
3. Wklej token i zarejestruj urządzenie.
4. W zakładce **Status** włącz heartbeat i (dla lock/wipe) aktywuj **administratora urządzenia**.
5. Z panelu wyślij komendę — zostanie dostarczona przy następnym heartbeat.

## Uprawnienia

- `INTERNET` — komunikacja z API panelu.
- `POST_NOTIFICATIONS` — opcjonalne powiadomienie przy pętli foreground.

Lab: `network_security_config` zezwala na HTTP (np. lokalny panel). W produkcji używaj HTTPS.