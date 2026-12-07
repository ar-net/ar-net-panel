# Agent Windows i mTLS — faza F2 (Ar-Net Control Panel 0.2.0)

## 1. Przepływ

```
Admin (panel, TOTP) ──► token arnet-enr-… (jednorazowy, ≤ 24 h, w bazie tylko SHA-256)
Agent: klucz ECDSA P-256 (CNG/TPM, nieeksportowalny) + CSR
Agent ──HTTPS (bez certu)──► Caddy :9443 ──► POST /agent/v1/enroll {enrollment_token, csr_pem, hostname, machine_guid, os_version, agent_version}
                                           ◄── 201 {agent_id, cert_pem (90 dni), ca_chain_pem, heartbeat_interval_sec: 60}
Agent ──mTLS──► heartbeat co 60 s ±10 s, inventory (start + co 6 h), GET /commands, POST /telemetry, POST /renew (14 dni przed końcem)
Panel „Odwołaj” ──► agents.status=revoked + agent_certs.revoked_at ──► następne żądanie agenta: 403 agent_revoked → agent zatrzymuje się
```

Brak 3 heartbeatów (3 min) → `offline` + alert `agent_offline` (sprawdzane co 30 s); kolejny heartbeat → `active`, alert zamknięty.

## 2. Endpointy `/agent/v1` (port 9443; legacy 8443)

| Metoda | Ścieżka | mTLS | Opis |
|---|---|---|---|
| POST | `/enroll` | nie | token + CSR → certyfikat (10/min/IP) |
| POST | `/heartbeat` | tak | `{agent_version, uptime_sec, modules_status, hostname?, os_version?}` → `{status, commands_pending, renew_recommended, update_available:false, min_agent_version, …}` |
| POST | `/inventory` | tak | `{collected_at?, data:{hostname, os_version, agent_version, …}}` (≤ 1 MiB; 20 ostatnich migawek) |
| GET | `/commands` | tak | `{commands:[{id,type,payload,nonce,not_before,expires_at,signature}]}` — komendy `queued` → `delivered` |
| POST | `/commands/{id}/ack` / `/result` | tak | `running` / `succeeded|failed` + `exit_code`, `log_tail`, `details` |
| POST | `/telemetry` | tak | `{batch_id, inventory?, security_events[], system_errors[], patches[]?}`, `Content-Encoding: gzip` dozwolone, ≤ 8 MiB, idempotentne |
| POST | `/renew` | tak | `{csr_pem}` → nowy certyfikat (stary ważny do końca, oznaczony `superseded`) |
| GET | `/update-check` | tak | **F2: zawsze 204** (OTA — F5) |

Błędy: `{"error":{"code","message"}}` — m.in. `client_cert_required` (401), `unknown_certificate` (401), `certificate_expired` (401),
`agent_revoked` (403), `invalid_token` (401), `bad_csr` (400), `rate_limited` (429), `pki_not_configured` (503).

## 3. PKI

- CA: `/opt/arnet/pki/agent-ca.pem` (publiczny) + `/opt/arnet/secrets/agent_ca.key` (0400, uid 65532) — generowane przez `install.sh` (openssl, ECDSA P-256, 10 lat, `pathlen:0`).
- Certyfikaty agentów: 90 dni, `clientAuth`, `CN=arnet-agent-{id}`, SAN `urn:arnet:agent:{id}`, serial 128 bit. Tożsamość = **SHA-256 certyfikatu** (`agent_certs.fingerprint_sha256`).
- Podgląd: `sudo arnetctl agent-ca`. Kopia: CA jest w `arnetctl backup` (bez niej po odtworzeniu agenci muszą się zarejestrować ponownie).
- **Rotacja CA w F2** (po incydencie lub przed wygaśnięciem): odwołaj agentów, usuń `secrets/agent_ca.key` i `pki/agent-ca.pem`, uruchom `install.sh --yes` (wygeneruje nowe CA) i zarejestruj agentów nowymi tokenami. Rotacja z okresem przejściowym (dwa CA w trust_pool) — F6.

## 4. Caddy (mTLS)

```
servers :9443 { strict_sni_host insecure_off }          # primary; also configure :8443 legacy
default_sni <IP>                                          # tylko gdy --domain jest adresem IP
https://HOST:9443, https://HOST:8443 {
  tls … { protocols tls1.2 tls1.3; client_auth { mode verify_if_given; trust_pool file /etc/arnet/pki/agent-ca.pem } }
  @denied not remote_ip <ALLOWLIST AGENTÓW> → 403
  @nocert { not path /agent/v1/enroll; expression `{http.request.tls.client.fingerprint} in ["", "e3b0c442…"]` } → 401
  reverse_proxy server:8081 { header_up X-Arnet-Client-Cert-Fingerprint "{http.request.tls.client.fingerprint}" … }
}
```

Uwaga (zweryfikowane z Caddy 2.11.7): bez certyfikatu klienta placeholder `fingerprint` zwraca SHA-256 pustego ciągu (`e3b0c442…`), a nie pusty tekst —
dlatego matcher i backend traktują tę wartość jako „brak certyfikatu”. Nagłówek jest zawsze nadpisywany (klient nie może go podrobić), a backend ufa mu
tylko od adresu Caddy (`ARNET_TRUSTED_PROXIES`). Certyfikat z obcego CA jest odrzucany w handshake (`unknown ca`).

TLS 1.2 na 9443/8443: Windows Server 2019 / Windows 10 nie mają TLS 1.3 w SChannel. Panel (443) pozostaje TLS 1.3-only.

## 5. Weryfikacja serwera przez agenta

| Tryb TLS panelu | Parametry agenta |
|---|---|
| `acme` / `custom` (publiczne CA) | nic (magazyn zaufania Windows); opcjonalnie `ServerPin` = SPKI pośredniego/głównego CA |
| `internal` (Caddy) | `ServerCaFile` = `/opt/arnet/caddy-local-root.crt` **i** `ServerPin` = `sudo arnetctl server-pin` |

Pin = SHA-256 (hex) z DER SubjectPublicKeyInfo dowolnego certyfikatu w zweryfikowanym łańcuchu:
`openssl x509 -in caddy-local-root.crt -pubkey -noout | openssl pkey -pubin -outform der | sha256sum`.

## 6. Test bez Windows

```bash
# token (na serwerze):
TOKEN=$(sudo arnetctl agent token --tenant default --desc test)
# test z komputera Linux, którego adres jest w allowliście agentów (skrypt: /opt/arnet/tools/ lub tools/ w paczce;
# CA: kopia /opt/arnet/caddy-local-root.crt). Uwaga: uruchomiony NA serwerze łączy się przez Docker — Caddy widzi wtedy
# adres bramki sieci Docker, nie adres serwera.
./test-agent-enroll.sh --server https://HOST:9443 --token "$TOKEN" --cacert caddy-local-root.crt
#   → 201 enroll, 200 heartbeat, 200 inventory, 200 commands, 200 telemetry, 204 update-check; agent widoczny w panelu (online)
sudo arnetctl agent revoke --id <agent_id>
./test-agent-enroll.sh --server https://HOST:9443 --cacert caddy-local-root.crt   # ponownie (ten sam katalog ./agent-sim) → 403 agent_revoked
```

Ręcznie (curl): `curl --cert agent.crt --key agent.key --cacert ca.crt https://HOST:9443/agent/v1/heartbeat -d '{}'`.
Bez certyfikatu: `401 client_cert_required`. Agent .NET działa też na Linuksie (tryb deweloperski, klucz w pliku 0600) —
`ARNET_AGENT_SERVER_URL=… ARNET_AGENT_ENROLL_TOKEN=… ARNET_AGENT_SERVER_CA_FILE=… dotnet run --project agent-windows/src/ArNet.Agent`.

## 7. Podpis Authenticode (wymagany produkcyjnie)

1. Certyfikat **Code Signing** (OV/EV) z kluczem na tokenie/HSM (wymóg CA/B Forum od 2023), zainstalowany w magazynie użytkownika budującego.
2. Na Windows z .NET SDK 8 i Windows SDK (signtool): `.\agent-windows\scripts\build.ps1 -SignThumbprint <SHA1 certu> -Msi`
   — podpisuje `ArNetAgent.exe` i `ArNetAgent-<wersja>-x64.msi` (SHA-256, znacznik czasu RFC 3161), weryfikuje `signtool verify /pa`.
3. `Install-ArNetAgent.ps1` ostrzega, gdy exe nie ma ważnego podpisu. OTA (self_update) używa podpisanego ZIP + lokalnego klucza wydawcy.

## 8. Co jest stubem / TODO

- `update-check` = 204; artefakty i wyniki OTA — F5 (`internal/agentupdate`).
- Komendy: brak podpisów Ed25519 i okien serwisowych po stronie agenta — F5; agent F2 wykonuje tylko `collect_inventory`, pozostałe zwraca jako `failed (unsupported)`.
- Telemetria: serwer przyjmuje zdarzenia, ale agent F2 ich nie zbiera (kolektor Event Log — F3).
- MSI (WiX v5): `.\scripts\build.ps1 -Msi` na Windows — osadza `caddy-local-root.crt`, instaluje do `C:\Program Files\ArNet\Agent`, parametry `SERVER_URL` / `ENROLL_TOKEN` / `SERVER_PIN` / `USE_TPM` / opcjonalnie `SERVER_CA_FILE`. Panel serwuje MSI jako `/api/v1/agent-packages/latest.msi` (OTA nadal używa ZIP).
