#!/usr/bin/env bash
# Build agenta na Linux/macOS (wymaga .NET SDK 8): testy + self-contained win-x64 (single-file).
# Wynik: dist/ArNetAgent-<wersja>-win-x64/ (+ .zip, SHA256SUMS). MSI i podpis Authenticode — tylko na Windows (scripts/build.ps1).
set -euo pipefail
cd "$(dirname "$0")/.."
VER="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' src/ArNet.Agent/ArNet.Agent.csproj | head -1)"
OUT="dist/ArNetAgent-${VER}-win-x64"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
dotnet test tests/ArNet.Agent.Tests/ArNet.Agent.Tests.csproj -c Release
rm -rf "$OUT"
dotnet publish src/ArNet.Agent/ArNet.Agent.csproj -c Release -r win-x64 --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true \
  -p:DebugType=none -p:ContinuousIntegrationBuild=true -o "$OUT"
# PowerShell 5.1 needs UTF-8 BOM for .ps1; write explicitly so Linux packaging does not strip it.
mkdir -p "$OUT"
for name in Install-ArNetAgent.ps1 Uninstall-ArNetAgent.ps1 Set-UpdatePublisherKey.ps1; do
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "from pathlib import Path; bom=bytes.fromhex('efbbbf'); p=Path('scripts')/'$name'; d=p.read_bytes(); d=d[3:] if d.startswith(bom) else d; (Path('$OUT')/'$name').write_bytes(bom+d)"
  else
    # SDK container often has no python3 — printf BOM + body (strip CRLF safely)
    { printf '\xEF\xBB\xBF'; sed 's/\r$//' "scripts/$name"; } > "$OUT/$name"
  fi
done
cp README.md "$OUT/README-agent.md"
printf '%s' 'arnet-signed-update-v1' > "$OUT/update-format.txt"
# CA Caddy (TLS internal) — zawsze w paczce jako caddy-local-root.crt
CA_SRC="${ARNET_CADDY_ROOT_CRT:-}"
if [[ -z "$CA_SRC" || ! -f "$CA_SRC" ]]; then
  for cand in ./caddy-local-root.crt ./dist/caddy-local-root.crt; do
    [[ -f "$cand" ]] && CA_SRC="$cand" && break
  done
fi
[[ -n "$CA_SRC" && -f "$CA_SRC" ]] || {
  echo "BŁĄD: brak caddy-local-root.crt — ustaw ARNET_CADDY_ROOT_CRT albo umieść plik w agent-windows/ lub agent-windows/dist/" >&2
  exit 1
}
cp -f "$CA_SRC" "$OUT/caddy-local-root.crt"
echo "Dołączono CA serwera: $CA_SRC → $OUT/caddy-local-root.crt"
# Publiczny klucz wydawcy OTA (jeśli dostępny) — Install.ps1 / MSI instalują go lokalnie.
PUB_SRC="${ARNET_UPDATE_PUBLISHER_PEM:-}"
if [[ -z "$PUB_SRC" || ! -f "$PUB_SRC" ]]; then
  for cand in ./update-publisher.pem ./dist/update-publisher.pem ./public.pem; do
    [[ -f "$cand" ]] && PUB_SRC="$cand" && break
  done
fi
if [[ -n "$PUB_SRC" && -f "$PUB_SRC" ]]; then
  cp -f "$PUB_SRC" "$OUT/update-publisher.pem"
  cp -f "$PUB_SRC" "$OUT/update-publisher-data.pem"
  echo "Dołączono klucz wydawcy: $PUB_SRC → $OUT/update-publisher.pem"
else
  echo "Uwaga: brak update-publisher.pem — OTA będzie zablokowane do ręcznej instalacji klucza." >&2
fi
(cd "$OUT" && sha256sum ArNetAgent.exe *.ps1 caddy-local-root.crt update-publisher.pem 2>/dev/null > SHA256SUMS || sha256sum ArNetAgent.exe *.ps1 caddy-local-root.crt > SHA256SUMS)
(cd dist && rm -f "ArNetAgent-${VER}-win-x64.zip" "ArNetAgent-${VER}-win-x64.zip.sig" && (command -v zip >/dev/null && zip -r "ArNetAgent-${VER}-win-x64.zip" "ArNetAgent-${VER}-win-x64" || python3 -m zipfile -c "ArNetAgent-${VER}-win-x64.zip" "ArNetAgent-${VER}-win-x64"))
echo "OK: $OUT  (exe NIEPODPISANY — podpis Authenticode: scripts/build.ps1 -SignThumbprint … na Windows)"
