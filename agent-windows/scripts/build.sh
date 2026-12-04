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
for name in Install-ArNetAgent.ps1 Uninstall-ArNetAgent.ps1 Set-UpdatePublisherKey.ps1; do
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "from pathlib import Path; p=Path('scripts')/'$name'; d=p.read_bytes(); d=d[3:] if d.startswith(b'\\xef\\xbb\\xbf') else d; Path('$OUT').mkdir(parents=True, exist_ok=True); (Path('$OUT')/'$name').write_bytes(b'\\xef\\xbb\\xbf'+d)"
  else
    cp "scripts/$name" "$OUT/"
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
(cd "$OUT" && sha256sum ArNetAgent.exe *.ps1 caddy-local-root.crt > SHA256SUMS)
(cd dist && rm -f "ArNetAgent-${VER}-win-x64.zip" "ArNetAgent-${VER}-win-x64.zip.sig" && (command -v zip >/dev/null && zip -r "ArNetAgent-${VER}-win-x64.zip" "ArNetAgent-${VER}-win-x64" || python3 -m zipfile -c "ArNetAgent-${VER}-win-x64.zip" "ArNetAgent-${VER}-win-x64"))
echo "OK: $OUT  (exe NIEPODPISANY — podpis Authenticode: scripts/build.ps1 -SignThumbprint … na Windows)"
