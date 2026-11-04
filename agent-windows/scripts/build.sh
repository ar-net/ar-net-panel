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
cp scripts/Install-ArNetAgent.ps1 scripts/Uninstall-ArNetAgent.ps1 "$OUT/"
cp README.md "$OUT/README-agent.md"
(cd "$OUT" && sha256sum ArNetAgent.exe *.ps1 > SHA256SUMS)
(cd dist && rm -f "ArNetAgent-${VER}-win-x64.zip" && python3 -m zipfile -c "ArNetAgent-${VER}-win-x64.zip" "ArNetAgent-${VER}-win-x64")
echo "OK: $OUT  (exe NIEPODPISANY — podpis Authenticode: scripts/build.ps1 -SignThumbprint … na Windows)"
