#!/usr/bin/env bash
# Build Windows agent ZIP + MSI entirely on Linux (.NET 8 SDK + WiX 5).
# Usage:
#   ./scripts/build-linux.sh
#   ARNET_PANEL_URL=https://panel.example:8443 ./scripts/build-linux.sh
#   SKIP_MSI=1 ./scripts/build-linux.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PANEL_URL="${ARNET_PANEL_URL:-https://panel.kolbaskowo.local:8443}"
PANEL_PIN="${ARNET_SERVER_PIN:-}"
SKIP_MSI="${SKIP_MSI:-0}"
SKIP_TESTS="${SKIP_TESTS:-0}"
CADDY_CRT="${ARNET_CADDY_ROOT_CRT:-}"
PUB_PEM="${ARNET_UPDATE_PUBLISHER_PEM:-}"

ver="$(python3 - <<'PY'
import re, pathlib
t = pathlib.Path("src/ArNet.Agent/ArNet.Agent.csproj").read_text(encoding="utf-8")
m = re.search(r"<Version>([^<]+)</Version>", t)
print(m.group(1) if m else "0.0.0")
PY
)"
out="dist/ArNetAgent-${ver}-win-x64"
embed_dir="src/ArNet.Agent/Embedded"
helper_stage="$(mktemp -d /tmp/arnet-helper-XXXXXX)"

export DOTNET_CLI_TELEMETRY_OPTOUT=1
export EnableWindowsTargeting=true

echo "==> Version ${ver}"
echo "==> Publish RemoteHelper (win-x64)"
mkdir -p "$embed_dir"
dotnet publish src/ArNet.RemoteHelper/ArNet.RemoteHelper.csproj -c Release -r win-x64 --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true -p:DebugType=none -p:EnableWindowsTargeting=true \
  -o "$helper_stage"
cp -f "$helper_stage/ArNetRemoteHelper.exe" "$embed_dir/ArNetRemoteHelper.exe"
rm -rf "$helper_stage"
echo "Prepared Embedded/ArNetRemoteHelper.exe"

echo "==> Publish AgentTray (win-x64)"
tray_stage="$(mktemp -d /tmp/arnet-tray-XXXXXX)"
dotnet publish src/ArNet.AgentTray/ArNet.AgentTray.csproj -c Release -r win-x64 --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true -p:DebugType=none -p:EnableWindowsTargeting=true \
  -o "$tray_stage"
cp -f "$tray_stage/ArNetAgentTray.exe" "$embed_dir/ArNetAgentTray.exe"
rm -rf "$tray_stage"
echo "Prepared Embedded/ArNetAgentTray.exe"

if [[ "$SKIP_TESTS" != "1" ]]; then
  echo "==> Tests"
  dotnet test tests/ArNet.Agent.Tests/ArNet.Agent.Tests.csproj -c Release
fi

echo "==> Publish Agent (win-x64)"
rm -rf "$out"
mkdir -p dist
dotnet publish src/ArNet.Agent/ArNet.Agent.csproj -c Release -r win-x64 --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true -p:DebugType=none -p:EnableWindowsTargeting=true \
  -o "$out"
cp -f "$embed_dir/ArNetRemoteHelper.exe" "$out/ArNetRemoteHelper.exe"
cp -f "$embed_dir/ArNetAgentTray.exe" "$out/ArNetAgentTray.exe"
if [[ -f assets/arnet-agent.ico ]]; then
  cp -f assets/arnet-agent.ico "$out/arnet-agent.ico"
fi

for name in Install-ArNetAgent.ps1 Uninstall-ArNetAgent.ps1 Set-UpdatePublisherKey.ps1; do
  # UTF-8 BOM for Windows PowerShell 5.1
  python3 - <<PY
from pathlib import Path
text = Path("scripts/$name").read_text(encoding="utf-8")
Path("$out/$name").write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
PY
done
cp -f README.md "$out/README-agent.md"
printf 'arnet-signed-update-v1' > "$out/update-format.txt"

ca=""
for cand in "$CADDY_CRT" ./caddy-local-root.crt ./dist/caddy-local-root.crt; do
  if [[ -n "$cand" && -f "$cand" ]]; then ca="$cand"; break; fi
done
[[ -n "$ca" ]] || { echo "Missing caddy-local-root.crt" >&2; exit 1; }
cp -f "$ca" "$out/caddy-local-root.crt"

pub=""
for cand in "$PUB_PEM" ./update-publisher.pem ./dist/update-publisher.pem ./public.pem; do
  if [[ -n "$cand" && -f "$cand" ]]; then pub="$cand"; break; fi
done
if [[ -n "$pub" ]]; then
  cp -f "$pub" "$out/update-publisher.pem"
  # Distinct path for WiX DATADIR component (same bytes as update-publisher.pem).
  cp -f "$pub" "$out/update-publisher-data.pem"
else
  echo "WARN: missing update-publisher.pem" >&2
fi

printf '%s' "$PANEL_URL" > "$out/install-defaults.url"
if [[ -z "$PANEL_PIN" ]]; then
  for pinFile in server-pin.txt dist/server-pin.txt "$out/server-pin.txt"; do
    if [[ -f "$pinFile" ]]; then PANEL_PIN="$(tr -d '\r\n' < "$pinFile")"; break; fi
  done
fi
if [[ -n "$PANEL_PIN" ]]; then
  printf '%s' "$PANEL_PIN" > "$out/install-defaults.pin"
fi

zip_path="dist/ArNetAgent-${ver}-win-x64.zip"
rm -f "$zip_path"
( cd "$out" && zip -qr "../ArNetAgent-${ver}-win-x64.zip" . )
echo "ZIP: $zip_path ($(stat -c%s "$zip_path") bytes)"

if [[ "$SKIP_MSI" != "1" ]]; then
  # WiX 5 CLI is Windows-only; on Linux build via Wine Docker image (jkroepke/wixtoolset).
  # Cabinet compression must be mszip (Wine does not support LZX).
  WIX_IMAGE="${ARNET_WIX_IMAGE:-jkroepke/wixtoolset}"
  root_abs="$(realpath .)"
  publish_in="/src/dist/ArNetAgent-${ver}-win-x64/"
  msi_dest="dist/ArNetAgent-${ver}-x64.msi"
  echo "==> MSI via ${WIX_IMAGE} PublishDir=${publish_in}"

  define_args=(
    -d "ProductVersion=${ver}"
    -d "PublishDir=${publish_in}"
    -d "DefaultServerUrl=${PANEL_URL}"
    -d "DefaultServerPin=${PANEL_PIN}"
  )
  if [[ -f "${out}/update-publisher.pem" ]]; then
    define_args+=(-d "IncludePublisherKey=1")
  fi

  wix_cmd=(
    wix build installer/Package.wxs installer/AgentConfigDlg.wxs
    -arch x64
    -ext WixToolset.Util.wixext
    -ext WixToolset.UI.wixext
    -dcl mszip
    -o "/src/${msi_dest}"
    "${define_args[@]}"
  )

  run_wix_docker() {
    local docker_bin="$1"
    shift
    "$docker_bin" run --rm -v "${root_abs}:/src" -w /src "$WIX_IMAGE" "$@"
  }

  if [[ -n "${ARNET_DOCKER:-}" ]]; then
    # Caller-provided wrapper, e.g. ARNET_DOCKER='sudo docker'
    # shellcheck disable=SC2086
    $ARNET_DOCKER run --rm -v "${root_abs}:/src" -w /src "$WIX_IMAGE" "${wix_cmd[@]}"
  elif docker info >/dev/null 2>&1; then
    run_wix_docker docker "${wix_cmd[@]}"
  elif command -v sg >/dev/null 2>&1 && sg docker -c 'docker info' >/dev/null 2>&1; then
    sg docker -c "docker run --rm -v $(printf '%q' "${root_abs}"):/src -w /src $(printf '%q' "$WIX_IMAGE") $(printf '%q ' "${wix_cmd[@]}")"
  else
    sudo docker run --rm -v "${root_abs}:/src" -w /src "$WIX_IMAGE" "${wix_cmd[@]}"
  fi

  [[ -f "$msi_dest" ]] || { echo "MSI not found after WiX Docker build" >&2; exit 1; }
  echo "MSI: $msi_dest ($(stat -c%s "$msi_dest") bytes)"
fi

echo "==> SHA256"
sha256sum "$out"/ArNetAgent.exe "$zip_path" dist/ArNetAgent-${ver}-x64.msi 2>/dev/null || true

# Optional: install into panel downloads and refresh stable/latest names.
# Example: ARNET_DOWNLOADS_DIR=/opt/arnet/downloads ARNET_UPDATE_PUBLISHER_KEY=... ./scripts/build-linux.sh
DOWNLOADS_DIR="${ARNET_DOWNLOADS_DIR:-}"
if [[ -n "$DOWNLOADS_DIR" && -d "$DOWNLOADS_DIR" ]]; then
  echo "==> Install into ${DOWNLOADS_DIR}"
  install -m 0644 "$zip_path" "${DOWNLOADS_DIR}/ArNetAgent-${ver}-win-x64.zip"
  install -m 0644 "$zip_path" "${DOWNLOADS_DIR}/ArNetAgent-win-x64.zip"
  if [[ -f "dist/ArNetAgent-${ver}-x64.msi" ]]; then
    install -m 0644 "dist/ArNetAgent-${ver}-x64.msi" "${DOWNLOADS_DIR}/ArNetAgent-${ver}-x64.msi"
    install -m 0644 "dist/ArNetAgent-${ver}-x64.msi" "${DOWNLOADS_DIR}/ArNetAgent-x64.msi"
    ln -sfn "ArNetAgent-${ver}-x64.msi" "${DOWNLOADS_DIR}/ArNetAgent-latest-x64.msi"
  fi
  PUB_KEY="${ARNET_UPDATE_PUBLISHER_KEY:-}"
  if [[ -z "$PUB_KEY" && -d /opt/arnet/secrets/update-publisher ]]; then
    PUB_KEY="$(ls /opt/arnet/secrets/update-publisher/* 2>/dev/null | head -1 || true)"
  fi
  if [[ -n "$PUB_KEY" && -f "$PUB_KEY" ]]; then
    openssl dgst -sha256 -sign "$PUB_KEY" -out "${DOWNLOADS_DIR}/ArNetAgent-${ver}-win-x64.zip.sig" \
      "${DOWNLOADS_DIR}/ArNetAgent-${ver}-win-x64.zip"
    install -m 0644 "${DOWNLOADS_DIR}/ArNetAgent-${ver}-win-x64.zip.sig" \
      "${DOWNLOADS_DIR}/ArNetAgent-win-x64.zip.sig"
    ln -sfn "ArNetAgent-${ver}-win-x64.zip.sig" "${DOWNLOADS_DIR}/ArNetAgent-latest-win-x64.zip.sig"
  fi
  ln -sfn "ArNetAgent-${ver}-win-x64.zip" "${DOWNLOADS_DIR}/ArNetAgent-latest-win-x64.zip"
  touch "${DOWNLOADS_DIR}/ArNetAgent-${ver}-win-x64.zip" \
        "${DOWNLOADS_DIR}/ArNetAgent-${ver}-win-x64.zip.sig" 2>/dev/null || true
  echo "Updated latest -> ${ver}"
fi

echo "OK: $out"
