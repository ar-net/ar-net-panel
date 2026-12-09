#!/usr/bin/env bash
# Build Windows agent ZIP + MSI entirely on Linux (.NET 8 SDK + WiX 5).
# Usage:
#   ./scripts/build-linux.sh
#   ARNET_PANEL_URL=https://panel.example:9443 ./scripts/build-linux.sh
#   SKIP_MSI=1 ./scripts/build-linux.sh
set -euo pipefail
cd "$(dirname "$0")/.."
# Prefer Microsoft SDK with WindowsDesktop on MDR (see /opt/arnet/build/dotnet-windowsdesktop.env).
if [[ -f /opt/arnet/build/dotnet-windowsdesktop.env ]]; then
  # shellcheck disable=SC1091
  source /opt/arnet/build/dotnet-windowsdesktop.env
fi

PANEL_URL="${ARNET_PANEL_URL:-https://panel.kolbaskowo.local:9443}"
# PIN POLICY: SHA-256 SPKI of the Caddy *local ROOT* (caddy-local-root.crt) — stable for years.
# NEVER pin the leaf on :9443 (Caddy "tls internal" rotates leaf keys ~every 12h).
# NEVER auto-probe live :9443 for the pin. Source: env → install-defaults.pin → compute from CA file.
PANEL_PIN="${ARNET_SERVER_PIN:-${ARNET_AGENT_SERVER_PIN:-}}"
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
# Ubuntu's distro SDK often lacks Microsoft.NET.Sdk.WindowsDesktop (WinForms). Prefer a full
# Microsoft SDK when present; otherwise reuse a previously built Embedded/ArNetAgentTray.exe
# so MDR production builds can still complete on Linux.
tray_stage="$(mktemp -d /tmp/arnet-tray-XXXXXX)"
if dotnet publish src/ArNet.AgentTray/ArNet.AgentTray.csproj -c Release -r win-x64 --self-contained true \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true -p:DebugType=none -p:EnableWindowsTargeting=true \
  -o "$tray_stage"; then
  cp -f "$tray_stage/ArNetAgentTray.exe" "$embed_dir/ArNetAgentTray.exe"
  echo "Prepared Embedded/ArNetAgentTray.exe"
else
  if [[ -f "$embed_dir/ArNetAgentTray.exe" ]]; then
    echo "WARN: AgentTray publish failed (likely missing WindowsDesktop SDK) — reusing existing Embedded/ArNetAgentTray.exe" >&2
  else
    echo "ERROR: AgentTray publish failed and Embedded/ArNetAgentTray.exe is missing." >&2
    echo "Install Microsoft .NET 8 SDK with WindowsDesktop targeting pack, or copy a built tray exe into Embedded/." >&2
    rm -rf "$tray_stage"
    exit 1
  fi
fi
rm -rf "$tray_stage"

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
  for pinFile in server-pin.txt dist/server-pin.txt "$out/server-pin.txt" \
      "${ARNET_DOWNLOADS_DIR:-}/install-defaults.pin" /opt/arnet/downloads/install-defaults.pin; do
    if [[ -n "$pinFile" && -f "$pinFile" ]]; then PANEL_PIN="$(tr -d '\r\n' < "$pinFile")"; break; fi
  done
fi
if [[ -z "$PANEL_PIN" && -n "$ca" && -f "$ca" ]]; then
  PANEL_PIN="$(ARNET_CA_FILE="$ca" python3 - <<'PY'
import hashlib, os
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
c = x509.load_pem_x509_certificate(open(os.environ["ARNET_CA_FILE"], "rb").read())
print(hashlib.sha256(c.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest())
PY
)"
  echo "PANEL_PIN derived from CA root SPKI ($ca)"
fi
if [[ -n "$PANEL_PIN" ]]; then
  printf '%s' "$PANEL_PIN" > "$out/install-defaults.pin"
else
  echo "WARN: no PANEL_PIN (set ARNET_SERVER_PIN to Caddy local ROOT SPKI)" >&2
fi

zip_path="dist/ArNetAgent-${ver}-win-x64.zip"
rm -f "$zip_path"
if command -v zip >/dev/null 2>&1; then
  ( cd "$out" && zip -qr "../ArNetAgent-${ver}-win-x64.zip" . )
else
  echo "WARN: zip(1) missing — using python zipfile" >&2
  python3 - <<PY
import zipfile, pathlib
root = pathlib.Path("$out")
with zipfile.ZipFile("$zip_path", "w", compression=zipfile.ZIP_DEFLATED) as z:
    for p in sorted(root.rglob("*")):
        if p.is_file():
            z.write(p, p.relative_to(root).as_posix())
PY
fi
echo "ZIP: $zip_path ($(stat -c%s "$zip_path") bytes)"

# Lean Scan Server OTA ZIP (same ArNetAgent.exe; no tray/remote helper).
scan_zip_dir="$(mktemp -d /tmp/arnet-scan-zip-XXXXXX)"
scan_zip_path="dist/ArNetScanServer-${ver}-win-x64.zip"
cp -f "$out/ArNetAgent.exe" "$scan_zip_dir/ArNetAgent.exe"
[[ -f "$out/update-format.txt" ]] && cp -f "$out/update-format.txt" "$scan_zip_dir/update-format.txt"
[[ -f "$out/update-publisher.pem" ]] && cp -f "$out/update-publisher.pem" "$scan_zip_dir/update-publisher.pem"
[[ -f "$out/caddy-local-root.crt" ]] && cp -f "$out/caddy-local-root.crt" "$scan_zip_dir/caddy-local-root.crt"
[[ -f "$out/install-defaults.url" ]] && cp -f "$out/install-defaults.url" "$scan_zip_dir/install-defaults.url"
[[ -f "$out/install-defaults.pin" ]] && cp -f "$out/install-defaults.pin" "$scan_zip_dir/install-defaults.pin"
printf '%s' "scan_server" > "$scan_zip_dir/agent-role.txt"
rm -f "$scan_zip_path"
python3 - <<PY
import zipfile, pathlib
root = pathlib.Path("$scan_zip_dir")
outp = pathlib.Path("$scan_zip_path")
outp.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(outp, "w", compression=zipfile.ZIP_DEFLATED) as z:
    for p in sorted(root.rglob("*")):
        if p.is_file():
            z.write(p, p.relative_to(root).as_posix())
PY
rm -rf "$scan_zip_dir"
echo "Scan ZIP: $scan_zip_path ($(stat -c%s "$scan_zip_path") bytes)"

if [[ "$SKIP_MSI" != "1" ]]; then
  # WiX 5 CLI is Windows-only; on Linux build via Wine Docker image (jkroepke/wixtoolset).
  # Cabinet compression must be mszip (Wine does not support LZX).
  # CRITICAL: Wine msi.dll cannot create MSI databases on bind-mounted paths (Z:\src\… → error 1627).
  # Build to /tmp inside the container (as the image user — do NOT use --user 0, Wine home breaks),
  # then copy the MSI onto the bind mount (dist/ must be world-writable for the image user).
  # Wine also needs world-readable PublishDir files (WIX7013 Access denied on CA/pem).
  chmod -R a+rX "$out" || true
  WIX_IMAGE="${ARNET_WIX_IMAGE:-jkroepke/wixtoolset}"
  root_abs="$(realpath .)"
  publish_in="/src/dist/ArNetAgent-${ver}-win-x64/"
  msi_dest="dist/ArNetAgent-${ver}-x64.msi"
  msi_tmp="/tmp/ArNetAgent-${ver}-x64.msi"
  echo "==> MSI via ${WIX_IMAGE} PublishDir=${publish_in} (output via ${msi_tmp})"

  # Build argv inside the container; write MSI under /tmp then copy to /src/dist.
  # Values are passed as env to avoid quoting pitfalls with bash -lc.
  wix_env=(
    -e "ARNET_WIX_VER=${ver}"
    -e "ARNET_WIX_PUBLISH=${publish_in}"
    -e "ARNET_WIX_URL=${PANEL_URL}"
    -e "ARNET_WIX_PIN=${PANEL_PIN}"
    -e "ARNET_WIX_OUT=${msi_tmp}"
    -e "ARNET_WIX_DEST=/src/${msi_dest}"
    -e "ARNET_WIX_PUBKEY=$([ -f "${out}/update-publisher.pem" ] && echo 1 || echo 0)"
  )
  wix_inner='set -euo pipefail
args=(
  build installer/Package.wxs installer/AgentConfigDlg.wxs
  -arch x64
  -ext WixToolset.Util.wixext
  -ext WixToolset.UI.wixext
  -dcl mszip
  -o "$ARNET_WIX_OUT"
  -d "ProductVersion=$ARNET_WIX_VER"
  -d "PublishDir=$ARNET_WIX_PUBLISH"
  -d "DefaultServerUrl=$ARNET_WIX_URL"
  -d "DefaultServerPin=$ARNET_WIX_PIN"
)
if [[ "${ARNET_WIX_PUBKEY}" == "1" ]]; then
  args+=(-d IncludePublisherKey=1)
fi
wix "${args[@]}"
ls -lah "$ARNET_WIX_OUT"
mkdir -p "$(dirname "$ARNET_WIX_DEST")"
cp -f "$ARNET_WIX_OUT" "$ARNET_WIX_DEST"
ls -lah "$ARNET_WIX_DEST"
'

  run_wix_docker() {
    local docker_bin="$1"
    "$docker_bin" run --rm \
      -e WINEDEBUG=-all \
      "${wix_env[@]}" \
      -v "${root_abs}:/src" -w /src \
      "$WIX_IMAGE" \
      bash -lc "$wix_inner"
  }

  mkdir -p dist
  # Image user (non-root) must be able to cp into bind-mounted dist/.
  chmod 0777 dist 2>/dev/null || true
  rm -f "$msi_dest"

  if [[ -n "${ARNET_DOCKER:-}" ]]; then
    # Caller-provided wrapper, e.g. ARNET_DOCKER='sudo docker'
    # shellcheck disable=SC2086
    $ARNET_DOCKER run --rm \
      -e WINEDEBUG=-all \
      "${wix_env[@]}" \
      -v "${root_abs}:/src" -w /src \
      "$WIX_IMAGE" \
      bash -lc "$wix_inner"
  elif docker info >/dev/null 2>&1; then
    run_wix_docker docker
  elif command -v sg >/dev/null 2>&1 && sg docker -c 'docker info' >/dev/null 2>&1; then
    # Rebuild env flags for sg (nested quoting); keep same semantics.
    sg docker -c "docker run --rm -e WINEDEBUG=-all \
      -e ARNET_WIX_VER=$(printf '%q' "$ver") \
      -e ARNET_WIX_PUBLISH=$(printf '%q' "$publish_in") \
      -e ARNET_WIX_URL=$(printf '%q' "$PANEL_URL") \
      -e ARNET_WIX_PIN=$(printf '%q' "$PANEL_PIN") \
      -e ARNET_WIX_OUT=$(printf '%q' "$msi_tmp") \
      -e ARNET_WIX_DEST=$(printf '%q' "/src/${msi_dest}") \
      -e ARNET_WIX_PUBKEY=$(printf '%q' "$([ -f "${out}/update-publisher.pem" ] && echo 1 || echo 0)") \
      -v $(printf '%q' "${root_abs}"):/src -w /src $(printf '%q' "$WIX_IMAGE") \
      bash -lc $(printf '%q' "$wix_inner")"
  else
    sudo docker run --rm \
      -e WINEDEBUG=-all \
      "${wix_env[@]}" \
      -v "${root_abs}:/src" -w /src \
      "$WIX_IMAGE" \
      bash -lc "$wix_inner"
  fi

  [[ -f "$msi_dest" ]] || { echo "MSI not found after WiX Docker build: $msi_dest" >&2; exit 1; }
  echo "MSI: $msi_dest ($(stat -c%s "$msi_dest") bytes)"

  # Scan Server MSI (same PublishDir; separate UpgradeCode / install path).
  scan_dest="dist/ArNetScanServer-${ver}-x64.msi"
  scan_tmp="/tmp/ArNetScanServer-${ver}-x64.msi"
  echo "==> Scan Server MSI via ${WIX_IMAGE} -> ${scan_dest}"
  wix_scan_env=(
    -e "ARNET_WIX_VER=${ver}"
    -e "ARNET_WIX_PUBLISH=${publish_in}"
    -e "ARNET_WIX_URL=${PANEL_URL}"
    -e "ARNET_WIX_PIN=${PANEL_PIN}"
    -e "ARNET_WIX_OUT=${scan_tmp}"
    -e "ARNET_WIX_DEST=/src/${scan_dest}"
    -e "ARNET_WIX_PUBKEY=$([ -f "${out}/update-publisher.pem" ] && echo 1 || echo 0)"
  )
  wix_scan_inner='set -euo pipefail
args=(
  build installer/Package-ScanServer.wxs installer/AgentConfigDlg.wxs
  -arch x64
  -ext WixToolset.Util.wixext
  -ext WixToolset.UI.wixext
  -dcl mszip
  -o "$ARNET_WIX_OUT"
  -d "ProductVersion=$ARNET_WIX_VER"
  -d "PublishDir=$ARNET_WIX_PUBLISH"
  -d "DefaultServerUrl=$ARNET_WIX_URL"
  -d "DefaultServerPin=$ARNET_WIX_PIN"
)
if [[ "${ARNET_WIX_PUBKEY}" == "1" ]]; then
  args+=(-d IncludePublisherKey=1)
fi
wix "${args[@]}"
mkdir -p "$(dirname "$ARNET_WIX_DEST")"
cp -f "$ARNET_WIX_OUT" "$ARNET_WIX_DEST"
'
  rm -f "$scan_dest"
  if [[ -n "${ARNET_DOCKER:-}" ]]; then
    # shellcheck disable=SC2086
    $ARNET_DOCKER run --rm -e WINEDEBUG=-all "${wix_scan_env[@]}" -v "${root_abs}:/src" -w /src "$WIX_IMAGE" bash -lc "$wix_scan_inner"
  elif docker info >/dev/null 2>&1; then
    docker run --rm -e WINEDEBUG=-all "${wix_scan_env[@]}" -v "${root_abs}:/src" -w /src "$WIX_IMAGE" bash -lc "$wix_scan_inner"
  elif command -v sg >/dev/null 2>&1 && sg docker -c 'docker info' >/dev/null 2>&1; then
    sg docker -c "docker run --rm -e WINEDEBUG=-all \
      -e ARNET_WIX_VER=$(printf '%q' "$ver") \
      -e ARNET_WIX_PUBLISH=$(printf '%q' "$publish_in") \
      -e ARNET_WIX_URL=$(printf '%q' "$PANEL_URL") \
      -e ARNET_WIX_PIN=$(printf '%q' "$PANEL_PIN") \
      -e ARNET_WIX_OUT=$(printf '%q' "$scan_tmp") \
      -e ARNET_WIX_DEST=$(printf '%q' "/src/${scan_dest}") \
      -e ARNET_WIX_PUBKEY=$(printf '%q' "$([ -f "${out}/update-publisher.pem" ] && echo 1 || echo 0)") \
      -v $(printf '%q' "${root_abs}"):/src -w /src $(printf '%q' "$WIX_IMAGE") \
      bash -lc $(printf '%q' "$wix_scan_inner")"
  else
    sudo docker run --rm -e WINEDEBUG=-all "${wix_scan_env[@]}" -v "${root_abs}:/src" -w /src "$WIX_IMAGE" bash -lc "$wix_scan_inner"
  fi
  [[ -f "$scan_dest" ]] || { echo "Scan Server MSI not found: $scan_dest" >&2; exit 1; }
  echo "Scan Server MSI: $scan_dest ($(stat -c%s "$scan_dest") bytes)"
fi

echo "==> SHA256"
sha256sum "$out"/ArNetAgent.exe "$zip_path" "$scan_zip_path" dist/ArNetAgent-${ver}-x64.msi dist/ArNetScanServer-${ver}-x64.msi 2>/dev/null || true

# Optional: install into panel downloads and refresh stable/latest names.
# Example: ARNET_DOWNLOADS_DIR=/opt/arnet/downloads ARNET_UPDATE_PUBLISHER_KEY=... ./scripts/build-linux.sh
DOWNLOADS_DIR="${ARNET_DOWNLOADS_DIR:-}"
if [[ -n "$DOWNLOADS_DIR" && -d "$DOWNLOADS_DIR" ]]; then
  echo "==> Install into ${DOWNLOADS_DIR}"
  install -m 0644 "$zip_path" "${DOWNLOADS_DIR}/ArNetAgent-${ver}-win-x64.zip"
  install -m 0644 "$zip_path" "${DOWNLOADS_DIR}/ArNetAgent-win-x64.zip"
  if [[ -f "$scan_zip_path" ]]; then
    install -m 0644 "$scan_zip_path" "${DOWNLOADS_DIR}/ArNetScanServer-${ver}-win-x64.zip"
    ln -sfn "ArNetScanServer-${ver}-win-x64.zip" "${DOWNLOADS_DIR}/ArNetScanServer-latest-win-x64.zip"
  fi
  if [[ -f "dist/ArNetAgent-${ver}-x64.msi" ]]; then
    install -m 0644 "dist/ArNetAgent-${ver}-x64.msi" "${DOWNLOADS_DIR}/ArNetAgent-${ver}-x64.msi"
    install -m 0644 "dist/ArNetAgent-${ver}-x64.msi" "${DOWNLOADS_DIR}/ArNetAgent-x64.msi"
    ln -sfn "ArNetAgent-${ver}-x64.msi" "${DOWNLOADS_DIR}/ArNetAgent-latest-x64.msi"
  fi
  if [[ -f "dist/ArNetScanServer-${ver}-x64.msi" ]]; then
    install -m 0644 "dist/ArNetScanServer-${ver}-x64.msi" "${DOWNLOADS_DIR}/ArNetScanServer-${ver}-x64.msi"
    ln -sfn "ArNetScanServer-${ver}-x64.msi" "${DOWNLOADS_DIR}/ArNetScanServer-latest-x64.msi"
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
    if [[ -f "${DOWNLOADS_DIR}/ArNetScanServer-${ver}-win-x64.zip" ]]; then
      openssl dgst -sha256 -sign "$PUB_KEY" -out "${DOWNLOADS_DIR}/ArNetScanServer-${ver}-win-x64.zip.sig" \
        "${DOWNLOADS_DIR}/ArNetScanServer-${ver}-win-x64.zip"
      ln -sfn "ArNetScanServer-${ver}-win-x64.zip.sig" "${DOWNLOADS_DIR}/ArNetScanServer-latest-win-x64.zip.sig"
    fi
  fi
  ln -sfn "ArNetAgent-${ver}-win-x64.zip" "${DOWNLOADS_DIR}/ArNetAgent-latest-win-x64.zip"
  touch "${DOWNLOADS_DIR}/ArNetAgent-${ver}-win-x64.zip" \
        "${DOWNLOADS_DIR}/ArNetAgent-${ver}-win-x64.zip.sig" 2>/dev/null || true
  echo "Updated latest -> ${ver}"
fi

echo "OK: $out"
