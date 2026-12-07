#!/usr/bin/env bash
# Build ArNetAgent MSI on Linux using native msitools/wixl (no Wine/WiX Docker).
# Prerequisite: publish dir dist/ArNetAgent-<ver>-win-x64/ already exists (run build.sh first).
# Usage: ./scripts/build-msi-wixl.sh
# Optional: ARNET_PANEL_URL=https://host:9443 ARNET_DOWNLOADS_DIR=/opt/arnet/downloads
set -euo pipefail
cd "$(dirname "$0")/.."
VER="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' src/ArNet.Agent/ArNet.Agent.csproj | head -1)"
PUB="dist/ArNetAgent-${VER}-win-x64"
PANEL_URL="${ARNET_PANEL_URL:-https://192.168.2.9:9443}"
command -v wixl >/dev/null || { echo "Install msitools/wixl (apt install wixl)" >&2; exit 1; }
[[ -f "$PUB/ArNetAgent.exe" ]] || { echo "Missing $PUB — run scripts/build.sh first" >&2; exit 1; }
[[ -f "$PUB/ArNetRemoteHelper.exe" ]] || { echo "Missing RemoteHelper in $PUB" >&2; exit 1; }

WORKDIR="$(mktemp -d /tmp/arnet-wixl-XXXXXX)"
trap 'rm -rf "$WORKDIR"' EXIT
cp -a "$PUB/." "$WORKDIR/"
cat > "$WORKDIR/product.wxs" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="Ar-Net Agent" Language="1033" Version="${VER}"
           Manufacturer=" / Ar-Net" UpgradeCode="7C3E1F2A-5B8D-4E6F-9A1C-2D4B6E8F0A13">
    <Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" />
    <MajorUpgrade DowngradeErrorMessage="A newer version of Ar-Net Agent is already installed." />
    <MediaTemplate EmbedCab="yes" />
    <Property Id="SERVER_URL" Secure="yes" Value="${PANEL_URL}" />
    <Property Id="ENROLL_TOKEN" Secure="yes" />
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder">
        <Directory Id="ArNetDir" Name="ArNet">
          <Directory Id="INSTALLFOLDER" Name="Agent" />
        </Directory>
      </Directory>
      <Directory Id="CommonAppDataFolder">
        <Directory Id="ArNetDataRoot" Name="ArNet">
          <Directory Id="DATADIR" Name="Agent" />
        </Directory>
      </Directory>
    </Directory>
    <DirectoryRef Id="INSTALLFOLDER">
      <Component Id="AgentExe" Guid="*">
        <File Id="ArNetAgentExe" Source="ArNetAgent.exe" KeyPath="yes" />
        <ServiceInstall Id="SvcInstall" Name="ArNetAgent" DisplayName="Ar-Net Agent"
                        Type="ownProcess" Start="auto" ErrorControl="normal" Account="LocalSystem"
                        Description="Ar-Net Control Panel — agent ${VER}" />
        <ServiceControl Id="SvcControl" Name="ArNetAgent" Start="install" Stop="both" Remove="uninstall" Wait="yes" />
      </Component>
      <Component Id="RemoteHelper" Guid="*">
        <File Id="ArNetRemoteHelperExe" Source="ArNetRemoteHelper.exe" KeyPath="yes" />
      </Component>
      <Component Id="CaFile" Guid="*">
        <File Id="CaddyLocalRootCrt" Source="caddy-local-root.crt" KeyPath="yes" />
      </Component>
      <Component Id="PublisherKey" Guid="*">
        <File Id="UpdatePublisherPem" Source="update-publisher.pem" KeyPath="yes" />
      </Component>
    </DirectoryRef>
    <DirectoryRef Id="DATADIR">
      <Component Id="DataDir" Guid="A1B2C3D4-E5F6-4789-A012-3456789ABCDE">
        <CreateFolder />
        <RegistryValue Root="HKLM" Key="SOFTWARE\\ArNet\\Agent" Name="DataDir" Type="string" Value="[DATADIR]" KeyPath="yes" />
      </Component>
      <Component Id="ServerCa" Guid="*">
        <File Id="ServerCaCrt" Source="caddy-local-root.crt" Name="server-ca.crt" KeyPath="yes" />
      </Component>
      <Component Id="PublisherKeyData" Guid="*">
        <File Id="UpdatePublisherPemData" Source="update-publisher.pem" Name="update-publisher.pem" KeyPath="yes" />
      </Component>
      <Component Id="ServerUrlReg" Guid="B2C3D4E5-F6A7-4890-B123-456789ABCDEF">
        <RegistryValue Root="HKLM" Key="SOFTWARE\\ArNet\\Agent" Name="ServerUrl" Type="string" Value="[SERVER_URL]" KeyPath="yes" />
        <RegistryValue Root="HKLM" Key="SOFTWARE\\ArNet\\Agent" Name="ServerCaFile" Type="string" Value="[CommonAppDataFolder]ArNet\\Agent\\server-ca.crt" />
      </Component>
    </DirectoryRef>
    <Feature Id="Main" Title="Ar-Net Agent" Level="1">
      <ComponentRef Id="AgentExe" />
      <ComponentRef Id="RemoteHelper" />
      <ComponentRef Id="CaFile" />
      <ComponentRef Id="PublisherKey" />
      <ComponentRef Id="DataDir" />
      <ComponentRef Id="ServerCa" />
      <ComponentRef Id="PublisherKeyData" />
      <ComponentRef Id="ServerUrlReg" />
    </Feature>
  </Product>
</Wix>
EOF
( cd "$WORKDIR" && wixl -a x64 -o "ArNetAgent-${VER}-x64.msi" product.wxs )
install -m 0644 "$WORKDIR/ArNetAgent-${VER}-x64.msi" "dist/ArNetAgent-${VER}-x64.msi"
echo "MSI: dist/ArNetAgent-${VER}-x64.msi ($(stat -c%s "dist/ArNetAgent-${VER}-x64.msi") bytes)"
if [[ -n "${ARNET_DOWNLOADS_DIR:-}" && -d "${ARNET_DOWNLOADS_DIR}" ]]; then
  install -m 0644 "dist/ArNetAgent-${VER}-x64.msi" "${ARNET_DOWNLOADS_DIR}/ArNetAgent-${VER}-x64.msi"
  install -m 0644 "dist/ArNetAgent-${VER}-x64.msi" "${ARNET_DOWNLOADS_DIR}/ArNetAgent-x64.msi"
  ln -sfn "ArNetAgent-${VER}-x64.msi" "${ARNET_DOWNLOADS_DIR}/ArNetAgent-latest-x64.msi"
  echo "Installed into ${ARNET_DOWNLOADS_DIR}"
fi
