#!/usr/bin/env bash
# Ar-Net Control Panel — deinstalacja (ostrożna). Domyślnie ZACHOWUJE dane (wolumeny) i /opt/arnet.
set -euo pipefail
ARNET_HOME="${ARNET_HOME:-/opt/arnet}"
PURGE="no"; [[ "${1:-}" == "--purge" ]] && PURGE="yes"
[[ $EUID -eq 0 ]] || { echo "Uruchom jako root." >&2; exit 1; }
[[ -f "$ARNET_HOME/compose.yaml" ]] || { echo "Brak instalacji w $ARNET_HOME"; exit 0; }
dc() { docker compose --project-directory "$ARNET_HOME" -f "$ARNET_HOME/compose.yaml" --env-file "$ARNET_HOME/.env" "$@"; }

echo "Deinstalacja Ar-Net Control Panel z $ARNET_HOME"
if [[ "$PURGE" == "yes" ]]; then
  echo "TRYB --purge: zostaną TRWALE usunięte baza danych (w tym audit log), certyfikaty, sekrety i kopie w $ARNET_HOME/backups."
  echo "Wymogi KSC/KRI: dokumentacja i logi audytu powinny być przechowywane min. 2 lata — wykonaj i wynieś backup PRZED usunięciem."
fi
read -r -p "Wpisz USUŃ aby kontynuować: " a; [[ "$a" == "USUŃ" ]] || { echo "Przerwano."; exit 1; }

systemctl disable --now arnet-backup.timer 2>/dev/null || true
systemctl disable --now arnet-firewall.service 2>/dev/null || true
rm -f /etc/systemd/system/arnet-backup.service /etc/systemd/system/arnet-backup.timer /etc/systemd/system/arnet-firewall.service
systemctl daemon-reload
/usr/local/sbin/arnet-docker-user remove 2>/dev/null || true

if [[ "$PURGE" == "yes" ]]; then
  read -r -p "Ostatnie potwierdzenie — wpisz nazwę katalogu ($ARNET_HOME): " b; [[ "$b" == "$ARNET_HOME" ]] || { echo "Przerwano."; exit 1; }
  dc down -v --rmi local
  rm -rf "$ARNET_HOME"
  echo "Usunięto całkowicie."
else
  dc down
  echo "Kontenery zatrzymane i usunięte. Dane (wolumeny Dockera arnet_*) i $ARNET_HOME ZACHOWANE."
  echo "Ponowne uruchomienie: sudo ./install.sh   |   pełne usunięcie: sudo ./uninstall.sh --purge"
fi
rm -f /usr/local/sbin/arnetctl /usr/local/sbin/arnet-docker-user
