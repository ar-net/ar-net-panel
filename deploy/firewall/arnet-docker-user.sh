#!/usr/bin/env bash
# Filtr ruchu do opublikowanych portów Dockera (łańcuch DOCKER-USER).
# Docker publikuje porty przez DNAT w PREROUTING — reguły INPUT (nftables/ufw) ich NIE obejmują.
# Ten skrypt ogranicza 443 do allowlist panelu, 9443/8443 do allowlist agentów. Port 80 pozostaje otwarty
# (przekierowanie na HTTPS / ACME HTTP-01). SSH (22) nie jest dotykany.
set -euo pipefail
ARNET_HOME="${ARNET_HOME:-/opt/arnet}"
ACTION="${1:-status}"
get() { grep -E "^$1=" "$ARNET_HOME/.env" | tail -n1 | cut -d= -f2-; }
IPT4=iptables; IPT6=ip6tables

remove_rules() {
  for ipt in $IPT4 $IPT6; do
    command -v $ipt >/dev/null || continue
    while $ipt -C DOCKER-USER -j ARNET-FILTER 2>/dev/null; do $ipt -D DOCKER-USER -j ARNET-FILTER; done
    for ch in ARNET-FILTER ARNET-PANEL ARNET-AGENT; do
      $ipt -F $ch 2>/dev/null || true; $ipt -X $ch 2>/dev/null || true
    done
  done
}

apply_rules() {
  local panel agent
  panel="$(get ARNET_ALLOWLIST_CIDRS | tr ',' ' ')"
  agent="$(get ARNET_AGENT_ALLOWLIST_CIDRS | tr ',' ' ')"
  [[ -n "$panel" ]] || { echo "Pusta allowlist panelu — odmawiam (fail-closed wymaga listy)." >&2; exit 1; }
  $IPT4 -L DOCKER-USER -n >/dev/null 2>&1 || { echo "Brak łańcucha DOCKER-USER (czy Docker działa?)" >&2; exit 1; }
  remove_rules
  for ipt in $IPT4 $IPT6; do
    command -v $ipt >/dev/null || continue
    $ipt -L DOCKER-USER -n >/dev/null 2>&1 || continue
    $ipt -N ARNET-PANEL; $ipt -N ARNET-AGENT; $ipt -N ARNET-FILTER
    for c in $panel; do
      if [[ "$ipt" == "$IPT4" && "$c" != *:* ]] || [[ "$ipt" == "$IPT6" && "$c" == *:* ]]; then $ipt -A ARNET-PANEL -s "$c" -j RETURN; fi
    done
    for c in $agent; do
      if [[ "$ipt" == "$IPT4" && "$c" != *:* ]] || [[ "$ipt" == "$IPT6" && "$c" == *:* ]]; then $ipt -A ARNET-AGENT -s "$c" -j RETURN; fi
    done
    $ipt -A ARNET-PANEL -m limit --limit 10/min -j LOG --log-prefix "arnet-drop-443 " || true
    $ipt -A ARNET-PANEL -j DROP
    $ipt -A ARNET-AGENT -m limit --limit 10/min -j LOG --log-prefix "arnet-drop-agent " || true
    $ipt -A ARNET-AGENT -j DROP
    # Only inbound DNAT to published ports. Matching ctorigdstport alone also hits
    # container *egress* to HTTPS :443 (e.g. CERT.pl dynamic lists) and drops it.
    $ipt -A ARNET-FILTER -p tcp -m conntrack --ctstate DNAT --ctorigdstport 443 --ctdir ORIGINAL -j ARNET-PANEL
    $ipt -A ARNET-FILTER -p udp -m conntrack --ctstate DNAT --ctorigdstport 443 --ctdir ORIGINAL -j ARNET-PANEL
    $ipt -A ARNET-FILTER -p tcp -m conntrack --ctstate DNAT --ctorigdstport 9443 --ctdir ORIGINAL -j ARNET-AGENT
    $ipt -A ARNET-FILTER -p tcp -m conntrack --ctstate DNAT --ctorigdstport 8443 --ctdir ORIGINAL -j ARNET-AGENT
    $ipt -A ARNET-FILTER -j RETURN
    $ipt -I DOCKER-USER 1 -j ARNET-FILTER
  done
  echo "Reguły DOCKER-USER zastosowane (panel: $panel | agent: ${agent:-brak → 9443/8443 zablokowane})."
}

case "$ACTION" in
  apply)  apply_rules ;;
  remove) remove_rules; echo "Reguły ARNET usunięte z DOCKER-USER." ;;
  status) $IPT4 -S DOCKER-USER 2>/dev/null | grep -i arnet || echo "(brak reguł ARNET w DOCKER-USER IPv4)";
          $IPT4 -S ARNET-PANEL 2>/dev/null || true; $IPT4 -S ARNET-AGENT 2>/dev/null || true ;;
  *) echo "Użycie: $0 apply|remove|status" >&2; exit 2 ;;
esac
