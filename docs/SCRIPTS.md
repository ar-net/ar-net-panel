# Ar-Net Control Panel — Script Library & Power Actions

This document describes the built-in PowerShell/admin script library,
power actions available from the panel, and how to use them.

---

## Offline Inventory Scanner

Download from: **Panel > Inventory > Offline Scanner > Pobierz skrypt**
(`GET /api/v1/inventory/offline-scans/generate`)

The script collects inventory on a machine that cannot connect to the panel:

```powershell
# Run on the target machine (no network required):
powershell -ExecutionPolicy Bypass -File ArNet-OfflineScanner.ps1
# Then upload the resulting ArNet-Inventory-<hostname>-<date>.json at:
# Panel > Inventory > Offline Scanner > Importuj
```

What it collects: software list, hardware details, disks, startup items, services.

---

## Agent Scripts (PowerShell helpers)

Located in `agent-windows/scripts/`:

| Script | Purpose |
|---|---|
| `Install-ArNetAgent.ps1` | Interactive agent installation with token prompt |
| `Uninstall-ArNetAgent.ps1` | Clean uninstall (removes service, files, certs) |
| `Repair-ArNetAgent.ps1` | Repair service registration and auto-start |
| `Set-UpdatePublisherKey.ps1` | Register OTA update signing key |
| `Fix-ArNetCommandSignKey.ps1` | Repair command signing key on agent |
| `Build.ps1` | Build agent MSI from source |

---

## Power Actions (Panel-side commands to agents)

All power actions require role `operator` or `admin` and are signed with the panel's command signing key.

### Inventory

| Action | Panel route | Agent command | Description |
|---|---|---|---|
| Collect inventory now | `POST /agents/{id}/collect-inventory` | `collect_inventory` | Full HW/SW/services snapshot |
| Collect startup items | included in `collect_inventory` | — | Startup programs + Task Scheduler |
| Scan files | `POST /agents/{id}/file-scan` | `file_scan` | Scan user profiles for media/archives |

### Software deployment

| Action | Panel route | Agent command | Description |
|---|---|---|---|
| Deploy MSI | `POST /agents/{id}/deploy` | `deploy_msi` | Download + install MSI/EXE from catalog |
| Uninstall MSI | `POST /agents/{id}/uninstall` | `uninstall_msi` | Remove by product code or MSI path |

### Network

| Action | Panel route | Agent command | Description |
|---|---|---|---|
| Run network checks | `POST /network/checks/{id}/run` | `network_check_run` | ICMP/TCP/HTTP/SNMP/SMB/POP3/IMAP/SQL |
| Poll SNMP interfaces | scheduler | `snmp_poll_interfaces` | ifIn/ifOut counter collection |

### Maintenance

| Action | Panel route | Agent command | Description |
|---|---|---|---|
| Scan Windows Update | `POST /agents/{id}/wu/scan` | `wu_scan` | Check for missing patches |
| Install Windows Update | `POST /agents/{id}/wu/install` | `wu_install` | Install specified KB |
| Self-update agent | `POST /agents/{id}/update` | `self_update` | OTA update to latest signed release |

### Corrective (alert rules)

| Action | Trigger | Agent command | Description |
|---|---|---|---|
| Restart service | alert_rules action `restart_service` | `restart_service` | Restart a named Windows service |
| Run command | alert_rules action `run_command` | `run_command` | Execute a program (allow_shell=true for shells) |
| Uninstall MSI | alert_rules action (future) | `uninstall_msi` | Remove software on alert |
| Desktop notify | alert_rules action `desktop_notify` | `desktop_notify` | Tray balloon on the agent host |
| Apply DataGuard ACLs | panel policy sync | `apply_dataguard_acls` | Block/unblock device classes |

### Alert actions (Alarmowanie)

| Action | Config | Description |
|---|---|---|
| `email` / `webhook` | notification_channels | Standard SMTP/webhook delivery |
| `create_alert` | — | Insert into alerts table |
| `restart_service` | details.service | SCM stop+start of named service |
| `run_command` | details.path, args | Execute program on agent host |
| `write_to_file` | ARNET_ALERT_LOG_FILE | Append formatted alert line to log file |
| `send_snmp_trap` | notification_channels kind=snmp_trap, config.trap_host | Send SNMPv2c trap UDP |
| `desktop_notify` | — | Tray balloon via agent_notify_queue |
| `sms` | notification_channels kind=sms_gateway, gateway_url | POST to SMS gateway webhook |

---

## Syslog Collector

Enable by setting `ARNET_SYSLOG_LISTEN=0.0.0.0:514` (requires port 514 access).

Events are stored in `syslog_events` and viewable at `#/siec/syslog`.

Supported formats: RFC 3164 (BSD syslog) and RFC 5424 (structured syslog), UDP and TCP.

---

## SNMP Trap Receiver

Enable by setting `ARNET_SNMP_TRAP_LISTEN=0.0.0.0:162` (requires port 162 / UDP).

Received traps are stored in `network_trap_events` and viewable at `#/siec/traps`.

Supports SNMPv1 and SNMPv2c trap PDUs. For SNMPv3 traps, use a dedicated SNMP manager.

---

## NetFlow v5 Collector

Enable by setting `ARNET_NETFLOW_LISTEN=0.0.0.0:2055` (UDP).

Day-level aggregates are upserted into `network_netflow_agg` and viewable at `#/siec/netflow`.

Optional `ARNET_NETFLOW_TENANT=<uuid>` sets the default tenant when exporter/source IP does not match a `network_sites` CIDR.

Supports NetFlow v5 export (IPv4). The panel also accepts **IPFIX v10** (`ARNET_IPFIX_LISTEN`) and **sFlow v5** (`ARNET_SFLOW_LISTEN`). POST `/api/v1/.../network/netflow` ingest remains available for sidecars.

---

## IMAP Email → HelpDesk Ticket Poller

Enable by setting `ARNET_IMAP_POLL_ENABLED=true`.

Configure inboxes at **HelpDesk > Poczta** (hd_mail_inboxes table).
Each inbox: host, port, username, password (encrypted), use_tls, poll_interval_sec.
New unseen messages are created as tickets with source=email.

---

## QR Codes for Assets

Generate QR code for an asset tag:
`GET /api/v1/assets/{id}/qr` → returns SVG image.

The QR data URI format: `arnet://asset/{uuid}?tag={tag}`

---

## Migration Notes

| Migration | Contents |
|---|---|
| 00039 | syslog_events, snmp_v3_credentials, hd_ticket_categories, hd_category_staff, hd_ticket_attachments, inventory_startup_items, file_scan_policies, agent_service_snapshots, dataguard_device_policies |
| 00040 | offline_scan_sessions, asset_qr_codes, alert_action_log, agent_notify_queue; ALTER hd_mail_inboxes + notification_channels |
| 00041 | (reserved for next wave) |

Run migrations: `arnet-server migrate` (requires DDL privileges).
