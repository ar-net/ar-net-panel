-- +goose Up
-- Wave H residual schema: bind SNMPv3 credentials to network checks and widen kind check.
-- live_net_bps already applied in 00045_live_net_bps.sql (real).

ALTER TABLE network_checks
  ADD COLUMN IF NOT EXISTS snmp_v3_cred_id uuid REFERENCES snmp_v3_credentials(id) ON DELETE SET NULL;

ALTER TABLE network_checks DROP CONSTRAINT IF EXISTS network_checks_kind_check;
ALTER TABLE network_checks
  ADD CONSTRAINT network_checks_kind_check
  CHECK (kind IN ('icmp','tcp_port','http','snmp','snmp_oid','snmp_v3','smb','pop3','imap','sql'));

-- +goose Down
ALTER TABLE network_checks DROP CONSTRAINT IF EXISTS network_checks_kind_check;
ALTER TABLE network_checks
  ADD CONSTRAINT network_checks_kind_check
  CHECK (kind IN ('icmp','tcp_port','http','snmp','snmp_oid'));
ALTER TABLE network_checks DROP COLUMN IF EXISTS snmp_v3_cred_id;
