-- +goose Up
-- Wave H: SNMPv3 credential binding on network checks, live_net_bps counter,
--          smb/pop3/imap/sql/snmp_v3 check kinds, dataguard ACL enforcement columns.

-- 1. Bind SNMPv3 credential set to a network check.
ALTER TABLE network_checks
  ADD COLUMN IF NOT EXISTS snmp_v3_cred_id uuid REFERENCES snmp_v3_credentials(id) ON DELETE SET NULL;

-- 2. Extend check kind constraint to include snmp_v3, smb, pop3, imap, sql.
ALTER TABLE network_checks DROP CONSTRAINT IF EXISTS network_checks_kind_check;
ALTER TABLE network_checks
  ADD CONSTRAINT network_checks_kind_check
  CHECK (kind IN ('icmp','tcp_port','http','snmp','snmp_oid','snmp_v3','smb','pop3','imap','sql'));

-- 3. Live network bandwidth counter on agents (bytes/sec from NIC, reported in heartbeat).
ALTER TABLE agents ADD COLUMN IF NOT EXISTS live_net_bps bigint;

-- +goose Down
ALTER TABLE agents DROP COLUMN IF EXISTS live_net_bps;
ALTER TABLE network_checks DROP CONSTRAINT IF EXISTS network_checks_kind_check;
ALTER TABLE network_checks
  ADD CONSTRAINT network_checks_kind_check
  CHECK (kind IN ('icmp','tcp_port','http','snmp','snmp_oid'));
ALTER TABLE network_checks DROP COLUMN IF EXISTS snmp_v3_cred_id;
