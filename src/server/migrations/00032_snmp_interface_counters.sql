-- +goose Up
-- SNMP ifIn/ifOut interface traffic counters (Axence Network parity — trendy przepustowości).
-- Sampler polls devices that have snmp_community configured every 5 min; keeps 7 days.

CREATE TABLE IF NOT EXISTS snmp_interface_counters (
    id         bigserial PRIMARY KEY,
    device_id  uuid NOT NULL REFERENCES network_devices(id) ON DELETE CASCADE,
    sampled_at timestamptz NOT NULL DEFAULT now(),
    if_index   integer NOT NULL,
    if_name    text NOT NULL DEFAULT '',
    if_descr   text NOT NULL DEFAULT '',
    if_speed   bigint,                -- bits/s (ifSpeed OID)
    in_octets  bigint NOT NULL DEFAULT 0,
    out_octets bigint NOT NULL DEFAULT 0,
    in_errors  bigint NOT NULL DEFAULT 0,
    out_errors bigint NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS snmp_ifc_device_time
    ON snmp_interface_counters(device_id, sampled_at DESC);

CREATE INDEX IF NOT EXISTS snmp_ifc_device_if_time
    ON snmp_interface_counters(device_id, if_index, sampled_at DESC);

-- Auto-delete rows older than 7 days (housekeeping runs in background worker).

-- +goose Down
DROP TABLE IF EXISTS snmp_interface_counters;
