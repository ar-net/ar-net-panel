package agentapi

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

func recordInventoryDiff(ctx context.Context, tx pgx.Tx, agentID, tenantID string, prev, curr map[string]any) error {
	if prev == nil {
		// still record first-seen USB devices
		return recordUSBDiff(ctx, tx, agentID, tenantID, nil, securityUSB(curr))
	}
	if err := diffSoftware(ctx, tx, agentID, asMapSlice(prev["software"]), asMapSlice(curr["software"])); err != nil {
		return err
	}
	if err := diffHardwareSummary(ctx, tx, agentID, asMap(prev["hardware"]), asMap(curr["hardware"])); err != nil {
		return err
	}
	return recordUSBDiff(ctx, tx, agentID, tenantID, securityUSB(prev), securityUSB(curr))
}

func securityUSB(inv map[string]any) []map[string]any {
	sec := asMap(inv["security"])
	if sec == nil {
		return nil
	}
	return asMapSlice(sec["usb_devices"])
}

func recordUSBDiff(ctx context.Context, tx pgx.Tx, agentID, tenantID string, prev, curr []map[string]any) error {
	old := map[string]bool{}
	for _, m := range prev {
		id, _ := m["device_id"].(string)
		if id != "" {
			old[strings.ToLower(id)] = true
		}
	}
	for _, m := range curr {
		id, _ := m["device_id"].(string)
		if id == "" {
			continue
		}
		key := strings.ToLower(id)
		if old[key] {
			continue
		}
		name, _ := m["device_name"].(string)
		cls, _ := m["device_class"].(string)
		det, _ := json.Marshal(m)
		if _, err := tx.Exec(ctx, `
			INSERT INTO usb_events (agent_id, tenant_id, device_id, device_name, device_class, action, details)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, 'connect', $6::jsonb)`,
			agentID, tenantID, cleanText(id, 200), cleanText(name, 200), cleanText(cls, 64), det); err != nil {
			// table may not exist yet during rolling migrate
			if strings.Contains(err.Error(), "usb_events") {
				return nil
			}
			return err
		}
		// Alert only when an enabled USB policy exists for the tenant (policy requires notify).
		if _, err := tx.Exec(ctx, `INSERT INTO alerts (tenant_id, agent_id, kind, severity, title, details)
			SELECT NULLIF($2,'')::uuid, $1::uuid, 'usb', 'info', 'USB: ' || $3, $4::jsonb
			WHERE NULLIF($2,'') IS NOT NULL AND EXISTS (
				SELECT 1 FROM usb_policies WHERE tenant_id=NULLIF($2,'')::uuid AND enabled
			) AND NOT EXISTS (
				SELECT 1 FROM alerts WHERE agent_id=$1::uuid AND kind='usb' AND status<>'closed'
				  AND created_at > now() - interval '1 hour' AND title = 'USB: ' || $3
			)`, agentID, tenantID, cleanText(firstNonEmpty(name, id), 120), det); err != nil {
			if strings.Contains(err.Error(), "usb_policies") {
				return nil
			}
			return err
		}
	}
	return nil
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asMapSlice(v any) []map[string]any {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func softwareKey(m map[string]any) string {
	name, _ := m["name"].(string)
	ver, _ := m["version"].(string)
	pub, _ := m["publisher"].(string)
	return strings.ToLower(strings.TrimSpace(name)) + "|" + strings.ToLower(strings.TrimSpace(ver)) + "|" + strings.ToLower(strings.TrimSpace(pub))
}

func diffSoftware(ctx context.Context, tx pgx.Tx, agentID string, prev, curr []map[string]any) error {
	old := map[string]map[string]any{}
	for _, m := range prev {
		old[softwareKey(m)] = m
	}
	newKeys := map[string]bool{}
	for _, m := range curr {
		k := softwareKey(m)
		newKeys[k] = true
		if _, ok := old[k]; !ok {
			name, _ := m["name"].(string)
			ver, _ := m["version"].(string)
			if err := insertChange(ctx, tx, agentID, "software", "added", k,
				fmt.Sprintf("Dodano: %s %s", name, ver), m); err != nil {
				return err
			}
		}
	}
	for k, m := range old {
		if !newKeys[k] {
			name, _ := m["name"].(string)
			ver, _ := m["version"].(string)
			if err := insertChange(ctx, tx, agentID, "software", "removed", k,
				fmt.Sprintf("Usunięto: %s %s", name, ver), m); err != nil {
				return err
			}
		}
	}
	return nil
}

func diffHardwareSummary(ctx context.Context, tx pgx.Tx, agentID string, prev, curr map[string]any) error {
	if prev == nil || curr == nil {
		return nil
	}
	// Compare motherboard product/serial and CPU name.
	pMB := asMap(prev["motherboard"])
	cMB := asMap(curr["motherboard"])
	if pMB != nil && cMB != nil {
		ps := fmt.Sprintf("%v|%v", pMB["product"], pMB["serial"])
		cs := fmt.Sprintf("%v|%v", cMB["product"], cMB["serial"])
		if ps != cs && cs != "|" {
			if err := insertChange(ctx, tx, agentID, "hardware", "changed", "motherboard",
				fmt.Sprintf("Płyta: %v → %v", pMB["product"], cMB["product"]),
				map[string]any{"before": pMB, "after": cMB}); err != nil {
				return err
			}
		}
	}
	pCPU := asMap(prev["cpu"])
	cCPU := asMap(curr["cpu"])
	if pCPU != nil && cCPU != nil {
		pn, _ := pCPU["name"].(string)
		cn, _ := cCPU["name"].(string)
		if pn != "" && cn != "" && pn != cn {
			if err := insertChange(ctx, tx, agentID, "hardware", "changed", "cpu",
				fmt.Sprintf("CPU: %s → %s", pn, cn),
				map[string]any{"before": pn, "after": cn}); err != nil {
				return err
			}
		}
	}
	// RAM total (MB) when present
	pram := fmt.Sprintf("%v", firstNonEmpty(fmt.Sprint(prev["ram_mb"]), fmt.Sprint(prev["memory_mb"])))
	cram := fmt.Sprintf("%v", firstNonEmpty(fmt.Sprint(curr["ram_mb"]), fmt.Sprint(curr["memory_mb"])))
	if pram != cram && cram != "" && cram != "<nil>" {
		if err := insertChange(ctx, tx, agentID, "hardware", "changed", "ram",
			fmt.Sprintf("RAM: %s → %s MB", pram, cram),
			map[string]any{"before": pram, "after": cram}); err != nil {
			return err
		}
	}
	// Disk identity set (model|serial|size)
	diskKey := func(m map[string]any) string {
		return strings.ToLower(fmt.Sprintf("%v|%v|%v", m["model"], m["serial"], m["size_bytes"]))
	}
	pDisks, cDisks := asMapSlice(prev["disks"]), asMapSlice(curr["disks"])
	if len(pDisks) > 0 || len(cDisks) > 0 {
		old := map[string]map[string]any{}
		for _, d := range pDisks {
			old[diskKey(d)] = d
		}
		seen := map[string]bool{}
		for _, d := range cDisks {
			k := diskKey(d)
			seen[k] = true
			if _, ok := old[k]; !ok {
				model, _ := d["model"].(string)
				if err := insertChange(ctx, tx, agentID, "hardware", "added", "disk:"+k,
					fmt.Sprintf("Dysk dodany: %s", firstNonEmpty(model, k)), d); err != nil {
					return err
				}
			}
		}
		for k, d := range old {
			if !seen[k] {
				model, _ := d["model"].(string)
				if err := insertChange(ctx, tx, agentID, "hardware", "removed", "disk:"+k,
					fmt.Sprintf("Dysk usunięty: %s", firstNonEmpty(model, k)), d); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func insertChange(ctx context.Context, tx pgx.Tx, agentID, cat, typ, key, summary string, details map[string]any) error {
	det, _ := json.Marshal(details)
	_, err := tx.Exec(ctx, `
		INSERT INTO inventory_changes (agent_id, category, change_type, item_key, summary, details)
		VALUES ($1::uuid,$2,$3,$4,$5,$6::jsonb)`,
		agentID, cat, typ, cleanText(key, 300), cleanText(summary, 500), det)
	return err
}
