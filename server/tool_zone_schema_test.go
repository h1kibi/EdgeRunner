package server

import (
	"context"
	"encoding/json"
	"testing"
)

func TestSeedNetworkZoneToolSchemaPreservesExistingProperties(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopAllServerTasks(s, m)

	if _, err := m.pg.Exec(`UPDATE tools SET schema='{"type":"object","properties":{"credential_id":{"type":"integer"}}}'::jsonb
WHERE key='credential_verify'`); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting("credential_network_zone_schema_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.seedNetworkZoneToolSchema()

	var raw []byte
	if err := m.pg.QueryRow(`SELECT schema FROM tools WHERE key='credential_verify'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Properties["network_zone"]) == 0 {
		t.Fatalf("network_zone missing: %s", raw)
	}
	if len(schema.Properties["credential_id"]) == 0 {
		t.Fatalf("existing property lost: %s", raw)
	}
	if value, _, _ := m.pg.GetSetting("credential_network_zone_schema_v1"); value != "true" {
		t.Fatalf("migration flag = %q", value)
	}
}
