package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestSeedNetworkZoneToolSchemaV2RefreshesDescription(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopAllServerTasks(s, m)

	oldSchema := `{"type":"object","properties":{"network_zone":{"type":"string","description":"旧描述：隔离认证结果"},"credential_id":{"type":"integer"}}}`
	if _, err := m.pg.Exec(`UPDATE tools SET schema=$1::jsonb WHERE key='credential_verify'`, oldSchema); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting("credential_network_zone_schema_v2", "false"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.SetSetting("credential_network_zone_schema_v2", "false") })
	s.seedNetworkZoneToolSchema()

	var raw []byte
	if err := m.pg.QueryRow(`SELECT schema FROM tools WHERE key='credential_verify'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]struct {
			Description string `json:"description"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	description := schema.Properties["network_zone"].Description
	for _, want := range []string{"仅记录", "跨区合并", "不因换区重置"} {
		if !strings.Contains(description, want) {
			t.Fatalf("network_zone description missing %q: %q", want, description)
		}
	}
	if _, ok := schema.Properties["credential_id"]; !ok {
		t.Fatalf("existing property lost: %s", raw)
	}
	if value, _, _ := m.pg.GetSetting("credential_network_zone_schema_v2"); value != "true" {
		t.Fatalf("v2 migration flag = %q", value)
	}
}
