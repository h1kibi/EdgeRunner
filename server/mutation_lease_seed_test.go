package server

import (
	"context"
	"testing"
)

func TestSeedMutationLeaseToolsPreservesExistingBindings(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopAllServerTasks(s, m)

	const custom = "custom-lease-agent"
	if err := m.pg.AddAgentToToolBinding(custom, []string{"wait_for_lease"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.RemoveAgentFromTool(custom, "wait_for_lease") })
	if err := m.pg.SetSetting("mutation_lease_tools_v1", "false"); err != nil {
		t.Fatal(err)
	}
	s.seedMutationLeaseTools()

	check := func(key string, want []string) {
		t.Helper()
		tool, err := m.pg.GetTool(key)
		if err != nil {
			t.Fatalf("GetTool(%s): %v", key, err)
		}
		if tool == nil {
			t.Fatalf("tool %s missing", key)
		}
		has := map[string]bool{}
		for _, a := range tool.Agents {
			has[a] = true
		}
		for _, a := range want {
			if !has[a] {
				t.Fatalf("%s missing binding %s: %v", key, a, tool.Agents)
			}
		}
	}
	check("lease_status", []string{"mainagent", "planner", "worker"})
	check("wait_for_lease", []string{"worker", custom})
	if v, _, _ := m.pg.GetSetting("mutation_lease_tools_v1"); v != "true" {
		t.Fatalf("mutation lease seed flag=%q", v)
	}
}
