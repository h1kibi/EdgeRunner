package agent

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egress"
)

func TestGraphOverviewEngagementBlockForBenchmarkAndRealTask(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	benchmark, err := d.CreateTask("engagement benchmark", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(benchmark.ID)
	src, err := d.CreateTaskWithOptions("engagement src", "goal", db.TaskCreateOptions{
		EngagementType: db.EngagementSRC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(src.ID)
	scoped, err := d.CreateTaskWithOptions("engagement scoped", "goal", db.TaskCreateOptions{
		EngagementType: db.EngagementSRC,
		ProgramProfile: db.ProgramProfile{Scope: []string{"app.example.test"}, RPS: 5},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(scoped.ID)

	overview := func(task *db.Task) map[string]any {
		ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
		ts.SetTaskID(task.ID)
		ts.SetEngagement(TaskEngagement{
			Type: task.EngagementType, ReadOnly: task.ReadOnly,
			ReadOnlyReason: task.ReadOnlyReason, Program: task.ProgramProfile,
		})
		out := ts.plannerOverviewData()
		block, ok := out["engagement"].(map[string]any)
		if !ok {
			t.Fatalf("engagement block missing for task %d: %#v", task.ID, out["engagement"])
		}
		return block
	}

	bench := overview(benchmark)
	if bench["type"] != db.EngagementBenchmark || bench["read_only"] != false ||
		bench["read_only_reason"] != "" || bench["scope_configured"] != false {
		t.Fatalf("benchmark engagement = %#v", bench)
	}

	readOnly := overview(src)
	if readOnly["type"] != db.EngagementSRC || readOnly["read_only"] != true ||
		readOnly["read_only_reason"] != db.RealTaskReadOnlyReason || readOnly["scope_configured"] != false {
		t.Fatalf("src engagement = %#v", readOnly)
	}

	scopedBlock := overview(scoped)
	if scopedBlock["type"] != db.EngagementSRC || scopedBlock["read_only"] != false ||
		scopedBlock["scope_configured"] != true {
		t.Fatalf("scoped engagement = %#v", scopedBlock)
	}
	profile, ok := scopedBlock["program_profile"].(db.ProgramProfile)
	if !ok || profile.RPS != 5 || len(profile.Scope) != 1 {
		t.Fatalf("program profile = %#v", scopedBlock["program_profile"])
	}

	large := db.ProgramProfile{Scope: make([]string, 25), Excluded: make([]string, 25)}
	for i := range large.Scope {
		large.Scope[i] = fmt.Sprintf("%s-%02d", strings.Repeat("s", 180), i)
		large.Excluded[i] = fmt.Sprintf("%s-%02d", strings.Repeat("e", 180), i)
	}
	compact := compactEngagementProfile(large)
	if len(compact.Scope) != 20 || len(compact.Excluded) != 20 {
		t.Fatalf("compacted profile lengths = %d/%d", len(compact.Scope), len(compact.Excluded))
	}
	if len([]rune(compact.Scope[0])) > 161 || len([]rune(compact.Excluded[0])) > 161 {
		t.Fatalf("compacted profile values are not bounded: %q %q", compact.Scope[0], compact.Excluded[0])
	}

	largeScoped, err := d.CreateTaskWithOptions("engagement large scope", "goal", db.TaskCreateOptions{
		EngagementType: db.EngagementSRC,
		ProgramProfile: large,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(largeScoped.ID)
	largeTS := NewToolSet(d.Exploration(largeScoped.ExplorationID), "planner")
	largeTS.SetTaskID(largeScoped.ID)
	largeTS.SetEngagement(TaskEngagement{
		Type: largeScoped.EngagementType, ReadOnly: largeScoped.ReadOnly,
		ReadOnlyReason: largeScoped.ReadOnlyReason, Program: largeScoped.ProgramProfile,
	})
	largeOut := largeTS.graphOverviewData()
	largeBlock, _ := largeOut["engagement"].(map[string]any)
	emitted, _ := largeBlock["program_profile"].(db.ProgramProfile)
	if len(emitted.Scope) != 20 || len(emitted.Excluded) != 20 ||
		len([]rune(emitted.Scope[0])) > 161 {
		t.Fatalf("graph overview kept an unbounded profile: %d/%d", len(emitted.Scope), len(emitted.Excluded))
	}

	guardTS := &ToolSet{taskID: 1}
	guard := egress.NewGuard()
	guard.SetProgramLoader(func(int64) (db.ProgramProfile, error) {
		return db.ProgramProfile{Scope: []string{"app.example"}}, nil
	})
	guard.SetResolver(func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "app.example":
			return []net.IP{net.ParseIP("192.0.2.11")}, nil
		case "evil.example":
			return []net.IP{net.ParseIP("192.0.2.10")}, nil
		}
		return nil, fmt.Errorf("unexpected host %q", host)
	})
	guardTS.SetEgressGuard(guard)
	if err := guardTS.checkEgress(context.Background(), "", "evil.example", 443, "https://evil.example/"); err == nil {
		t.Fatal("out-of-program-scope target was allowed")
	}
	if err := guardTS.checkEgress(context.Background(), "", "app.example", 443, "https://app.example/"); err != nil {
		t.Fatalf("in-scope target rejected: %v", err)
	}
}
