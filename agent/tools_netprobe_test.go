package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/egress"
	"github.com/Autumn-27/artex/internal/netprobe"
)

func TestNetProbeReportsAllPolicyDenials(t *testing.T) {
	ts := NewToolSet(nil, "")
	ts.SetEgressGuard(egress.NewGuard())

	res := callAgentTool(t, ts.netProbe(), map[string]any{
		"targets": []string{"127.0.0.1"},
		"ports":   "9",
	})
	text := res.Flatten()
	if !res.IsError {
		t.Fatalf("fully denied probe reported success: %s", text)
	}
	for _, want := range []string{"探测未执行", "denied_count=1", "probed_count=0", "open_count=0"} {
		if !strings.Contains(text, want) {
			t.Fatalf("denial message missing %q: %s", want, text)
		}
	}
}

func TestNetProbeMixedResultsStaySuccessful(t *testing.T) {
	ts := NewToolSet(nil, "")
	res, err := ts.netProbeResult([]netprobe.Result{
		{Target: "10.0.0.1", Port: 80, Open: true},
		{Target: "10.0.0.2", Port: 80, Denied: true, Error: "出站检查拒绝：目标未授权"},
		{Target: "10.0.0.3", Port: 80},
	}, "", 0)
	if err != nil {
		t.Fatalf("mixed result returned an error: %v", err)
	}
	text := res.Flatten()
	if res.IsError {
		t.Fatalf("mixed result was reported as a failure: %s", text)
	}
	for _, want := range []string{`"probed_count":2`, `"denied_count":1`, `"open_count":1`} {
		if !strings.Contains(text, want) {
			t.Fatalf("mixed result missing %s: %s", want, text)
		}
	}
}

func TestResolveNetProbePorts(t *testing.T) {
	top, err := resolveNetProbePorts("", "top100")
	if err != nil || len(top) != 100 {
		t.Fatalf("top100 preset length=%d err=%v", len(top), err)
	}
	explicit, err := resolveNetProbePorts("22,80", "top100")
	if err != nil || len(explicit) != 2 || explicit[0] != 22 || explicit[1] != 80 {
		t.Fatalf("explicit ports = %v, %v", explicit, err)
	}
	if _, err := resolveNetProbePorts("", ""); err == nil {
		t.Fatal("empty ports and preset accepted")
	}
	if _, err := resolveNetProbePorts("", "unknown"); err == nil {
		t.Fatal("unknown preset accepted")
	}
}

func TestNetProbeShardsLargeSingleHost(t *testing.T) {
	ports, err := netprobe.ParsePorts("1-2048")
	if err != nil {
		t.Fatal(err)
	}
	var batches []int
	results, err := runNetProbeShards(context.Background(), netprobe.Request{Targets: []string{"127.0.0.1"}}, ports,
		func(_ context.Context, req netprobe.Request) ([]netprobe.Result, error) {
			shard, err := netprobe.ParsePorts(req.Ports)
			if err != nil {
				return nil, err
			}
			batches = append(batches, len(shard))
			out := make([]netprobe.Result, 0, len(shard))
			for _, port := range shard {
				out = append(out, netprobe.Result{Target: "127.0.0.1", Port: port})
			}
			return out, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || batches[0] != 1024 || batches[1] != 1024 {
		t.Fatalf("shards = %v", batches)
	}
	if len(results) != 2048 {
		t.Fatalf("merged results = %d", len(results))
	}
	ts := NewToolSet(nil, "")
	res, err := ts.netProbeResult(results, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	text := res.Flatten()
	for _, want := range []string{`"probed_count":2048`, `"denied_count":0`, `"open_count":0`} {
		if !strings.Contains(text, want) {
			t.Fatalf("counts missing %s: %s", want, text)
		}
	}
}
