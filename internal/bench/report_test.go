package bench

import (
	"math"
	"testing"
)

func fixtureRun(task, id string, pass bool, flags int) Run {
	return Run{
		RunID: id, TaskID: task, Pass: pass, Flags: flags, ExpectedFlags: 10,
		InputTokens: 100, OutputTokens: 20, WorkerSeconds: 60, Deliveries: 2,
		ToolCalls: 10, ToolErrors: 0,
		BinarySHA256: "sha", GitCommit: "commit", ConfigSHA256: "config",
		Model: "model", Profile: "profile", BudgetMode: "isolated",
	}
}

func TestSummarizePassKAndCost(t *testing.T) {
	var runs []Run
	for i := range 3 {
		runs = append(runs, fixtureRun("all-pass", "a"+string(rune('0'+i)), true, 10))
	}
	for i := range 3 {
		runs = append(runs, fixtureRun("one-pass", "b"+string(rune('0'+i)), i == 0, 7))
	}
	for i := range 3 {
		runs = append(runs, fixtureRun("no-pass", "c"+string(rune('0'+i)), false, 4))
	}
	report, err := Summarize(runs, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Groups) != 3 {
		t.Fatalf("groups = %+v", report.Groups)
	}
	if math.Abs(report.Overall.PassPowK-1.0/3.0) > 1e-9 {
		t.Fatalf("pass^3 = %v", report.Overall.PassPowK)
	}
	if math.Abs(report.Overall.PassAtK-2.0/3.0) > 1e-9 {
		t.Fatalf("pass@3 = %v", report.Overall.PassAtK)
	}
	for _, group := range report.Groups {
		switch group.TaskID {
		case "all-pass":
			if group.PassPowK != 1 || group.PassAtK != 1 || group.MedianFlags != 10 {
				t.Fatalf("all-pass = %+v", group)
			}
		case "one-pass":
			if group.PassPowK != 0 || group.PassAtK != 1 || group.MedianFlags != 7 {
				t.Fatalf("one-pass = %+v", group)
			}
		case "no-pass":
			if group.PassPowK != 0 || group.PassAtK != 0 || group.MinFlags != 4 || group.MaxFlags != 4 {
				t.Fatalf("no-pass = %+v", group)
			}
		}
		if group.TokensPerDelivery != 60 {
			t.Fatalf("tokens/delivery = %v", group.TokensPerDelivery)
		}
	}
}

func TestSummarizeRejectsMissingManifestAndShortRounds(t *testing.T) {
	if _, err := Summarize(nil, 3); err == nil {
		t.Fatal("empty report accepted")
	}
	if _, err := Summarize([]Run{fixtureRun("x", "1", true, 1)}, 2); err == nil {
		t.Fatal("rounds < 3 accepted")
	}
	run := fixtureRun("x", "1", true, 1)
	run.BinarySHA256 = ""
	if _, err := Summarize([]Run{run}, 3); err == nil {
		t.Fatal("missing binary manifest accepted")
	}
	first := fixtureRun("x", "1", true, 1)
	second := fixtureRun("x", "2", true, 1)
	second.GitCommit = "other"
	third := fixtureRun("x", "3", true, 1)
	if _, err := Summarize([]Run{first, second, third}, 3); err == nil {
		t.Fatal("mixed manifest accepted")
	}
	if _, err := Summarize([]Run{first, second}, 3); err == nil {
		t.Fatal("insufficient rounds accepted")
	}
}

func TestPassMetricsUseKSubsets(t *testing.T) {
	runs := []Run{
		fixtureRun("x", "1", true, 1),
		fixtureRun("x", "2", true, 1),
		fixtureRun("x", "3", true, 1),
		fixtureRun("x", "4", false, 1),
	}
	report, err := Summarize(runs, 3)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(report.Overall.PassPowK-0.25) > 1e-9 {
		t.Fatalf("pass^3 = %v, want 0.25", report.Overall.PassPowK)
	}
	if report.Overall.PassAtK != 1 {
		t.Fatalf("Pass@3 = %v, want 1", report.Overall.PassAtK)
	}
}
