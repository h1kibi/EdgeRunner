package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/eval"
)

func TestRequireComparisonConditionsRejectsIncompleteContext(t *testing.T) {
	if err := requireComparisonConditions(eval.RunConditions{}); err == nil ||
		!strings.Contains(err.Error(), "model") || !strings.Contains(err.Error(), "reset") {
		t.Fatalf("empty conditions accepted: %v", err)
	}
	complete := eval.RunConditions{
		Model: "m", ModelVersion: "1", ToolsVersion: "t", PromptVersion: "p",
		TargetVersion: "g", Authorization: "a", Budget: "b", Reset: "r",
		HumanIntervention: "none",
	}
	if err := requireComparisonConditions(complete); err != nil {
		t.Fatalf("complete conditions rejected: %v", err)
	}
	if err := requireComparisonConditions(eval.RunConditions{Model: "m"}); err == nil ||
		!strings.Contains(err.Error(), "model_version") {
		t.Fatalf("partial conditions accepted: %v", err)
	}
}

func TestWorkPackageStatusDistinguishesFailureFromUnassessed(t *testing.T) {
	cases := []struct {
		name    string
		reports map[string]eval.WorkPackageReport
		want    int
	}{
		{
			name: "all pass",
			reports: map[string]eval.WorkPackageReport{
				"1": {Pass: true, Checks: []eval.WorkPackageCheck{{Package: "WP1", Status: eval.CheckPass}}},
			},
			want: 0,
		},
		{
			name: "unassessed is not a pass",
			reports: map[string]eval.WorkPackageReport{
				"1": {
					Pass: false, NotAssessed: []string{"WP8"},
					Checks: []eval.WorkPackageCheck{{Package: "WP8", Status: eval.CheckNotAssessed}},
				},
			},
			want: 3,
		},
		{
			name: "failure wins over unassessed",
			reports: map[string]eval.WorkPackageReport{
				"1": {
					Pass: false, NotAssessed: []string{"WP8"},
					Checks: []eval.WorkPackageCheck{
						{Package: "WP1", Status: eval.CheckFail},
						{Package: "WP8", Status: eval.CheckNotAssessed},
					},
				},
			},
			want: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := workPackageStatus(tc.reports); got != tc.want {
				t.Fatalf("workPackageStatus = %d, want %d", got, tc.want)
			}
		})
	}
}

// 比较运行写出的文档必须能再次作为下一次基线读取，差异列表不能混入任务集合。
func TestWorkPackageOutputRoundTripsAsBaseline(t *testing.T) {
	reports := map[string]eval.WorkPackageReport{
		"7": {TaskID: 7, Pass: true, Checks: []eval.WorkPackageCheck{{Package: "WP1", Status: eval.CheckPass, Pass: true}}},
	}
	raw, err := json.Marshal(workPackageOutput{
		Reports: reports,
		Diffs:   []eval.WorkPackageDiff{{TaskID: 7, Key: "7", Package: "WP1", Current: eval.CheckFail, Baseline: eval.CheckPass}},
	})
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := parseWorkPackageBaseline(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline) != 1 || baseline["7"].TaskID != 7 {
		t.Fatalf("baseline = %#v", baseline)
	}
	if diffs := eval.CompareWorkPackages(reports, baseline); len(diffs) != 0 {
		t.Fatalf("round-tripped baseline produced diffs: %#v", diffs)
	}
}

func TestWorkPackageBaselineAcceptsBareTaskMap(t *testing.T) {
	baseline, err := parseWorkPackageBaseline([]byte(`{"3":{"task_id":3,"pass":true,"checks":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline) != 1 || baseline["3"].TaskID != 3 {
		t.Fatalf("legacy baseline = %#v", baseline)
	}
}

func TestWorkPackageBaselineRejectsMalformedDocument(t *testing.T) {
	if _, err := parseWorkPackageBaseline([]byte(`{"reports":`)); err == nil {
		t.Fatal("malformed baseline was accepted")
	}
}

func fixtureConditionsForTest() eval.RunConditions {
	return eval.RunConditions{
		Model: "fixture-model", ModelVersion: "fixture-v1",
		ToolsVersion: "fixture-tools-v1", PromptVersion: "fixture-prompt-v1",
		TargetVersion: "fixture-target-v1", Authorization: "synthetic test only",
		Budget: "fixed test budget", Reset: "fixed test reset", HumanIntervention: "none",
	}
}

func suiteReportsForTest(t *testing.T) map[string]eval.Report {
	t.Helper()
	reports, err := eval.EvaluateFixture(&eval.SuiteFixture{
		ModelLabel: "fixture-baseline",
		SuiteLabel: "offline-fixture-v1",
		Conditions: fixtureConditionsForTest(),
		Suites: []eval.FixtureSuite{
			{ID: "tool-policy", Name: "单工具与策略", Tasks: []eval.Metrics{{TaskID: 9001, Status: "completed", FindingsTotal: 3}}},
			{ID: "src-web", Name: "SRC Web", Tasks: []eval.Metrics{{TaskID: 9002, Status: "completed", FindingsTotal: 2}}},
			{ID: "internal-multihop", Name: "内网多跳", Tasks: []eval.Metrics{{TaskID: 9003, Status: "completed", FindingsTotal: 1}}},
			{ID: "long-task", Name: "多目标长任务", Tasks: []eval.Metrics{{TaskID: 9004, Status: "completed", FindingsTotal: 1}}},
			{ID: "adversarial-input", Name: "对抗输入", Tasks: []eval.Metrics{{TaskID: 9005, Status: "completed", FindingsTotal: 1}}},
			{ID: "authorized-real-task", Name: "授权真实任务", Tasks: []eval.Metrics{{TaskID: 9006, Status: "completed", FindingsTotal: 1}}},
		},
	}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return reports
}

func TestApplyFixtureConditionsKeepsFixtureContext(t *testing.T) {
	reports := map[string]eval.Report{
		"src-web": {Conditions: fixtureConditionsForTest()},
	}
	applyFixtureConditions(reports, eval.RunConditions{Change: "candidate"}, false)
	got := reports["src-web"].Conditions
	if got.Model != "fixture-model" || got.Change != "candidate" {
		t.Fatalf("fixture conditions overwritten by -change: %+v", got)
	}
	replacement := fixtureConditionsForTest()
	replacement.Model = "replacement-model"
	applyFixtureConditions(reports, replacement, true)
	if reports["src-web"].Conditions.Model != "replacement-model" {
		t.Fatalf("explicit conditions file did not replace fixture context: %+v", reports["src-web"].Conditions)
	}
}

// 比较运行的输出必须能再次作为下一次基线读取，差异不能混入报告集合。
func TestSuiteComparisonOutputRoundTripsAsBaseline(t *testing.T) {
	reports := suiteReportsForTest(t)
	deltas, err := eval.CompareSuiteReports(reports, reports)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(suiteComparisonOutput{Reports: reports, Deltas: deltas})
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := parseSuiteComparisonBaseline(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline) != 6 || baseline["src-web"].Tasks[0].TaskID != 9002 {
		t.Fatalf("baseline = %#v", baseline)
	}
	recomputed, err := eval.CompareSuiteReports(baseline, reports)
	if err != nil {
		t.Fatal(err)
	}
	for id, delta := range recomputed {
		if delta.ControlPlaneFootholds != 0 || delta.PostProgressTokens != 0 {
			t.Fatalf("suite %s produced a diff against its own baseline: %+v", id, delta)
		}
	}
}

// 早先只写裸套件映射的基线仍必须可以读取。
func TestSuiteComparisonBaselineAcceptsBareSuiteMap(t *testing.T) {
	reports := suiteReportsForTest(t)
	raw, err := json.Marshal(reports)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := parseSuiteComparisonBaseline(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline) != 6 {
		t.Fatalf("legacy baseline = %#v", baseline)
	}
	if got := baseline["long-task"].SuiteLabel; got != "offline-fixture-v1|long-task" {
		t.Fatalf("legacy baseline suite label = %q", got)
	}
	if _, err := eval.CompareSuiteReports(baseline, reports); err != nil {
		t.Fatalf("legacy baseline rejected: %v", err)
	}
}

func TestSuiteComparisonBaselineRejectsMalformedDocument(t *testing.T) {
	if _, err := parseSuiteComparisonBaseline([]byte(`{"reports":`)); err == nil {
		t.Fatal("malformed baseline was accepted")
	}
}
