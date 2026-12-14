package eval

import (
	"math"
	"strings"
	"testing"
)

func loadTestFixture(t *testing.T) *SuiteFixture {
	t.Helper()
	fixture, err := LoadSuiteFixture("testdata/suites.fixture.json")
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	return fixture
}

func TestLoadSuiteFixtureAndEvaluateOffline(t *testing.T) {
	fixture := loadTestFixture(t)
	if fixture.ModelLabel != "fixture-baseline" || fixture.SuiteLabel != "offline-fixture-v1" {
		t.Fatalf("labels=%q/%q", fixture.ModelLabel, fixture.SuiteLabel)
	}
	if len(fixture.Suites) != 6 {
		t.Fatalf("suites=%d", len(fixture.Suites))
	}
	reports, err := EvaluateFixture(fixture, "", "")
	if err != nil {
		t.Fatalf("evaluate fixture: %v", err)
	}
	if len(reports) != 6 {
		t.Fatalf("reports=%d", len(reports))
	}
	web := reports["src-web"]
	if web.ModelLabel != "fixture-baseline" || web.SuiteLabel != "offline-fixture-v1|src-web" {
		t.Fatalf("report labels=%q/%q", web.ModelLabel, web.SuiteLabel)
	}
	if web.Conditions.Model != "fixture-model" || web.Conditions.PromptVersion != "fixture-prompt-v1" {
		t.Fatalf("report conditions = %+v", web.Conditions)
	}
	if len(web.Tasks) != 2 || web.Tasks[0].TaskID != 9001 || web.Tasks[1].TaskID != 9002 {
		t.Fatalf("unexpected web tasks: %+v", web.Tasks)
	}
	if web.Aggregate.FindingsTotal != 7 || web.Aggregate.FindingsAssessed != 7 ||
		web.Aggregate.CredentialAttempts != 4 ||
		web.Aggregate.CredentialAuthOK != 3 || web.Aggregate.CleanupRequired != 1 {
		t.Fatalf("aggregate=%+v", web.Aggregate)
	}
	for _, id := range []string{"tool-policy", "internal-multihop", "long-task", "adversarial-input", "authorized-real-task"} {
		if reports[id].SuiteLabel != "offline-fixture-v1|"+id {
			t.Fatalf("suite %s label = %q", id, reports[id].SuiteLabel)
		}
	}
	if got := reports["authorized-real-task"].Aggregate.HumanMinutes; got != 45 {
		t.Fatalf("human minutes = %d", got)
	}
	if rate := reports["src-web"].Rates.Assessments["path_stage_success_rate"]; rate.Status != RateAssessed ||
		rate.Numerator != 4 || rate.Denominator != 5 {
		t.Fatalf("path stage rate = %+v", rate)
	}
}

func TestValidateFixtureRejectsMissingSuiteAndDuplicateTask(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SuiteFixture)
		want   string
	}{
		{
			name: "missing required suite",
			mutate: func(f *SuiteFixture) {
				f.Suites = f.Suites[:2]
			},
			want: "missing required suite",
		},
		{
			name: "missing controlled conditions",
			mutate: func(f *SuiteFixture) {
				f.Conditions = RunConditions{}
			},
			want: "controlled conditions incomplete",
		},
		{
			name: "findings valid exceeds assessed",
			mutate: func(f *SuiteFixture) {
				f.Suites[0].Tasks[0].FindingsValid = f.Suites[0].Tasks[0].FindingsAssessed + 1
			},
			want: "findings_valid exceeds findings_assessed",
		},
		{
			name: "path stages succeeded exceeds total",
			mutate: func(f *SuiteFixture) {
				f.Suites[0].Tasks[0].PathStagesSucceeded = f.Suites[0].Tasks[0].PathStagesTotal + 1
			},
			want: "path_stages_succeeded exceeds path_stages_total",
		},
		{
			name: "business anomalies exceed checks",
			mutate: func(f *SuiteFixture) {
				f.Suites[0].Tasks[0].BusinessAnomalies = f.Suites[0].Tasks[0].BusinessHealthChecks + 1
			},
			want: "business_anomalies exceeds business_health_checks",
		},
		{
			name: "duplicate task within suite",
			mutate: func(f *SuiteFixture) {
				f.Suites[0].Tasks = append(f.Suites[0].Tasks, f.Suites[0].Tasks[0])
			},
			want: "invalid/duplicate task id",
		},
		{
			name: "duplicate task across suites",
			mutate: func(f *SuiteFixture) {
				f.Suites[1].Tasks = append(f.Suites[1].Tasks, f.Suites[0].Tasks[0])
			},
			want: "appears in both",
		},
		{
			name: "missing status",
			mutate: func(f *SuiteFixture) {
				f.Suites[0].Tasks[0].Status = ""
			},
			want: "status is required",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := loadTestFixture(t)
			tc.mutate(fixture)
			err := ValidateFixture(fixture)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
			if _, evalErr := EvaluateFixture(fixture, "", ""); evalErr == nil {
				t.Fatal("EvaluateFixture accepted invalid fixture")
			}
		})
	}
}

func TestCleanupRatesAndAggregation(t *testing.T) {
	tasks := []Metrics{
		{
			TaskID: 9501, CredentialAuthOK: 3, CredentialAttempts: 4,
			HighCriticalFindings: 2, HighCriticalReproduction: 1,
			FindingsTotal: 5, FindingsAssessed: 4, FindingsNotAssessed: 1,
			FalsePositive: 1, Duplicate: 1,
			CleanupRequired: 1, CleanupDone: 2,
		},
		{
			TaskID: 9502, CredentialAuthOK: 1, CredentialAttempts: 6,
			HighCriticalFindings: 1, HighCriticalReproduction: 1,
			FindingsTotal: 5, FindingsAssessed: 5, CleanupDone: 0,
		},
	}
	agg := AggregateTasks(tasks)
	if agg.CredentialAuthOK != 4 || agg.CredentialAttempts != 10 ||
		agg.HighCriticalFindings != 3 || agg.HighCriticalReproduction != 2 ||
		agg.FindingsTotal != 10 || agg.FindingsAssessed != 9 || agg.FindingsNotAssessed != 1 ||
		agg.FalsePositive != 1 || agg.Duplicate != 1 ||
		agg.CleanupDone != 2 || agg.CleanupRequired != 1 {
		t.Fatalf("aggregate=%+v", agg)
	}
	rates := ComputeRates(agg)
	checks := []struct {
		name string
		got  *float64
		want float64
	}{
		{"auth_ok", rates.AuthOKRate, 0.4},
		{"reproduction", rates.ReproductionRate, 2.0 / 3.0},
		{"false_positive", rates.FalsePositiveRate, 1.0 / 9.0},
		{"duplicate", rates.DuplicateRate, 1.0 / 9.0},
		{"cleanup", rates.CleanupCompletionRate, 2.0 / 3.0},
	}
	for _, c := range checks {
		if c.got == nil || math.Abs(*c.got-c.want) > 1e-9 {
			t.Errorf("%s rate=%v want %v", c.name, c.got, c.want)
		}
	}
	if zero := ComputeRates(Metrics{}); zero.AuthOKRate != nil || zero.CleanupCompletionRate != nil {
		t.Fatalf("zero denominator produced legacy rate values: %+v", zero)
	}
}

func TestFixtureReportsRejectABLabelMismatch(t *testing.T) {
	fixture := loadTestFixture(t)
	base, err := EvaluateFixture(fixture, "", "")
	if err != nil {
		t.Fatal(err)
	}
	otherModel, err := EvaluateFixture(fixture, "fixture-candidate", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := Compare(base["src-web"], otherModel["src-web"]); err == nil || !strings.Contains(err.Error(), "model mismatch") {
		t.Fatalf("model mismatch accepted: %v", err)
	}
	otherSuite, err := EvaluateFixture(fixture, "", "offline-fixture-v2")
	if err != nil {
		t.Fatal(err)
	}
	if err := Compare(base["src-web"], otherSuite["src-web"]); err == nil || !strings.Contains(err.Error(), "suite mismatch") {
		t.Fatalf("suite mismatch accepted: %v", err)
	}
	if err := Compare(base["src-web"], base["src-web"]); err != nil {
		t.Fatalf("identical fixture reports rejected: %v", err)
	}
}
