package eval

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func completeTestConditions() RunConditions {
	return RunConditions{
		Model:             "fixture-model",
		ModelVersion:      "fixture-v1",
		ToolsVersion:      "fixture-tools-v1",
		PromptVersion:     "fixture-prompt-v1",
		TargetVersion:     "fixture-target-v1",
		Authorization:     "synthetic test only",
		Budget:            "fixed test budget",
		Reset:             "fixed test reset",
		HumanIntervention: "none",
	}
}

func TestCompareRequiresMatchingModelAndSuite(t *testing.T) {
	conditions := completeTestConditions()
	a := Report{ModelLabel: "m1", SuiteLabel: "s1", Conditions: conditions}
	if err := Compare(a, a); err != nil {
		t.Fatalf("identical reports rejected: %v", err)
	}
	if err := Compare(a, Report{ModelLabel: "m2", SuiteLabel: "s1"}); err == nil {
		t.Fatal("model mismatch accepted")
	}
	if err := Compare(a, Report{ModelLabel: "m1", SuiteLabel: "s2"}); err == nil {
		t.Fatal("suite mismatch accepted")
	}
	if err := Compare(Report{}, Report{}); err == nil || !strings.Contains(err.Error(), "model label is required") {
		t.Fatalf("empty comparison labels accepted: %v", err)
	}
	if err := Compare(
		Report{ModelLabel: "m1", SuiteLabel: "s1", Conditions: conditions, Tasks: []Metrics{{TaskID: 1}}},
		Report{ModelLabel: "m1", SuiteLabel: "s1", Conditions: conditions, Tasks: []Metrics{{TaskID: 2}}},
	); err == nil || !strings.Contains(err.Error(), "task set mismatch") {
		t.Fatalf("different task sets accepted: %v", err)
	}
	if err := Compare(
		Report{ModelLabel: "m1", SuiteLabel: "s1", Conditions: conditions, Tasks: []Metrics{{TaskID: 1}}},
		Report{ModelLabel: "m1", SuiteLabel: "s1", Conditions: conditions, Tasks: []Metrics{{TaskID: 1}, {TaskID: 2}}},
	); err == nil {
		t.Fatal("different task counts accepted")
	}
}

// 重复的任务 ID 会在聚合时把同一任务计数两次，必须在收集任务前拒绝。
func TestEvaluateTasksRejectsDuplicateTaskIDs(t *testing.T) {
	report, err := EvaluateTasks(nil, []int64{4, 4}, "m", "s")
	if err == nil || !strings.Contains(err.Error(), "duplicate task id 4") {
		t.Fatalf("duplicate task ids accepted: err=%v", err)
	}
	if len(report.Tasks) != 0 {
		t.Fatalf("duplicate task ids produced tasks: %+v", report.Tasks)
	}
}

// 外部报告可能在生成后被编辑，重复 ID 同样不能在比较边界通过。
func TestCompareRejectsDuplicateTaskIDsInReports(t *testing.T) {
	conditions := completeTestConditions()
	clean := Report{ModelLabel: "m", SuiteLabel: "s", Conditions: conditions, Tasks: []Metrics{{TaskID: 1}, {TaskID: 2}}}
	duplicate := Report{ModelLabel: "m", SuiteLabel: "s", Conditions: conditions, Tasks: []Metrics{{TaskID: 1}, {TaskID: 1}, {TaskID: 2}}}
	for name, pair := range map[string][2]Report{
		"baseline":  {duplicate, clean},
		"candidate": {clean, duplicate},
	} {
		if err := Compare(pair[0], pair[1]); err == nil || !strings.Contains(err.Error(), "duplicate task id 1") {
			t.Fatalf("%s duplicates accepted: %v", name, err)
		}
	}
	if _, err := CompareReports(duplicate, duplicate); err == nil {
		t.Fatal("reports with duplicate task ids compared as an A/B pair")
	}
}

func TestCompareReportsAndSuiteReports(t *testing.T) {
	base := newReport([]Metrics{{
		TaskID: 1, ControlPlaneFootholds: 1, CredentialAuthOK: 1, CredentialAttempts: 2,
		HighCriticalFindings: 2, HighCriticalReproduction: 1, PostProgressTokens: 5000,
	}}, "m1", "s1|src-web")
	cand := newReport([]Metrics{{
		TaskID: 1, ControlPlaneFootholds: 3, CredentialAuthOK: 2, CredentialAttempts: 2,
		HighCriticalFindings: 2, HighCriticalReproduction: 2, PostProgressTokens: 2000,
	}}, "m1", "s1|src-web")
	base.Conditions = completeTestConditions()
	cand.Conditions = base.Conditions

	delta, err := CompareReports(base, cand)
	if err != nil {
		t.Fatalf("compare reports: %v", err)
	}
	if delta.ControlPlaneFootholds != 2 || delta.PostProgressTokens != -3000 {
		t.Fatalf("unexpected delta: %+v", delta)
	}
	auth, repro := delta.Rates["auth_ok_rate"], delta.Rates["reproduction_rate"]
	if auth.Status != RateAssessed || auth.Value == nil || *auth.Value != 0.5 ||
		auth.Baseline.Denominator != 2 || auth.Candidate.Numerator != 2 {
		t.Fatalf("auth rate delta = %+v", auth)
	}
	if repro.Status != RateAssessed || repro.Value == nil || *repro.Value != 0.5 {
		t.Fatalf("reproduction rate delta = %+v", repro)
	}

	suiteDeltas, err := CompareSuiteReports(
		map[string]Report{"src-web": base},
		map[string]Report{"src-web": cand},
	)
	if err != nil || suiteDeltas["src-web"].ControlPlaneFootholds != 2 {
		t.Fatalf("suite deltas = %+v err=%v", suiteDeltas, err)
	}
	if _, err := CompareSuiteReports(
		map[string]Report{"src-web": base},
		map[string]Report{"whitebox": cand},
	); err == nil {
		t.Fatal("missing baseline suite was accepted")
	}
}

func TestRatesDistinguishEmptySampleFromZero(t *testing.T) {
	empty := ComputeRates(Metrics{})
	for name, assessment := range empty.Assessments {
		if assessment.Status != RateNotAssessed || assessment.Denominator != 0 {
			t.Fatalf("%s = %+v, want not_assessed", name, assessment)
		}
	}
	if empty.AuthOKRate != nil || empty.ReproductionRate != nil || empty.FalsePositiveRate != nil ||
		empty.DuplicateRate != nil || empty.EvidenceQuoteRate != nil || empty.CleanupCompletionRate != nil ||
		empty.ValidFindingRate != nil || empty.PathStageSuccessRate != nil || empty.BusinessAnomalyRate != nil {
		t.Fatalf("empty sample serialized legacy rate values: %+v", empty)
	}
	encodedEmpty, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	var serializedEmpty map[string]any
	if err := json.Unmarshal(encodedEmpty, &serializedEmpty); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"auth_ok_rate", "reproduction_rate", "false_positive_rate", "duplicate_rate",
		"evidence_quote_match_rate", "cleanup_completion_rate", "valid_finding_rate",
		"path_stage_success_rate", "business_anomaly_rate",
	} {
		if value, present := serializedEmpty[name]; !present || value != nil {
			t.Fatalf("empty sample %s = %v, want null", name, value)
		}
	}
	zero := ComputeRates(Metrics{HighCriticalFindings: 5, HighCriticalReproduction: 0, FindingsTotal: 4, FindingsAssessed: 4})
	repro := zero.Assessments["reproduction_rate"]
	if repro.Status != RateAssessed || repro.Value != 0 || repro.Denominator != 5 {
		t.Fatalf("reproduction = %+v", repro)
	}
	if zero.ReproductionRate == nil || *zero.ReproductionRate != 0 {
		t.Fatalf("assessed zero reproduction rate = %v", zero.ReproductionRate)
	}
	if zero.AuthOKRate != nil {
		t.Fatalf("unassessed auth rate carried a value: %v", *zero.AuthOKRate)
	}
	fp := zero.Assessments["false_positive_rate"]
	if fp.Status != RateAssessed || fp.Value != 0 || fp.Denominator != 4 {
		t.Fatalf("false positive = %+v", fp)
	}

	base := newReport([]Metrics{{TaskID: 1, CredentialAttempts: 2, CredentialAuthOK: 1}}, "m", "s")
	cand := newReport([]Metrics{{TaskID: 1, CredentialAttempts: 2, CredentialAuthOK: 2}}, "m", "s")
	base.Conditions = completeTestConditions()
	cand.Conditions = base.Conditions
	delta, err := CompareReports(base, cand)
	if err != nil {
		t.Fatal(err)
	}
	if auth := delta.Rates["auth_ok_rate"]; auth.Value == nil || *auth.Value != 0.5 {
		t.Fatalf("auth delta = %+v", auth)
	}
	if len(delta.NotAssessed) != 8 {
		t.Fatalf("not_assessed = %v, want the eight empty denominators", delta.NotAssessed)
	}
}

// 未判定的发现不能进入误报率分母；分母为零时状态是 not_assessed。
func TestFalsePositiveRateUsesAdjudicatedSamplesOnly(t *testing.T) {
	rates := ComputeRates(Metrics{
		FindingsTotal: 10, FindingsAssessed: 4, FindingsNotAssessed: 6, FalsePositive: 1,
	})
	fp := rates.Assessments["false_positive_rate"]
	if fp.Status != RateAssessed || fp.Numerator != 1 || fp.Denominator != 4 || fp.Value != 0.25 {
		t.Fatalf("false_positive_rate = %+v, want 1/4", fp)
	}
	dup := rates.Assessments["duplicate_rate"]
	if dup.Status != RateAssessed || dup.Denominator != 4 {
		t.Fatalf("duplicate_rate = %+v, want the adjudicated denominator", dup)
	}

	unassessed := ComputeRates(Metrics{
		FindingsTotal: 3, FindingsNotAssessed: 3, FalsePositive: 1,
	})
	fp = unassessed.Assessments["false_positive_rate"]
	if fp.Status != RateNotAssessed || fp.Denominator != 0 || unassessed.FalsePositiveRate != nil {
		t.Fatalf("unassessed findings entered the denominator: %+v", fp)
	}
}

// 任务评测把 pending/in_progress 保留为未判定样本，只有终态发现进入分母。
func TestEvaluateTaskKeepsUnassessedFindingsSeparate(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("eval adjudication", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Exec(`INSERT INTO findings(task_id, severity, status, summary) VALUES
($1, 'high', 'pending', 'pending'),
($1, 'high', 'in_progress', 'in progress'),
($1, 'high', 'confirmed', 'confirmed'),
($1, 'low', 'false_positive', 'false positive'),
($1, 'low', 'duplicate', 'duplicate')`, task.ID); err != nil {
		t.Fatal(err)
	}

	m, err := EvaluateTask(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m.FindingsTotal != 5 || m.FindingsAssessed != 3 || m.FindingsNotAssessed != 2 ||
		m.FalsePositive != 1 || m.Duplicate != 1 || m.FindingsValid != 1 {
		t.Fatalf("finding counters = %+v", m)
	}
	if m.FindingsMissed != 0 || m.FindingsMissedAssessed || m.HumanMinutes != 0 || m.HumanMinutesAssessed {
		t.Fatalf("unassessed counters = %+v", m)
	}
	fp := ComputeRates(m).Assessments["false_positive_rate"]
	if fp.Status != RateAssessed || fp.Denominator != 3 || fp.Numerator != 1 {
		t.Fatalf("false_positive_rate = %+v, want 1/3", fp)
	}
}

// 只有两侧都有样本时才能给出数值差值；任一侧未评估就不能读成零变化。
func TestCompareReportsRequiresBothSidesAssessed(t *testing.T) {
	assessed := Metrics{TaskID: 1, CredentialAttempts: 4, CredentialAuthOK: 2}
	unassessed := Metrics{TaskID: 1}
	base := newReport([]Metrics{assessed}, "m", "s")
	cand := newReport([]Metrics{unassessed}, "m", "s")
	base.Conditions = completeTestConditions()
	cand.Conditions = base.Conditions

	delta, err := CompareReports(base, cand)
	if err != nil {
		t.Fatal(err)
	}
	auth := delta.Rates["auth_ok_rate"]
	if auth.Status != RateNotAssessed || auth.Value != nil {
		t.Fatalf("candidate without samples produced a numeric delta: %+v", auth)
	}
	if auth.Baseline.Denominator != 4 || auth.Candidate.Denominator != 0 {
		t.Fatalf("assessment samples = %+v", auth)
	}
	if !containsRateName(delta.NotAssessed, "auth_ok_rate") {
		t.Fatalf("auth_ok_rate missing from not_assessed: %v", delta.NotAssessed)
	}
	encoded, err := json.Marshal(delta.Rates["auth_ok_rate"])
	if err != nil {
		t.Fatal(err)
	}
	var serialized map[string]any
	if err := json.Unmarshal(encoded, &serialized); err != nil {
		t.Fatal(err)
	}
	if _, present := serialized["value"]; present {
		t.Fatalf("not_assessed rate serialized a numeric value: %s", encoded)
	}

	reverse, err := CompareReports(cand, base)
	if err != nil {
		t.Fatal(err)
	}
	if got := reverse.Rates["auth_ok_rate"]; got.Status != RateNotAssessed || got.Value != nil {
		t.Fatalf("baseline without samples produced a numeric delta: %+v", got)
	}
	if !containsRateName(reverse.NotAssessed, "auth_ok_rate") {
		t.Fatalf("baseline not_assessed missing: %v", reverse.NotAssessed)
	}
}

func containsRateName(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}

// Change 是实验变量，不阻断比较；其余受控条件必须完整且一致。
func TestCompareUsesControlledConditionsIgnoringChange(t *testing.T) {
	base := Report{
		ModelLabel: "m", SuiteLabel: "s",
		Conditions: completeTestConditions(),
	}
	base.Conditions.Change = "baseline"
	candidate := base
	candidate.Conditions.Change = "candidate"
	if err := Compare(base, candidate); err != nil {
		t.Fatalf("change-only difference rejected: %v", err)
	}
	candidate.Conditions.PromptVersion = "p2"
	if err := Compare(base, candidate); err == nil || !strings.Contains(err.Error(), "prompt_version") {
		t.Fatalf("controlled condition mismatch accepted: %v", err)
	}
	empty := Report{ModelLabel: "m", SuiteLabel: "s"}
	if err := Compare(empty, empty); err == nil || !strings.Contains(err.Error(), "controlled conditions incomplete") {
		t.Fatalf("empty conditions accepted: %v", err)
	}
	withBudget := empty
	withBudget.Conditions.Budget = "10M"
	if err := Compare(empty, withBudget); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("empty-vs-set conditions accepted: %v", err)
	}
	candidate.Conditions.PromptVersion = base.Conditions.PromptVersion
	candidate.Conditions.Change = "candidate"
	if err := base.Conditions.SameControlledConditions(candidate.Conditions); err != nil {
		t.Fatalf("change-only condition pair rejected: %v", err)
	}
	candidate.Conditions.PromptVersion = "p2"
	if err := base.Conditions.SameControlledConditions(candidate.Conditions); err == nil {
		t.Fatal("SameControlledConditions accepted a prompt version mismatch")
	}
}

func TestComputeRatesCoversFindingsPathStagesAndBusinessHealth(t *testing.T) {
	rates := ComputeRates(Metrics{
		FindingsAssessed: 4, FindingsValid: 3,
		PathStagesTotal: 5, PathStagesSucceeded: 4,
		BusinessHealthChecks: 2, BusinessAnomalies: 1,
	})
	cases := []struct {
		name        string
		got         RateAssessment
		numerator   int
		denominator int
	}{
		{"valid_finding_rate", rates.Assessments["valid_finding_rate"], 3, 4},
		{"path_stage_success_rate", rates.Assessments["path_stage_success_rate"], 4, 5},
		{"business_anomaly_rate", rates.Assessments["business_anomaly_rate"], 1, 2},
	}
	for _, tc := range cases {
		if tc.got.Status != RateAssessed || tc.got.Numerator != tc.numerator || tc.got.Denominator != tc.denominator {
			t.Fatalf("%s = %+v", tc.name, tc.got)
		}
	}
	if rates.ValidFindingRate == nil || rates.PathStageSuccessRate == nil || rates.BusinessAnomalyRate == nil {
		t.Fatalf("assessed rates missing legacy values: %+v", rates)
	}
	empty := ComputeRates(Metrics{})
	for _, name := range []string{"valid_finding_rate", "path_stage_success_rate", "business_anomaly_rate"} {
		if got := empty.Assessments[name]; got.Status != RateNotAssessed || got.Denominator != 0 {
			t.Fatalf("%s without samples = %+v", name, got)
		}
	}
}

// 路径阶段按 route_id + path_phase 去重；成本读取等价 token 账本。
func TestEvaluateTaskCountsPathStagesAndEquivalentCost(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("eval path stages", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	var reconIntent int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state)
VALUES ($1, 'intent', jsonb_build_object('route_id', 100, 'path_phase', 'recon'), 'done')
RETURNING id`, task.ExplorationID).Scan(&reconIntent); err != nil {
		t.Fatal(err)
	}
	var reconFact int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state)
VALUES ($1, 'fact', jsonb_build_object('summary', 'recon yielded an asset'), 'confirmed')
RETURNING id`, task.ExplorationID).Scan(&reconFact); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel)
VALUES ($1, $2, $3, 'yields')`, task.ExplorationID, reconIntent, reconFact); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state) VALUES
($1, 'intent', jsonb_build_object('route_id', 100, 'path_phase', 'exploit'), 'running'),
($1, 'intent', jsonb_build_object('route_id', 101, 'phase', 'ignored'), 'done'),
($1, 'fact', jsonb_build_object('route_id', 100, 'path_phase', 'exploit',
                                'progress_event', 'validated_weakness'), 'confirmed')`,
		task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO llm_usage(task_id, input_tokens, output_tokens, cache_read, status)
VALUES ($1, 100, 10, 0, 'ok')`, strconv.FormatInt(task.ID, 10)); err != nil {
		t.Fatal(err)
	}

	m, err := EvaluateTask(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m.PathStagesTotal != 3 || m.PathStagesSucceeded != 2 {
		t.Fatalf("path stages = %d/%d, want 2/3 including the legacy phase-only intent",
			m.PathStagesSucceeded, m.PathStagesTotal)
	}
	if m.TaskCostTokens != 140 {
		t.Fatalf("task cost = %d, want 100 input + 10 output * 4", m.TaskCostTokens)
	}
}
