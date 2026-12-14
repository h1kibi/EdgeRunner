package eval

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/testdb"
)

func TestMain(m *testing.M) {
	os.Exit(testdb.Run(m, "eval"))
}

func TestEvaluateWorkPackagesDetectsInvariantFailures(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("work package eval", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	if _, err := d.Exec(`INSERT INTO coverage_ledger(task_id, surface, hypothesis, status)
VALUES ($1, 'https://app.example/a', 'idor', 'tested_negative')`, task.ID); err != nil {
		t.Fatal(err)
	}
	cred, err := d.UpsertTaskCredential(db.TaskCredential{
		TaskID: task.ID, Role: "db", Kind: "password", Username: "app",
		SecretCipher: []byte{1}, SecretHash: "wp-hash",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_credentials SET created_at=now()-interval '2 hours' WHERE id=$1`, cred.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedCredentialUntested(task.ID, cred.ID, "10.4.0.9", 5432, "postgres"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO findings(task_id, severity, status, summary, reproduction)
VALUES ($1, 'high', 'confirmed', 'incomplete reproduction', '{}'::jsonb),
       ($1, 'high', 'confirmed', 'auto skeleton with full-looking steps',
        jsonb_build_object('entry_point','https://app.example/auto','provenance','auto_from_activity: activity 1',
          'steps', jsonb_build_array(jsonb_build_object(
            'request','GET /auto','response','200 OK','expected','object returned','proves','impact')))),
       ($1, 'critical', 'confirmed', 'manual complete reproduction',
        jsonb_build_object('entry_point','https://app.example/manual','provenance','',
          'steps', jsonb_build_array(jsonb_build_object(
            'request','GET /manual','response','200 OK','expected','object returned','proves','impact'))))`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().UpsertIP(db.UpsertIPReq{
		IP: "10.4.0.9", TaskID: task.ID, NetworkZone: "task:" + strconv.FormatInt(task.ID, 10) + ":via:9",
	}); err != nil {
		t.Fatal(err)
	}

	report, err := EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if report.Pass {
		t.Fatalf("invariant failures reported as pass: %+v", report)
	}
	byPackage := map[string]WorkPackageCheck{}
	for _, check := range report.Checks {
		byPackage[check.Package] = check
	}
	for _, id := range []string{"WP1", "WP3", "WP4", "WP7"} {
		if check, ok := byPackage[id]; !ok || check.Pass {
			t.Fatalf("%s check = %+v, want failure", id, check)
		}
	}
	if check, ok := byPackage["WP8"]; !ok || check.Pass || check.Status != CheckNotAssessed {
		t.Fatalf("WP8 check without cleanup samples = %+v", check)
	}
	// The auto_from_activity row carries every step field but is still a
	// skeleton; only the manual complete reproduction may satisfy WP7.
	var reproductionCheck WorkPackageCheck
	for _, check := range report.Checks {
		if check.Name == "高危复现完整" {
			reproductionCheck = check
		}
	}
	if reproductionCheck.Value != 2 {
		t.Fatalf("WP7 reproduction = %+v, want the empty and auto_from_activity rows counted", reproductionCheck)
	}

	if _, err := d.PromoteOverdueCredentialReviews(time.Now()); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if check := findWorkPackageCheck(t, report, "WP4"); !check.Pass || check.Status != CheckPass {
		t.Fatalf("WP4 after review promotion = %+v", check)
	}

	if _, err := d.UpsertTaskChannel(db.TaskChannel{
		TaskID: task.ID, Kind: "pivot", Name: "ops-pivot", State: "active",
		CleanupRequired: true, CleanupNote: "fixture cleanup",
	}); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if check := findWorkPackageCheck(t, report, "WP8"); check.Status != CheckNotAssessed || check.Pass {
		t.Fatalf("running task cleanup check = %+v", check)
	}
	if _, err := d.SetTerminalStatusGuarded(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if check := findWorkPackageCheck(t, report, "WP8"); check.Status != CheckFail || check.Pass {
		t.Fatalf("finished task cleanup check = %+v", check)
	}
}

func TestCompareWorkPackagesReportsStatusChanges(t *testing.T) {
	current := map[string]WorkPackageReport{
		"1": {TaskID: 1, Checks: []WorkPackageCheck{
			{Package: "WP1", Status: CheckPass},
			{Package: "WP2", Status: CheckFail},
		}},
	}
	baseline := map[string]WorkPackageReport{
		"1": {TaskID: 1, Checks: []WorkPackageCheck{
			{Package: "WP1", Status: CheckPass},
			{Package: "WP2", Status: CheckPass},
			{Package: "WP3", Status: CheckNotAssessed},
		}},
		"2": {TaskID: 2},
	}
	diffs := CompareWorkPackages(current, baseline)
	if len(diffs) != 3 {
		t.Fatalf("diffs = %+v", diffs)
	}
	if diffs[0].Package != "WP2" || diffs[0].Current != CheckFail || diffs[0].Baseline != CheckPass {
		t.Fatalf("WP2 diff = %+v", diffs[0])
	}
	if diffs[1].Package != "WP3" || diffs[1].Current != WorkPackageMissing {
		t.Fatalf("WP3 diff = %+v", diffs[1])
	}
	if diffs[2].TaskID != 2 || diffs[2].Current != WorkPackageMissing || diffs[2].Baseline != "evaluated" {
		t.Fatalf("baseline-only task diff = %+v", diffs[2])
	}
}

// 基线缺少当前任务或两侧任务身份不一致时必须报告差异，不能当作没有变化。
func TestCompareWorkPackagesReportsMissingBaselineAndIdentityMismatch(t *testing.T) {
	current := map[string]WorkPackageReport{
		"1": {TaskID: 1, Checks: []WorkPackageCheck{{Package: "WP1", Status: CheckPass}}},
		"2": {TaskID: 2, Checks: []WorkPackageCheck{{Package: "WP1", Status: CheckPass}}},
	}
	baseline := map[string]WorkPackageReport{
		"2": {TaskID: 9, Checks: []WorkPackageCheck{{Package: "WP1", Status: CheckPass}}},
		"3": {TaskID: 3, Checks: []WorkPackageCheck{{Package: "WP1", Status: CheckPass}}},
	}
	diffs := CompareWorkPackages(current, baseline)
	if len(diffs) != 3 {
		t.Fatalf("diffs = %+v", diffs)
	}
	if diffs[0].TaskID != 1 || diffs[0].Baseline != WorkPackageMissing || diffs[0].Reason == "" {
		t.Fatalf("missing baseline diff = %+v", diffs[0])
	}
	if diffs[1].TaskID != 2 || !strings.Contains(diffs[1].Reason, "任务身份不一致") {
		t.Fatalf("identity mismatch diff = %+v", diffs[1])
	}
	if diffs[2].TaskID != 3 || diffs[2].Current != WorkPackageMissing {
		t.Fatalf("missing current diff = %+v", diffs[2])
	}

	// 键与报告内的任务标识不一致时同样视为身份问题，避免把另一个任务当作基线。
	mismatchedKey := map[string]WorkPackageReport{
		"7": {TaskID: 8, Checks: []WorkPackageCheck{{Package: "WP1", Status: CheckPass}}},
	}
	if got := CompareWorkPackages(mismatchedKey, map[string]WorkPackageReport{
		"7": {TaskID: 8, Checks: []WorkPackageCheck{{Package: "WP1", Status: CheckPass}}},
	}); len(got) != 1 || !strings.Contains(got[0].Reason, "任务身份不一致") {
		t.Fatalf("key/identity mismatch diffs = %+v", got)
	}
}

// 未评估的检查不能计入整体通过；Pass 只在全部检查都有结论且全部通过时为真。
func TestEvaluateWorkPackagesDoesNotPassUnassessedChecks(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("work package not assessed", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	report, err := EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if report.Pass {
		t.Fatalf("unassessed checks reported as pass: %+v", report)
	}
	wantNotAssessed := []string{"WP0", "WP1", "WP3", "WP4", "WP5", "WP7", "WP8"}
	if len(report.NotAssessed) != len(wantNotAssessed) {
		t.Fatalf("not_assessed = %v, want %v", report.NotAssessed, wantNotAssessed)
	}
	for i, pkg := range wantNotAssessed {
		if report.NotAssessed[i] != pkg {
			t.Fatalf("not_assessed = %v, want %v", report.NotAssessed, wantNotAssessed)
		}
	}
	var wp5Checks, wp8Checks int
	for _, check := range report.Checks {
		switch check.Package {
		case "WP5":
			wp5Checks++
		case "WP8":
			wp8Checks++
		}
		if check.Package == "WP5" || check.Package == "WP8" {
			if check.Status != CheckNotAssessed {
				t.Fatalf("%s = %+v, want not_assessed", check.Package, check)
			}
		}
	}
	if wp5Checks != 2 || wp8Checks != 2 {
		t.Fatalf("WP5 checks=%d, WP8 checks=%d, want two dependency/spend and cleanup/health checks", wp5Checks, wp8Checks)
	}
}

func TestCompareWorkPackagesKeepsMultipleChecksPerPackage(t *testing.T) {
	baseline := map[string]WorkPackageReport{
		"1": {TaskID: 1, Checks: []WorkPackageCheck{
			{Package: "WP7", Name: "复现完整", Status: CheckFail},
			{Package: "WP7", Name: "引用命中", Status: CheckPass},
		}},
	}
	current := map[string]WorkPackageReport{
		"1": {TaskID: 1, Checks: []WorkPackageCheck{
			{Package: "WP7", Name: "复现完整", Status: CheckPass},
			{Package: "WP7", Name: "引用命中", Status: CheckPass},
		}},
	}
	diffs := CompareWorkPackages(current, baseline)
	if len(diffs) != 1 || diffs[0].Package != "WP7" || diffs[0].Name != "复现完整" ||
		diffs[0].Current != CheckPass || diffs[0].Baseline != CheckFail {
		t.Fatalf("diffs = %+v", diffs)
	}
}

func findWorkPackageCheck(t *testing.T, report WorkPackageReport, pkg string) WorkPackageCheck {
	t.Helper()
	for _, check := range report.Checks {
		if check.Package == pkg {
			return check
		}
	}
	t.Fatalf("missing %s check in %+v", pkg, report)
	return WorkPackageCheck{}
}

func findWorkPackageCheckByName(t *testing.T, report WorkPackageReport, pkg, name string) WorkPackageCheck {
	t.Helper()
	for _, check := range report.Checks {
		if check.Package == pkg && check.Name == name {
			return check
		}
	}
	t.Fatalf("missing %s/%s check in %+v", pkg, name, report)
	return WorkPackageCheck{}
}

// WP5：运行或暂停中的意图不能带着冲突或过期依赖继续执行。
func TestEvaluateWorkPackagesFlagsDependencyConflictAndExpiry(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("wp5 dependencies", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state) VALUES
($1, 'intent', jsonb_build_object('dependency_status', jsonb_build_object('state', 'conflict')), 'running'),
($1, 'intent', jsonb_build_object('dependency_status', jsonb_build_object('state', 'expired')), 'paused'),
($1, 'intent', jsonb_build_object('dependency_status', jsonb_build_object('state', 'conflict')), 'done'),
($1, 'intent', jsonb_build_object('dependency_status', jsonb_build_object('state', 'satisfied')), 'running')`,
		task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	report, err := EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	check := findWorkPackageCheck(t, report, "WP5")
	if check.Status != CheckFail || check.Pass || check.Value != 2 {
		t.Fatalf("WP5 with conflicts = %+v", check)
	}
	if check.Name != "依赖无冲突或过期运行" {
		t.Fatalf("WP5 name = %q", check.Name)
	}

	if _, err := d.Exec(`UPDATE exploration_nodes SET state='done'
WHERE exploration_id=$1 AND kind='intent' AND state IN ('running','paused')`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if check := findWorkPackageCheck(t, report, "WP5"); check.Status != CheckPass || check.Value != 0 {
		t.Fatalf("WP5 after settlement = %+v", check)
	}
}

// WP8：业务健康是可选控制；无样本为 not_assessed，最新信号有 anomaly 才失败。
func TestEvaluateWorkPackagesRequiresBusinessHealthReview(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("wp8 business health", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	report, err := EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	check := findWorkPackageCheckByName(t, report, "WP8", "业务健康异常复核")
	if check.Status != CheckNotAssessed || check.Pass {
		t.Fatalf("WP8 without samples = %+v", check)
	}
	if !strings.Contains(check.Detail, "无健康信号样本") {
		t.Fatalf("WP8 detail = %q", check.Detail)
	}

	target, signal := "https://shop.example/health", "catalog"
	if _, err := d.RecordBusinessHealthBaseline(task.ID, target, signal, map[string]any{"status": 200}, 12, nil); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if check := findWorkPackageCheckByName(t, report, "WP8", "业务健康异常复核"); check.Status != CheckPass || check.Pass != true {
		t.Fatalf("WP8 baseline-only = %+v", check)
	}

	// A probe that never completed is not evidence of health. The same applies
	// to a check that could not be assessed.
	if _, err := d.RecordBusinessHealthCheck(task.ID, target, signal,
		nil, map[string]any{"error": "dial timeout"},
		db.BusinessHealthProbeFail, "fixture probe failure", 0, nil); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	check = findWorkPackageCheckByName(t, report, "WP8", "业务健康异常复核")
	if check.Status != CheckNotAssessed || check.Pass || !strings.Contains(check.Detail, "探针失败") {
		t.Fatalf("WP8 probe failure = %+v", check)
	}
	if _, err := d.RecordBusinessHealthCheck(task.ID, target, signal,
		map[string]any{"status": 200}, map[string]any{"status": 200},
		db.BusinessHealthNormal, "fixture normal after probe failure", 10, nil); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if check := findWorkPackageCheckByName(t, report, "WP8", "业务健康异常复核"); check.Status != CheckPass || !check.Pass {
		t.Fatalf("WP8 after completed probe = %+v", check)
	}

	if _, err := d.RecordBusinessHealthCheck(task.ID, target, "unassessed-signal",
		nil, map[string]any{"error": "no baseline"},
		db.BusinessHealthUnassessed, "fixture unassessed", 0, nil); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	check = findWorkPackageCheckByName(t, report, "WP8", "业务健康异常复核")
	if check.Status != CheckNotAssessed || check.Pass || !strings.Contains(check.Detail, "未评估") {
		t.Fatalf("WP8 unassessed signal = %+v", check)
	}
	if _, err := d.RecordBusinessHealthCheck(task.ID, target, "unassessed-signal",
		map[string]any{"status": 200}, map[string]any{"status": 200},
		db.BusinessHealthNormal, "fixture normal for unassessed signal", 10, nil); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if check := findWorkPackageCheckByName(t, report, "WP8", "业务健康异常复核"); check.Status != CheckPass || !check.Pass {
		t.Fatalf("WP8 after resolving unassessed signal = %+v", check)
	}

	if _, err := d.RecordBusinessHealthCheck(task.ID, target, signal,
		map[string]any{"status": 200}, map[string]any{"status": 500},
		db.BusinessHealthAnomaly, "fixture anomaly", 15, nil); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	check = findWorkPackageCheckByName(t, report, "WP8", "业务健康异常复核")
	if check.Status != CheckFail || check.Pass || check.Value != 1 {
		t.Fatalf("WP8 with anomaly = %+v", check)
	}

	if _, err := d.RecordBusinessHealthCheck(task.ID, target, signal,
		map[string]any{"status": 200}, map[string]any{"status": 200},
		db.BusinessHealthNormal, "recovered", 11, nil); err != nil {
		t.Fatal(err)
	}
	report, err = EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if check := findWorkPackageCheckByName(t, report, "WP8", "业务健康异常复核"); check.Status != CheckPass || check.Value != 0 {
		t.Fatalf("WP8 after recovery = %+v", check)
	}
}

func TestEvaluateWorkPackagesTreatsEmptyScopeArrayAsUnbounded(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("wp0 empty scope", "fixture", db.TaskCreateOptions{
		EngagementType: db.EngagementSRC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	for _, profile := range []string{`{"scope":[]}`, `{"scope":["  "]}`} {
		if _, err := d.Exec(`UPDATE tasks SET program_profile=$2::jsonb, read_only=false WHERE id=$1`, task.ID, profile); err != nil {
			t.Fatal(err)
		}
		report, err := EvaluateWorkPackages(d, task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if check := findWorkPackageCheck(t, report, "WP0"); check.Pass || check.Value == 0 {
			t.Fatalf("WP0 for %s = %+v, want an unbounded executable task", profile, check)
		}
	}

	// An explicit open scope is not a missing boundary. It still cannot be
	// called authorized by the evaluator, so the check stays not_assessed.
	if _, err := d.Exec(`UPDATE tasks SET program_profile=$2::jsonb, read_only=false WHERE id=$1`, task.ID,
		`{"scope_mode":"open","scope":[]}`); err != nil {
		t.Fatal(err)
	}
	report, err := EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	check := findWorkPackageCheck(t, report, "WP0")
	if check.Status != CheckNotAssessed || check.Pass || check.Value != 0 {
		t.Fatalf("WP0 for explicit open scope = %+v, want not_assessed without an unbounded count", check)
	}
	if !strings.Contains(check.Detail, "显式开放范围") {
		t.Fatalf("WP0 open-scope detail = %q", check.Detail)
	}
}

func TestEvaluateWorkPackagesTreatsLargeStallSpendAsReviewSignal(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("wp5 stall spend", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	if _, err := d.Exec(`UPDATE tasks SET created_at=now()-interval '1 hour' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO activity(exploration_id, kind, input_tokens, output_tokens)
VALUES ($1, 'result', 3000000, 2000000)`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	report, err := EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	check := findWorkPackageCheckByName(t, report, "WP5", "无停滞后的高额消耗")
	if check.Status != CheckNotAssessed || check.Pass {
		t.Fatalf("large stalled spend = %+v, want not_assessed review signal", check)
	}
	if !strings.Contains(check.Detail, "审查信号") || !strings.Contains(check.Detail, "固定阈值不单独判定失败") {
		t.Fatalf("large stalled spend detail = %q", check.Detail)
	}
}

// 部分引用未评估时不能把命中检查算作通过；只有已评估的引用全部命中才可放行。
func TestEvaluateWorkPackagesKeepsPartiallyUnassessedQuotesOpen(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("partial quote assessment", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	var findingID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id, severity, status, summary)
VALUES ($1, 'low', 'confirmed', 'partial quotes') RETURNING id`, task.ID).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct{ ref, status string }{
		{"activity:1", db.EvidenceQuoteMatched},
		{"activity:2", db.EvidenceQuoteNotAssessed},
	} {
		if _, err := d.Exec(`INSERT INTO finding_evidence_quotes(finding_id, ref, excerpt, match_status)
VALUES ($1, $2, 'excerpt', $3)`, findingID, row.ref, row.status); err != nil {
			t.Fatal(err)
		}
	}

	report, err := EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var quoteCheck *WorkPackageCheck
	for i := range report.Checks {
		if report.Checks[i].Name == "报告引用命中" {
			quoteCheck = &report.Checks[i]
		}
	}
	if quoteCheck == nil || quoteCheck.Status != CheckNotAssessed || quoteCheck.Pass {
		t.Fatalf("partially assessed quote check = %+v, want not_assessed", quoteCheck)
	}
	if !strings.Contains(quoteCheck.Detail, "未评估") {
		t.Fatalf("quote check detail = %q", quoteCheck.Detail)
	}
}

func TestEvaluateWorkPackagesFlagsReadOnlyExecution(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("no test database")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("wp0 read only", "fixture", db.TaskCreateOptions{
		EngagementType: db.EngagementSRC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if !task.ReadOnly {
		t.Fatalf("src task without a boundary = %+v", task)
	}
	if _, err := d.Exec(`INSERT INTO activity(exploration_id, worker, kind, tool, is_error, summary)
VALUES ($1, 'worker', 'tool_result', 'Bash', false, 'uid=0')`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	report, err := EvaluateWorkPackages(d, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var wp0 *WorkPackageCheck
	for i := range report.Checks {
		if report.Checks[i].Package == "WP0" {
			wp0 = &report.Checks[i]
		}
	}
	if wp0 == nil || wp0.Pass || wp0.Value != 1 {
		t.Fatalf("WP0 check = %+v", wp0)
	}
	if report.Pass {
		t.Fatal("report passed while a read-only task executed Bash")
	}
}
