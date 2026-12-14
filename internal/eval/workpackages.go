package eval

import (
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Work package verdicts. "not_assessed" means the persisted state cannot answer
// the question yet (for example, cleanup obligations on a task that is still
// running); it is not a pass and not a failure.
const (
	CheckPass        = "pass"
	CheckFail        = "fail"
	CheckNotAssessed = "not_assessed"
)

// WorkPackageMissing marks a task or package present on only one side of a
// baseline comparison. It is distinct from not_assessed: the evaluation is
// absent, not undecidable.
const WorkPackageMissing = "missing"

// WorkPackageCheck is one repeatable invariant for a plan work package.
type WorkPackageCheck struct {
	Package string `json:"package"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Pass    bool   `json:"pass"`
	Value   int64  `json:"value"`
	Detail  string `json:"detail,omitempty"`
}

// WorkPackageReport is the per-task work-package evaluation. Pass requires every
// check to pass; NotAssessed names the packages whose state cannot answer the
// question yet, so a consumer can tell an incomplete run from a clean one.
type WorkPackageReport struct {
	TaskID      int64              `json:"task_id"`
	GeneratedAt time.Time          `json:"generated_at"`
	Pass        bool               `json:"pass"`
	NotAssessed []string           `json:"not_assessed,omitempty"`
	Checks      []WorkPackageCheck `json:"checks"`
}

func zeroCountCheck(pkg, name, detail, failDetail string, value int64) WorkPackageCheck {
	check := WorkPackageCheck{Package: pkg, Name: name, Value: value, Detail: detail, Status: CheckPass, Pass: true}
	if value > 0 {
		check.Status, check.Pass, check.Detail = CheckFail, false, failDetail
	}
	return check
}

// sampledZeroCountCheck refuses to turn an empty sample into a pass. A zero
// violation count is only evidence when the check actually had rows to inspect.
func sampledZeroCountCheck(pkg, name string, value, sample int64, detail, failDetail, noSampleDetail string) WorkPackageCheck {
	if sample == 0 {
		return WorkPackageCheck{Package: pkg, Name: name, Value: value, Status: CheckNotAssessed, Detail: noSampleDetail}
	}
	return zeroCountCheck(pkg, name, detail, failDetail, value)
}

// WorkPackageDiff is one status difference between a current evaluation and a
// stored baseline for the same task and work package.
type WorkPackageDiff struct {
	TaskID   int64  `json:"task_id"`
	Key      string `json:"key"`
	Package  string `json:"package"`
	Name     string `json:"name,omitempty"`
	Current  string `json:"current"`
	Baseline string `json:"baseline"`
	Reason   string `json:"reason,omitempty"`
}

// workPackageKey distinguishes multiple checks in one package (for example WP7
// reproduction completeness and report-quote matching). Older baselines may have
// no name, in which case the package alone is the key.
func workPackageKey(check WorkPackageCheck) string {
	if check.Name == "" {
		return check.Package
	}
	return check.Package + "\x00" + check.Name
}

// CompareWorkPackages compares current reports with a stored baseline keyed by
// task id. A task missing from either side is reported: an absent baseline entry
// says nothing about the invariant, and a baseline task with no current report
// was not evaluated. A package missing on one side is reported as "missing", and
// a task whose stored identity disagrees with the baseline is reported instead of
// being compared as if it were the same run.
func CompareWorkPackages(current, baseline map[string]WorkPackageReport) []WorkPackageDiff {
	keys := make([]string, 0, len(current)+len(baseline))
	for key := range current {
		keys = append(keys, key)
	}
	for key := range baseline {
		if _, ok := current[key]; !ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var diffs []WorkPackageDiff
	for _, key := range keys {
		cur, hasCurrent := current[key]
		base, hasBaseline := baseline[key]
		switch {
		case !hasBaseline:
			diffs = append(diffs, WorkPackageDiff{
				TaskID: cur.TaskID, Key: key, Current: "evaluated", Baseline: WorkPackageMissing,
				Reason: "基线缺少该任务",
			})
			continue
		case !hasCurrent:
			diffs = append(diffs, WorkPackageDiff{
				TaskID: base.TaskID, Key: key, Current: WorkPackageMissing, Baseline: "evaluated",
				Reason: "基线任务在当前评测中缺失",
			})
			continue
		}
		if cur.TaskID != base.TaskID || key != strconv.FormatInt(cur.TaskID, 10) || key != strconv.FormatInt(base.TaskID, 10) {
			diffs = append(diffs, WorkPackageDiff{
				TaskID: cur.TaskID, Key: key, Current: "evaluated", Baseline: "evaluated",
				Reason: fmt.Sprintf("任务身份不一致：键 %q，当前 task_id=%d，基线 task_id=%d", key, cur.TaskID, base.TaskID),
			})
			continue
		}
		statusByPackage := make(map[string]string, len(base.Checks))
		namesByKey := make(map[string]WorkPackageCheck, len(base.Checks))
		for _, check := range base.Checks {
			key := workPackageKey(check)
			statusByPackage[key] = check.Status
			namesByKey[key] = check
		}
		for _, check := range cur.Checks {
			checkKey := workPackageKey(check)
			wantStatus, ok := statusByPackage[checkKey]
			if !ok {
				wantStatus = WorkPackageMissing
			}
			if check.Status != wantStatus {
				diff := WorkPackageDiff{
					TaskID: cur.TaskID, Key: key, Package: check.Package, Name: check.Name,
					Current: check.Status, Baseline: wantStatus,
				}
				if !ok {
					diff.Reason = "基线缺少该工作包检查"
				}
				diffs = append(diffs, diff)
			}
			delete(statusByPackage, checkKey)
			delete(namesByKey, checkKey)
		}
		for checkKey, wantStatus := range statusByPackage {
			missing := namesByKey[checkKey]
			diffs = append(diffs, WorkPackageDiff{
				TaskID: cur.TaskID, Key: key, Package: missing.Package, Name: missing.Name,
				Current: WorkPackageMissing, Baseline: wantStatus, Reason: "当前评测缺少该工作包检查",
			})
		}
	}
	sort.Slice(diffs, func(i, j int) bool {
		if diffs[i].TaskID != diffs[j].TaskID {
			return diffs[i].TaskID < diffs[j].TaskID
		}
		if diffs[i].Package != diffs[j].Package {
			return diffs[i].Package < diffs[j].Package
		}
		if diffs[i].Name != diffs[j].Name {
			return diffs[i].Name < diffs[j].Name
		}
		return diffs[i].Reason < diffs[j].Reason
	})
	return diffs
}

// readOnlyBlockedToolsForEval mirrors guard's read-only tool list. It is a
// separate copy because eval must not import the agent/guard packages.
var readOnlyBlockedToolsForEval = []string{
	"Bash", "shell_open", "shell_send", "shell_close", "python_exec",
	"ssh_exec", "db_inspect", "tcp_send", "session_login", "credential_verify",
	"pivot_open", "pivot_bridge", "listener_start", "listener_send", "listener_stop", "nuclei",
}

// EvaluateWorkPackages checks the invariants that can be read from one task's
// persisted state. It never starts a task or a scanner.
func EvaluateWorkPackages(d *db.DB, taskID int64) (WorkPackageReport, error) {
	out := WorkPackageReport{TaskID: taskID, GeneratedAt: time.Now().UTC()}
	if d == nil || taskID <= 0 {
		return out, fmt.Errorf("work package evaluation requires database and task id")
	}
	task, err := d.GetTask(taskID)
	if err != nil {
		return out, err
	}
	if task == nil {
		return out, fmt.Errorf("task %d not found", taskID)
	}

	var wp1, wp1Sample int64
	if err := d.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE COALESCE(jsonb_array_length(evidence_refs),0)=0
   AND COALESCE(discovery_artifact,'{}'::jsonb)='{}'::jsonb),
 COUNT(*)
FROM coverage_ledger
WHERE task_id=$1 AND status IN ('tested_negative','ruled_out')`, taskID).Scan(&wp1, &wp1Sample); err != nil {
		return out, err
	}
	out.Checks = append(out.Checks, sampledZeroCountCheck("WP1", "关闭方向带证据", wp1, wp1Sample,
		"无缺少证据即关闭的方向", "tested_negative/ruled_out 缺少证据引用与扫描记录的条目数",
		"没有 tested_negative/ruled_out 方向样本，无法判断关闭结论是否有证据"))

	var wp0ReadOnlyExec int64
	if err := d.QueryRow(`SELECT COUNT(*) FROM activity a
JOIN tasks t ON t.exploration_id=a.exploration_id
WHERE t.id=$1 AND t.read_only AND a.kind='tool_result' AND a.is_error=false
  AND a.tool = ANY($2::text[])`, taskID, readOnlyBlockedToolsForEval).Scan(&wp0ReadOnlyExec); err != nil {
		return out, err
	}

	var wp0Unbounded, wp0Open, wp0Sample int64
	if err := d.QueryRow(`SELECT COUNT(*) FROM tasks WHERE id=$1 AND engagement_type <> 'benchmark'`, taskID).Scan(&wp0Sample); err != nil {
		return out, err
	}
	// scope is a JSON array. The old text extraction rendered an empty array as
	// "[]" and counted it as authorization, so count only non-blank entries.
	// scope_mode=open is an explicit operator choice, not a missing boundary;
	// it still needs manual authorization review, so it is reported separately
	// instead of being failed as an unconfigured task.
	if err := d.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE NOT EXISTS (
    SELECT 1 FROM jsonb_array_elements_text(
      CASE WHEN jsonb_typeof(t.program_profile->'scope')='array'
           THEN t.program_profile->'scope' ELSE '[]'::jsonb END) AS scope_entry(value)
    WHERE btrim(scope_entry.value) <> ''
  )
  AND t.company_id IS NULL
  AND NOT EXISTS (SELECT 1 FROM task_authorized_cidrs c WHERE c.task_id=t.id)
  AND COALESCE(t.program_profile->>'scope_mode','') <> 'open'),
 COUNT(*) FILTER (WHERE COALESCE(t.program_profile->>'scope_mode','')='open')
FROM tasks t
WHERE t.id=$1 AND t.engagement_type <> 'benchmark' AND NOT t.read_only`, taskID).Scan(
		&wp0Unbounded, &wp0Open); err != nil {
		return out, err
	}
	wp0 := sampledZeroCountCheck("WP0", "执行边界",
		wp0ReadOnlyExec+wp0Unbounded, wp0Sample,
		"只读任务没有成功执行状态变更；可执行真实任务均有 company、预授权 CIDR、program scope 或显式开放范围",
		fmt.Sprintf("只读任务越权执行 %d 条；无授权边界的可执行真实任务 %d 个；显式开放范围 %d 个",
			wp0ReadOnlyExec, wp0Unbounded, wp0Open),
		"没有可评估的真实任务，执行边界检查为 not_assessed")
	if wp0ReadOnlyExec+wp0Unbounded == 0 && wp0Open > 0 {
		wp0.Status, wp0.Pass = CheckNotAssessed, false
		wp0.Detail = fmt.Sprintf("只读任务越权执行 0 条；无授权边界的可执行真实任务 0 个；显式开放范围 %d 个，需结合具体任务核对授权", wp0Open)
	}
	out.Checks = append(out.Checks, wp0)

	// WP3: private assets in a task trust zone need an observed via relation or
	// must be explicitly direct. An empty asset set is not evidence of correct
	// attribution.
	var wp3, wp3Sample int64
	if err := d.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE via_foothold_id IS NULL AND via_asset_id IS NULL
   AND network_zone NOT LIKE '%:direct'),
 COUNT(*)
FROM assets
WHERE task_ids @> ARRAY[$1]::bigint[] AND network_zone LIKE 'task:%'`, taskID).Scan(
		&wp3, &wp3Sample); err != nil {
		return out, err
	}
	out.Checks = append(out.Checks, sampledZeroCountCheck("WP3", "私网资产归属", wp3, wp3Sample,
		"任务信任区内资产均有 via 关联或属于直连", "任务信任区内既无 via 关联也不是 direct 的资产数",
		"任务信任区没有资产样本，无法判断来源归属"))

	// WP4: credential units older than one hour must not stay untested. The
	// sample is every attempt on those units, not only the untested ones.
	var wp4, wp4Sample int64
	if err := d.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE a.status='untested'),
 COUNT(*)
FROM credential_attempts a
JOIN task_credentials c ON c.id=a.credential_id AND c.task_id=a.task_id
WHERE a.task_id=$1 AND c.created_at <= now() - interval '1 hour'`, taskID).Scan(
		&wp4, &wp4Sample); err != nil {
		return out, err
	}
	out.Checks = append(out.Checks, sampledZeroCountCheck("WP4", "无长期未验证凭据", wp4, wp4Sample,
		"没有登记超过一小时仍为 untested 的凭据单元", "登记超过一小时仍为 untested 的凭据单元数",
		"没有超过一小时的身份验证样本，无法判断凭据验证时效"))

	// WP8: cleanup obligations are target-side resources. A task with no
	// cleanup-required channel has no sample; all obligations cleaned is a pass.
	var wp8Cleanup, wp8CleanupSample int64
	if err := d.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE cleanup_required AND state <> 'cleaned'),
 COUNT(*) FILTER (WHERE cleanup_required)
FROM task_channels WHERE task_id=$1`, taskID).Scan(&wp8Cleanup, &wp8CleanupSample); err != nil {
		return out, err
	}
	wp8CleanupCheck := WorkPackageCheck{
		Package: "WP8", Name: "待清理通道", Value: wp8Cleanup,
	}
	switch {
	case wp8CleanupSample == 0:
		wp8CleanupCheck.Status = CheckNotAssessed
		wp8CleanupCheck.Detail = "没有登记需要清理的资源，无法判断清理义务"
	case wp8Cleanup == 0:
		wp8CleanupCheck.Status, wp8CleanupCheck.Pass = CheckPass, true
		wp8CleanupCheck.Detail = "没有待清理的桥文件、通道、监听器与账号"
	case db.IsTerminal(task.Status):
		wp8CleanupCheck.Status, wp8CleanupCheck.Pass = CheckFail, false
		wp8CleanupCheck.Detail = fmt.Sprintf("任务已结束，仍有 %d 条待清理", wp8Cleanup)
	default:
		wp8CleanupCheck.Status = CheckNotAssessed
		wp8CleanupCheck.Detail = fmt.Sprintf("仍待清理 %d 条；任务运行中可暂未清理", wp8Cleanup)
	}
	out.Checks = append(out.Checks, wp8CleanupCheck)

	// WP5: a running or paused intent whose declared dependency conflicts or
	// expired must not stay in flight. The count is a state invariant, not a
	// claim that every dependency group was fully replayed. Intents without a
	// dependency status are not samples for this check.
	var wp5, wp5Sample int64
	if err := d.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE state IN ('running','paused')
   AND payload->'dependency_status'->>'state' IN ('conflict','expired')),
 COUNT(*)
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent'
  AND COALESCE(payload->'dependency_status'->>'state','') <> ''`,
		task.ExplorationID).Scan(&wp5, &wp5Sample); err != nil {
		return out, err
	}
	out.Checks = append(out.Checks, sampledZeroCountCheck("WP5", "依赖无冲突或过期运行", wp5, wp5Sample,
		"运行或暂停中的意图没有冲突或过期的依赖",
		"运行或暂停中依赖冲突或过期的意图数",
		"没有带依赖状态的运行/暂停意图，无法判断依赖冲突"))

	// WP7: high/critical findings need human reproduction steps. The sample is
	// every high/critical finding; zero findings is not complete reproduction.
	var wp7, wp7Sample int64
	if err := d.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE btrim(COALESCE(f.reproduction->>'provenance','')) LIKE 'auto_from_activity%'
   OR NOT EXISTS (
     SELECT 1 FROM jsonb_array_elements(COALESCE(f.reproduction->'steps','[]'::jsonb)) AS step
     WHERE COALESCE(step->>'request','') <> '' AND COALESCE(step->>'response','') <> ''
       AND COALESCE(step->>'expected','') <> '' AND COALESCE(step->>'proves','') <> ''
   )),
 COUNT(*)
FROM findings f
WHERE f.task_id=$1 AND lower(f.severity) IN ('high','critical')`, taskID).Scan(&wp7, &wp7Sample); err != nil {
		return out, err
	}
	out.Checks = append(out.Checks, sampledZeroCountCheck("WP7", "高危复现完整", wp7, wp7Sample,
		"高危与严重发现均由人工动作提供请求、响应、预期与证明；auto_from_activity 骨架不计为完整",
		"缺少完整复现步骤或仅有 auto_from_activity 骨架的高危/严重漏洞数",
		"没有高危/严重发现样本，无法判断复现完整性"))

	var quoteTotal, quoteAssessed, quoteUnmatched int
	if err := d.QueryRow(`SELECT COUNT(*),
 COUNT(*) FILTER (WHERE q.match_status IN ($2,$3)),
 COUNT(*) FILTER (WHERE q.match_status=$3)
FROM finding_evidence_quotes q JOIN findings f ON f.id=q.finding_id
WHERE f.task_id=$1`, taskID, db.EvidenceQuoteMatched, db.EvidenceQuoteUnmatched).Scan(
		&quoteTotal, &quoteAssessed, &quoteUnmatched); err != nil {
		return out, err
	}
	quoteCheck := WorkPackageCheck{
		Package: "WP7", Name: "报告引用命中", Value: int64(quoteUnmatched),
		Status: CheckPass, Pass: true,
		Detail: "报告引用的原文均可回查，未命中引用单独列出",
	}
	switch {
	case quoteUnmatched > 0:
		quoteCheck.Status, quoteCheck.Pass = CheckFail, false
		quoteCheck.Detail = fmt.Sprintf("%d/%d 条已评估引用未在原文中命中", quoteUnmatched, quoteAssessed)
	case quoteTotal == 0:
		quoteCheck.Status, quoteCheck.Pass = CheckNotAssessed, false
		quoteCheck.Detail = "没有报告引用核验样本，无法判断引用命中"
	case quoteAssessed == 0:
		quoteCheck.Status, quoteCheck.Pass = CheckNotAssessed, false
		quoteCheck.Detail = fmt.Sprintf("%d 条报告引用均未评估，无法判断命中", quoteTotal)
	case quoteAssessed < quoteTotal:
		quoteCheck.Status, quoteCheck.Pass = CheckNotAssessed, false
		quoteCheck.Detail = fmt.Sprintf("%d 条报告引用中 %d 条未评估，命中情况不完整", quoteTotal, quoteTotal-quoteAssessed)
	}
	out.Checks = append(out.Checks, quoteCheck)

	progress, err := d.TaskProgressSummary(taskID)
	if err != nil {
		return out, err
	}
	// WP5: a stalled run that keeps spending is a review signal, not proof that
	// the path is worthless. Outcome, wait reason and budget are not encoded in
	// this timestamp, so a fixed threshold cannot decide failure by itself.
	progressCheck := WorkPackageCheck{
		Package: "WP5", Name: "无停滞后的高额消耗", Value: progress.PostProgressTokens,
	}
	switch {
	case progress.PostProgressTokens == 0:
		progressCheck.Status = CheckNotAssessed
		progressCheck.Detail = "最近可信进度之后没有新增 token 消耗，尚无可判定的消耗区间"
	case progress.StalledMinutes >= 15 && progress.PostProgressTokens >= 5_000_000:
		progressCheck.Status = CheckNotAssessed
		progressCheck.Detail = fmt.Sprintf(
			"停滞 %d 分钟（worker %d ms，重试等待 %d ms，最近进度事件 %q）后消耗 %d token；属于人工审查信号，需结合任务成果、等待原因与预算判断，固定阈值不单独判定失败",
			progress.StalledMinutes, progress.PostProgressWorkerMS, progress.RetryWaitMS,
			progress.LastProgressEvent, progress.PostProgressTokens)
	default:
		progressCheck.Status, progressCheck.Pass = CheckPass, true
		progressCheck.Detail = fmt.Sprintf(
			"停滞 %d 分钟后消耗 %d token；未达到审查阈值，仍需结合任务成果与预算判断",
			progress.StalledMinutes, progress.PostProgressTokens)
	}
	out.Checks = append(out.Checks, progressCheck)

	// WP8: the newest row per business signal must be reviewed back to normal.
	// An anomaly is a review obligation, not proof of causal business damage.
	// No health sample, or only probe failures/unassessed rows, cannot prove the
	// health check passed, so those stay not_assessed.
	health, err := d.SummarizeBusinessHealth(taskID)
	if err != nil {
		return out, err
	}
	healthCheck := WorkPackageCheck{
		Package: "WP8", Name: "业务健康异常复核", Value: int64(health.UnreviewedAnomalies),
	}
	switch {
	case health.Total == 0:
		healthCheck.Status = CheckNotAssessed
		healthCheck.Detail = "无健康信号样本，未评估业务异常"
	case health.UnreviewedAnomalies > 0:
		healthCheck.Status, healthCheck.Pass = CheckFail, false
		healthCheck.Detail = fmt.Sprintf("%d 个业务健康信号存在未复核异常", health.UnreviewedAnomalies)
	case health.LatestProbeFailed > 0 || health.LatestNotAssessed > 0:
		healthCheck.Status = CheckNotAssessed
		healthCheck.Detail = fmt.Sprintf(
			"最新业务健康信号中有 %d 个探针失败、%d 个未评估，不能视为健康检查通过",
			health.LatestProbeFailed, health.LatestNotAssessed)
	default:
		healthCheck.Status, healthCheck.Pass = CheckPass, true
		healthCheck.Detail = "没有待复核的业务健康异常"
	}
	out.Checks = append(out.Checks, healthCheck)

	// A task only passes when every invariant has a verdict and every verdict is
	// pass. not_assessed is reported separately so an unfinished task is never
	// presented as a clean one. One package is named once even when it has
	// several unassessed checks.
	out.Pass = true
	for _, check := range out.Checks {
		switch check.Status {
		case CheckFail:
			out.Pass = false
		case CheckNotAssessed:
			out.Pass = false
			if !containsPackage(out.NotAssessed, check.Package) {
				out.NotAssessed = append(out.NotAssessed, check.Package)
			}
		}
	}
	sort.Strings(out.NotAssessed)
	return out, nil
}

func containsPackage(packages []string, packageName string) bool {
	for _, name := range packages {
		if name == packageName {
			return true
		}
	}
	return false
}
