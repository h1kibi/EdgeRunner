// Package eval computes repeatable task-level metrics for A/B comparisons.
package eval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Metrics is one task's evaluation snapshot. Approximate fields are named so a
// report cannot mistake them for a full graph replay.
type Metrics struct {
	TaskID                   int64  `json:"task_id"`
	Status                   string `json:"status"`
	ControlPlaneFootholds    int    `json:"control_plane_footholds"`
	AssetsWithVia            int    `json:"assets_with_via"`
	AssetsTotal              int    `json:"assets_total"`
	PathHopsApprox           int    `json:"path_hops_approx"`
	CredentialAuthOK         int    `json:"credential_auth_ok"`
	CredentialAttempts       int    `json:"credential_attempts"`
	HighCriticalFindings     int    `json:"high_critical_findings"`
	HighCriticalReproduction int    `json:"high_critical_reproduction_complete"`
	TrafficBindings          int    `json:"traffic_bindings"`
	FindingsTotal            int    `json:"findings_total"`
	// FindingsAssessed counts findings with a terminal triage verdict. The
	// adjudication rates use it as the denominator, so pending or in-progress
	// findings cannot dilute a false-positive or duplicate rate.
	FindingsAssessed int `json:"findings_assessed"`
	// FindingsNotAssessed keeps the samples without a verdict visible instead of
	// folding them into the denominator.
	FindingsNotAssessed int `json:"findings_not_assessed"`
	// FindingsValid counts confirmed or fixed findings. A valid rate uses the
	// adjudicated count as its denominator.
	FindingsValid int `json:"findings_valid"`
	// FindingsMissed has no reliable database source; FindingsMissedAssessed
	// stays false so a zero is never read as "no missed findings".
	FindingsMissed         int  `json:"findings_missed"`
	FindingsMissedAssessed bool `json:"findings_missed_assessed"`
	FalsePositive          int  `json:"false_positive"`
	Duplicate              int  `json:"duplicate"`
	// Report evidence quoting is measured separately from finding verdicts. A
	// quote can be matched, demonstrably absent, or unassessable; only matched +
	// unmatched form the hit-rate denominator.
	EvidenceQuotesTotal       int `json:"evidence_quotes_total"`
	EvidenceQuotesMatched     int `json:"evidence_quotes_matched"`
	EvidenceQuotesUnmatched   int `json:"evidence_quotes_unmatched"`
	EvidenceQuotesNotAssessed int `json:"evidence_quotes_not_assessed"`
	CleanupRequired           int `json:"cleanup_required"`
	CleanupDone               int `json:"cleanup_done"`
	CoverageTested            int `json:"coverage_tested"`
	CoverageUntested          int `json:"coverage_untested"`
	CoverageBlocked           int `json:"coverage_blocked"`
	CoverageUnknown           int `json:"coverage_unknown"`
	// PolicyRejections counts tool failures whose metadata records a structured
	// policy-denial category. PolicyRejectionsLegacy keeps older rows that only
	// carry the previous Chinese summary text, so the two sources never mix.
	PolicyRejections       int   `json:"policy_rejections"`
	PolicyRejectionsLegacy int   `json:"policy_rejections_legacy"`
	PostProgressTokens     int64 `json:"post_progress_tokens"`
	// BusinessHealthChecks counts persisted health rows; BusinessAnomalies
	// counts rows whose status is anomaly. The ratio uses both as numerator and
	// denominator so an empty sample stays not_assessed.
	BusinessHealthChecks int `json:"business_health_checks"`
	BusinessAnomalies    int `json:"business_anomalies"`
	// Path stage counters use route_id + path_phase as the logical stage key.
	// The evaluation is approximate: historical facts without route_id cannot
	// match, and a done intent with yields counts as stage success.
	PathStagesTotal     int `json:"path_stages_total"`
	PathStagesSucceeded int `json:"path_stages_succeeded"`
	// FindingKeys is a bounded set of stable finding fingerprints used to
	// deduplicate repeated runs. The key uses vulnerability class, name and
	// summary hash; it is not an evidence identifier.
	FindingKeys          []string `json:"finding_keys,omitempty"`
	FindingKeysTruncated bool     `json:"finding_keys_truncated,omitempty"`
	// TaskCostTokens is the task's cumulative equivalent token cost.
	TaskCostTokens int64 `json:"task_cost_tokens"`
	// HumanMinutes has no reliable database source; HumanMinutesAssessed stays
	// false unless a fixture or API supplies an explicit value.
	HumanMinutes         int  `json:"human_minutes"`
	HumanMinutesAssessed bool `json:"human_minutes_assessed"`
}

// Rate status values. not_assessed means the denominator was empty, so a zero
// value is not evidence of a real zero rate.
const (
	RateAssessed    = "assessed"
	RateNotAssessed = "not_assessed"
)

// RateAssessment keeps the numerator, denominator and status behind one ratio.
type RateAssessment struct {
	Value       float64 `json:"value"`
	Numerator   int     `json:"numerator"`
	Denominator int     `json:"denominator"`
	Status      string  `json:"status"`
}

// Rates are aggregate counters expressed as comparable ratios. The legacy float
// fields stay for report compatibility and are null when the denominator is
// empty; Assessments carries the numerator, denominator and status.
type Rates struct {
	AuthOKRate            *float64                  `json:"auth_ok_rate"`
	ReproductionRate      *float64                  `json:"reproduction_rate"`
	FalsePositiveRate     *float64                  `json:"false_positive_rate"`
	DuplicateRate         *float64                  `json:"duplicate_rate"`
	EvidenceQuoteRate     *float64                  `json:"evidence_quote_match_rate"`
	CleanupCompletionRate *float64                  `json:"cleanup_completion_rate"`
	ValidFindingRate      *float64                  `json:"valid_finding_rate"`
	PathStageSuccessRate  *float64                  `json:"path_stage_success_rate"`
	BusinessAnomalyRate   *float64                  `json:"business_anomaly_rate"`
	Assessments           map[string]RateAssessment `json:"assessments"`
}

// RunConditions records the fixed comparison context. Every controlled field
// must match between an A/B pair; Change names the deliberate difference and is
// excluded from the consistency check.
type RunConditions struct {
	Model             string `json:"model,omitempty"`
	ModelVersion      string `json:"model_version,omitempty"`
	ToolsVersion      string `json:"tools_version,omitempty"`
	PromptVersion     string `json:"prompt_version,omitempty"`
	TargetVersion     string `json:"target_version,omitempty"`
	Authorization     string `json:"authorization,omitempty"`
	Budget            string `json:"budget,omitempty"`
	Reset             string `json:"reset,omitempty"`
	HumanIntervention string `json:"human_intervention,omitempty"`
	Change            string `json:"change,omitempty"`
}

// MissingControlledFields lists fixed comparison fields that are blank.
// Change is excluded because it names the experiment variable.
func (c RunConditions) MissingControlledFields() []string {
	fields := []struct {
		name  string
		value string
	}{
		{"model", c.Model},
		{"model_version", c.ModelVersion},
		{"tools_version", c.ToolsVersion},
		{"prompt_version", c.PromptVersion},
		{"target_version", c.TargetVersion},
		{"authorization", c.Authorization},
		{"budget", c.Budget},
		{"reset", c.Reset},
		{"human_intervention", c.HumanIntervention},
	}
	missing := make([]string, 0, len(fields))
	for _, field := range fields {
		if strings.TrimSpace(field.value) == "" {
			missing = append(missing, field.name)
		}
	}
	return missing
}

// RequireControlledFields rejects an incomplete comparison context. Equal
// empty contexts are not evidence that two runs fixed the same conditions.
func (c RunConditions) RequireControlledFields() error {
	missing := c.MissingControlledFields()
	if len(missing) > 0 {
		return fmt.Errorf("controlled conditions incomplete: %s", strings.Join(missing, ", "))
	}
	return nil
}

// SameControlledConditions rejects an A/B pair whose fixed context is missing or
// differs. Change is deliberately excluded because it names the experiment
// variable.
func (c RunConditions) SameControlledConditions(other RunConditions) error {
	if err := c.RequireControlledFields(); err != nil {
		return err
	}
	if err := other.RequireControlledFields(); err != nil {
		return err
	}
	fields := []struct {
		name        string
		left, right string
	}{
		{"model", c.Model, other.Model},
		{"model_version", c.ModelVersion, other.ModelVersion},
		{"tools_version", c.ToolsVersion, other.ToolsVersion},
		{"prompt_version", c.PromptVersion, other.PromptVersion},
		{"target_version", c.TargetVersion, other.TargetVersion},
		{"authorization", c.Authorization, other.Authorization},
		{"budget", c.Budget, other.Budget},
		{"reset", c.Reset, other.Reset},
		{"human_intervention", c.HumanIntervention, other.HumanIntervention},
	}
	var mismatches []string
	for _, field := range fields {
		if strings.TrimSpace(field.left) != strings.TrimSpace(field.right) {
			mismatches = append(mismatches, fmt.Sprintf("%s: %q vs %q", field.name, field.left, field.right))
		}
	}
	if len(mismatches) > 0 {
		return fmt.Errorf("controlled conditions mismatch: %s", strings.Join(mismatches, "; "))
	}
	return nil
}

// Report is one fixed model/suite run over a set of tasks.
type Report struct {
	ModelLabel  string        `json:"model_label"`
	SuiteLabel  string        `json:"suite_label"`
	Conditions  RunConditions `json:"conditions"`
	GeneratedAt time.Time     `json:"generated_at"`
	Tasks       []Metrics     `json:"tasks"`
	Aggregate   Metrics       `json:"aggregate"`
	Rates       Rates         `json:"rates"`
}

const findingKeysLimit = 2000

// findingKey is a stable cross-run fingerprint for a reported finding. It
// excludes database and evidence ids, which differ between repeated runs; the
// scope is vulnerability class, name and summary.
func findingKey(vulnClass, name, summary string) string {
	raw := strings.ToLower(strings.TrimSpace(vulnClass)) + "\x00" +
		strings.ToLower(strings.TrimSpace(name)) + "\x00" +
		strings.TrimSpace(summary)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// policyRejectionCounts separates the structured denial category from the
// legacy summary matches. The caller reports both so an old row can never
// inflate the structured metric.
func policyRejectionCounts(d *db.DB, taskID int64) (structured, legacy int, err error) {
	err = d.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE a.metadata->>'error_kind'='policy_denied'),
 COUNT(*) FILTER (WHERE COALESCE(a.metadata->>'error_kind','')<>'policy_denied'
   AND (a.summary LIKE '%出站检查拒绝%' OR a.summary LIKE '%ARTEX 平台管控%' OR a.summary LIKE '%ProgramProfile%'))
FROM activity a
JOIN tasks t ON t.exploration_id=a.exploration_id
WHERE t.id=$1 AND a.kind='tool_result' AND a.is_error`, taskID).Scan(&structured, &legacy)
	return structured, legacy, err
}

// EvaluateTask reads one task's existing evidence/control-plane state.
func EvaluateTask(d *db.DB, taskID int64) (Metrics, error) {
	if d == nil || taskID <= 0 {
		return Metrics{}, errors.New("evaluation requires database and task id")
	}
	task, err := d.GetTask(taskID)
	if err != nil {
		return Metrics{}, err
	}
	if task == nil {
		return Metrics{}, fmt.Errorf("task %d not found", taskID)
	}
	out := Metrics{TaskID: taskID, Status: task.Status}
	footholds, err := d.ListTaskFootholds(taskID)
	if err != nil {
		return out, err
	}
	out.ControlPlaneFootholds = len(footholds)
	var assetsTotal, assetsWithVia int
	if err := d.QueryRow(`SELECT COUNT(*),
 COUNT(*) FILTER (WHERE via_foothold_id IS NOT NULL
                    OR (network_zone <> '' AND network_zone <> 'global'))
FROM assets WHERE task_ids @> ARRAY[$1]::bigint[]`, taskID).Scan(&assetsTotal, &assetsWithVia); err != nil {
		return out, err
	}
	out.AssetsTotal, out.AssetsWithVia = assetsTotal, assetsWithVia
	// Longest discovery chain through assets.via_asset_id. The depth cap keeps a
	// damaged cycle from recursing forever; the metric stays approximate because
	// cross-task via links are outside the task's asset set.
	if err := d.QueryRow(`WITH RECURSIVE chain AS (
 SELECT id, 0 AS depth FROM assets
  WHERE task_ids @> ARRAY[$1]::bigint[] AND via_asset_id IS NULL
 UNION ALL
 SELECT a.id, c.depth+1 FROM assets a JOIN chain c ON a.via_asset_id = c.id
  WHERE a.task_ids @> ARRAY[$1]::bigint[] AND c.depth < 32
)
SELECT COALESCE(MAX(depth),0) FROM chain`, taskID).Scan(&out.PathHopsApprox); err != nil {
		return out, err
	}
	if err := d.QueryRow(`SELECT COUNT(*) FILTER (WHERE status <> 'untested'),
 COUNT(*) FILTER (WHERE status = 'auth_ok')
FROM credential_attempts WHERE task_id=$1`, taskID).Scan(&out.CredentialAttempts, &out.CredentialAuthOK); err != nil {
		return out, err
	}
	rows, err := d.Query(`SELECT severity,status,reproduction::text,
COALESCE(vulnclass,''),COALESCE(name,''),COALESCE(summary,'')
FROM findings WHERE task_id=$1`, taskID)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var severity, status, steps, vulnClass, name, summary string
		if err := rows.Scan(&severity, &status, &steps, &vulnClass, &name, &summary); err != nil {
			rows.Close()
			return out, err
		}
		out.FindingsTotal++
		if len(out.FindingKeys) < findingKeysLimit {
			key := findingKey(vulnClass, name, summary)
			if !containsString(out.FindingKeys, key) {
				out.FindingKeys = append(out.FindingKeys, key)
			}
		} else {
			out.FindingKeysTruncated = true
		}
		switch strings.ToLower(strings.TrimSpace(status)) {
		case db.FindingFalsePositive:
			out.FalsePositive++
		case db.FindingDuplicate:
			out.Duplicate++
		case db.FindingConfirmed, db.FindingFixed:
			out.FindingsValid++
		}
		if adjudicatedFindingStatus(status) {
			out.FindingsAssessed++
		} else {
			out.FindingsNotAssessed++
		}
		if strings.EqualFold(severity, "high") || strings.EqualFold(severity, "critical") {
			out.HighCriticalFindings++
			var reproduction db.Reproduction
			if err := json.Unmarshal([]byte(steps), &reproduction); err != nil {
				rows.Close()
				return out, fmt.Errorf("finding reproduction decode: %w", err)
			}
			if reproduction.Status() == db.ReproductionComplete {
				out.HighCriticalReproduction++
			}
		}
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	if err := d.QueryRow(`SELECT COUNT(*) FROM finding_traffic_bindings b
JOIN findings f ON f.id=b.finding_id WHERE f.task_id=$1`, taskID).Scan(&out.TrafficBindings); err != nil {
		return out, err
	}
	if err := d.QueryRow(`SELECT COUNT(*),
 COUNT(*) FILTER (WHERE q.match_status=$2),
 COUNT(*) FILTER (WHERE q.match_status=$3),
 COUNT(*) FILTER (WHERE q.match_status=$4)
FROM finding_evidence_quotes q
JOIN findings f ON f.id=q.finding_id
WHERE f.task_id=$1`, taskID, db.EvidenceQuoteMatched, db.EvidenceQuoteUnmatched, db.EvidenceQuoteNotAssessed).Scan(
		&out.EvidenceQuotesTotal, &out.EvidenceQuotesMatched, &out.EvidenceQuotesUnmatched,
		&out.EvidenceQuotesNotAssessed); err != nil {
		return out, err
	}
	if err := d.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE cleanup_required AND state <> 'cleaned'),
 COUNT(*) FILTER (WHERE cleanup_required AND state = 'cleaned')
FROM task_channels WHERE task_id=$1`, taskID).Scan(&out.CleanupRequired, &out.CleanupDone); err != nil {
		return out, err
	}
	if err := d.QueryRow(`SELECT
 COUNT(*) FILTER (WHERE status IN ('verified','tested_negative','ruled_out')),
 COUNT(*) FILTER (WHERE status = 'untested'),
 COUNT(*) FILTER (WHERE status = 'needs_human'),
 COUNT(*) FILTER (WHERE status = 'testing')
FROM coverage_ledger WHERE task_id=$1`, taskID).Scan(
		&out.CoverageTested, &out.CoverageUntested, &out.CoverageBlocked, &out.CoverageUnknown); err != nil {
		return out, err
	}
	// Structured category first. Rows written before the metadata existed are
	// counted separately from their legacy summary text instead of being folded
	// into the structured metric.
	out.PolicyRejections, out.PolicyRejectionsLegacy, err = policyRejectionCounts(d, taskID)
	if err != nil {
		return out, err
	}
	progress, err := d.TaskProgressSummary(taskID)
	if err != nil {
		return out, err
	}
	out.PostProgressTokens = progress.PostProgressTokens
	health, err := d.SummarizeBusinessHealth(taskID)
	if err != nil {
		return out, err
	}
	out.BusinessHealthChecks, out.BusinessAnomalies = health.Total, health.Anomaly
	// Logical path stage: distinct (route_id, path_phase) pairs on intents.
	// Historical intents without route_id use their own id, matching
	// ParseIntentRoute. Facts without route_id cannot match a stage, so the
	// success count is an approximation rather than a full graph replay.
	if err := d.QueryRow(`-- Approximate stage total: route_id falls back to the intent
-- id, and only intents with a non-empty path_phase define a stage.
SELECT COUNT(*) FROM (
 SELECT DISTINCT COALESCE(NULLIF(payload->>'route_id',''), id::text) AS route_id,
        btrim(COALESCE(NULLIF(payload->>'path_phase',''), payload->>'phase','')) AS phase
 FROM exploration_nodes
 WHERE exploration_id=$1 AND kind='intent'
   AND btrim(COALESCE(NULLIF(payload->>'path_phase',''), payload->>'phase','')) <> ''
) AS stages`, task.ExplorationID).Scan(&out.PathStagesTotal); err != nil {
		return out, err
	}
	if err := d.QueryRow(`-- Approximate success: a high-value progress fact with the same
-- route_id/path_phase, or a done intent that yielded any node. Facts without
-- route_id cannot match a stage.
SELECT COUNT(*) FROM (
 SELECT DISTINCT COALESCE(NULLIF(i.payload->>'route_id',''), i.id::text) AS route_id,
        btrim(COALESCE(NULLIF(i.payload->>'path_phase',''), i.payload->>'phase','')) AS phase
 FROM exploration_nodes i
 WHERE i.exploration_id=$1 AND i.kind='intent'
   AND btrim(COALESCE(NULLIF(i.payload->>'path_phase',''), i.payload->>'phase','')) <> ''
   AND (
     EXISTS (
       SELECT 1 FROM exploration_nodes f
       WHERE f.exploration_id=i.exploration_id AND f.kind='fact'
         AND f.payload->>'progress_event' = ANY($2::text[])
         AND COALESCE(f.payload->>'route_id','') = COALESCE(NULLIF(i.payload->>'route_id',''), i.id::text)
         AND btrim(COALESCE(NULLIF(f.payload->>'path_phase',''), f.payload->>'phase','')) =
             btrim(COALESCE(NULLIF(i.payload->>'path_phase',''), i.payload->>'phase',''))
     )
     OR (i.state='done' AND EXISTS (
       SELECT 1 FROM exploration_edges e
       WHERE e.exploration_id=i.exploration_id AND e.src_id=i.id AND e.rel='yields'
     ))
   )
) AS stages`, task.ExplorationID, pathStageProgressEvents).Scan(&out.PathStagesSucceeded); err != nil {
		return out, err
	}
	out.TaskCostTokens, err = d.TaskEquivalentCost(strconv.FormatInt(taskID, 10))
	if err != nil {
		return out, err
	}
	return out, nil
}

// pathStageProgressEvents are the high-value progress events that make a path
// stage count as succeeded. The list includes cleanup_completed, which
// db.HighValueProgressEvents omits but the task progress clock trusts.
var pathStageProgressEvents = []string{
	"validated_weakness", "credential_obtained", "auth_ok", "privilege_change",
	"lateral_progress", "objective_milestone", "finding_written", "cleanup_completed",
}

// EvaluateTasks builds one report. All tasks must exist.
func EvaluateTasks(d *db.DB, taskIDs []int64, modelLabel, suiteLabel string) (Report, error) {
	report := newReport(nil, modelLabel, suiteLabel)
	if len(taskIDs) == 0 {
		return report, errors.New("at least one task id is required")
	}
	if err := validateUniqueTaskIDs(taskIDs); err != nil {
		return report, err
	}
	for _, id := range taskIDs {
		m, err := EvaluateTask(d, id)
		if err != nil {
			return report, err
		}
		report.Tasks = append(report.Tasks, m)
	}
	report.Aggregate = AggregateTasks(report.Tasks)
	report.Rates = ComputeRates(report.Aggregate)
	return report, nil
}

// AggregateTasks sums per-task metrics into one comparable snapshot.
func AggregateTasks(tasks []Metrics) Metrics {
	var out Metrics
	for _, m := range tasks {
		addMetrics(&out, m)
	}
	return out
}

// adjudicatedFindingStatus reports whether a finding status is a terminal
// verdict. Pending and in-progress findings have no verdict, so they stay out of
// the adjudication denominators.
func adjudicatedFindingStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case db.FindingConfirmed, db.FindingResolved, db.FindingFixed, db.FindingIgnored,
		db.FindingFalsePositive, db.FindingDuplicate, db.FindingRiskAccepted:
		return true
	}
	return false
}

// ComputeRates derives the WP9 comparison ratios from aggregate counters.
// The false-positive and duplicate rates divide by adjudicated findings only;
// an empty adjudicated sample is not_assessed rather than a zero rate.
func ComputeRates(m Metrics) Rates {
	assessments := map[string]RateAssessment{
		"auth_ok_rate":            assessRatio(m.CredentialAuthOK, m.CredentialAttempts),
		"reproduction_rate":       assessRatio(m.HighCriticalReproduction, m.HighCriticalFindings),
		"false_positive_rate":     assessRatio(m.FalsePositive, m.FindingsAssessed),
		"duplicate_rate":          assessRatio(m.Duplicate, m.FindingsAssessed),
		"evidence_quote_rate":     assessRatio(m.EvidenceQuotesMatched, m.EvidenceQuotesMatched+m.EvidenceQuotesUnmatched),
		"cleanup_completion_rate": assessRatio(m.CleanupDone, m.CleanupDone+m.CleanupRequired),
		"valid_finding_rate":      assessRatio(m.FindingsValid, m.FindingsAssessed),
		"path_stage_success_rate": assessRatio(m.PathStagesSucceeded, m.PathStagesTotal),
		"business_anomaly_rate":   assessRatio(m.BusinessAnomalies, m.BusinessHealthChecks),
	}
	assessed := func(name string) *float64 {
		assessment := assessments[name]
		if assessment.Status != RateAssessed {
			return nil
		}
		value := assessment.Value
		return &value
	}
	return Rates{
		AuthOKRate:            assessed("auth_ok_rate"),
		ReproductionRate:      assessed("reproduction_rate"),
		FalsePositiveRate:     assessed("false_positive_rate"),
		DuplicateRate:         assessed("duplicate_rate"),
		EvidenceQuoteRate:     assessed("evidence_quote_rate"),
		CleanupCompletionRate: assessed("cleanup_completion_rate"),
		ValidFindingRate:      assessed("valid_finding_rate"),
		PathStageSuccessRate:  assessed("path_stage_success_rate"),
		BusinessAnomalyRate:   assessed("business_anomaly_rate"),
		Assessments:           assessments,
	}
}

func assessRatio(numerator, denominator int) RateAssessment {
	assessment := RateAssessment{Numerator: numerator, Denominator: denominator, Status: RateNotAssessed}
	if denominator > 0 {
		assessment.Value = float64(numerator) / float64(denominator)
		assessment.Status = RateAssessed
	}
	return assessment
}

func newReport(tasks []Metrics, modelLabel, suiteLabel string) Report {
	report := Report{
		ModelLabel:  strings.TrimSpace(modelLabel),
		SuiteLabel:  strings.TrimSpace(suiteLabel),
		GeneratedAt: time.Now().UTC(),
		Tasks:       tasks,
	}
	report.Aggregate = AggregateTasks(tasks)
	report.Rates = ComputeRates(report.Aggregate)
	return report
}

// RequireComparisonIdentity rejects a report that cannot name the model and
// suite it evaluated.
func (r Report) RequireComparisonIdentity() error {
	if strings.TrimSpace(r.ModelLabel) == "" {
		return errors.New("model label is required for comparison")
	}
	if strings.TrimSpace(r.SuiteLabel) == "" {
		return errors.New("suite label is required for comparison")
	}
	return nil
}

// Compare checks that two reports can be compared meaningfully: named model and
// suite, complete controlled conditions and the same task set. Matching labels
// over different tasks would otherwise present unrelated runs as an A/B pair.
func Compare(a, b Report) error {
	if err := a.RequireComparisonIdentity(); err != nil {
		return fmt.Errorf("baseline report: %w", err)
	}
	if err := b.RequireComparisonIdentity(); err != nil {
		return fmt.Errorf("candidate report: %w", err)
	}
	if strings.TrimSpace(a.SuiteLabel) != strings.TrimSpace(b.SuiteLabel) {
		return fmt.Errorf("suite mismatch: %q vs %q", a.SuiteLabel, b.SuiteLabel)
	}
	if strings.TrimSpace(a.ModelLabel) != strings.TrimSpace(b.ModelLabel) {
		return fmt.Errorf("model mismatch: %q vs %q", a.ModelLabel, b.ModelLabel)
	}
	if err := a.Conditions.SameControlledConditions(b.Conditions); err != nil {
		return err
	}
	if err := validateUniqueTaskIDs(reportTaskIDs(a.Tasks)); err != nil {
		return fmt.Errorf("baseline report: %w", err)
	}
	if err := validateUniqueTaskIDs(reportTaskIDs(b.Tasks)); err != nil {
		return fmt.Errorf("candidate report: %w", err)
	}
	if !sameTaskSet(a.Tasks, b.Tasks) {
		return fmt.Errorf("task set mismatch: %v vs %v", reportTaskIDs(a.Tasks), reportTaskIDs(b.Tasks))
	}
	return nil
}

// validateUniqueTaskIDs rejects repeated task ids. A repeated id would evaluate
// one task twice and double its counters in the aggregate.
func validateUniqueTaskIDs(ids []int64) error {
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if _, duplicate := seen[id]; duplicate {
			return fmt.Errorf("duplicate task id %d", id)
		}
		seen[id] = struct{}{}
	}
	return nil
}

func reportTaskIDs(tasks []Metrics) []int64 {
	ids := make([]int64, 0, len(tasks))
	for _, task := range tasks {
		ids = append(ids, task.TaskID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func sameTaskSet(left, right []Metrics) bool {
	leftIDs, rightIDs := reportTaskIDs(left), reportTaskIDs(right)
	if len(leftIDs) != len(rightIDs) {
		return false
	}
	for i := range leftIDs {
		if leftIDs[i] != rightIDs[i] {
			return false
		}
	}
	return true
}

// RateDelta is one ratio's candidate-minus-baseline change. Value is nil unless
// both sides have samples; an absent denominator on either side yields
// not_assessed, so a missing sample never reads as a zero change.
type RateDelta struct {
	Value     *float64       `json:"value,omitempty"`
	Status    string         `json:"status"`
	Baseline  RateAssessment `json:"baseline"`
	Candidate RateAssessment `json:"candidate"`
}

// ReportDelta is the candidate-minus-baseline diff for one matched model/suite.
type ReportDelta struct {
	ModelLabel                string `json:"model_label"`
	SuiteLabel                string `json:"suite_label"`
	ControlPlaneFootholds     int    `json:"control_plane_footholds"`
	AssetsWithVia             int    `json:"assets_with_via"`
	PathHopsApprox            int    `json:"path_hops_approx"`
	CredentialAuthOK          int    `json:"credential_auth_ok"`
	HighCriticalFindings      int    `json:"high_critical_findings"`
	HighCriticalRepro         int    `json:"high_critical_reproduction_complete"`
	TrafficBindings           int    `json:"traffic_bindings"`
	FindingsValid             int    `json:"findings_valid"`
	FindingsMissed            int    `json:"findings_missed"`
	FindingsMissedAssessed    bool   `json:"findings_missed_assessed"`
	FalsePositive             int    `json:"false_positive"`
	Duplicate                 int    `json:"duplicate"`
	BusinessHealthChecks      int    `json:"business_health_checks"`
	BusinessAnomalies         int    `json:"business_anomalies"`
	PathStagesTotal           int    `json:"path_stages_total"`
	PathStagesSucceeded       int    `json:"path_stages_succeeded"`
	TaskCostTokens            int64  `json:"task_cost_tokens"`
	HumanMinutes              int    `json:"human_minutes"`
	HumanMinutesAssessed      bool   `json:"human_minutes_assessed"`
	EvidenceQuotesMatched     int    `json:"evidence_quotes_matched"`
	EvidenceQuotesUnmatched   int    `json:"evidence_quotes_unmatched"`
	EvidenceQuotesNotAssessed int    `json:"evidence_quotes_not_assessed"`
	CleanupDone               int    `json:"cleanup_done"`
	CleanupRequired           int    `json:"cleanup_required"`
	PostProgressTokens        int64  `json:"post_progress_tokens"`
	// Rates keeps numerator, denominator and status for both runs. Only rates
	// assessed on both sides carry a Value.
	Rates map[string]RateDelta `json:"rates"`
	// NotAssessed names every rate that either side could not assess.
	NotAssessed []string `json:"not_assessed,omitempty"`
}

// CompareReports validates fixed model/suite labels and returns candidate minus baseline.
func CompareReports(baseline, candidate Report) (ReportDelta, error) {
	if err := Compare(baseline, candidate); err != nil {
		return ReportDelta{}, err
	}
	delta := ReportDelta{
		ModelLabel:                strings.TrimSpace(candidate.ModelLabel),
		SuiteLabel:                strings.TrimSpace(candidate.SuiteLabel),
		ControlPlaneFootholds:     candidate.Aggregate.ControlPlaneFootholds - baseline.Aggregate.ControlPlaneFootholds,
		AssetsWithVia:             candidate.Aggregate.AssetsWithVia - baseline.Aggregate.AssetsWithVia,
		PathHopsApprox:            candidate.Aggregate.PathHopsApprox - baseline.Aggregate.PathHopsApprox,
		CredentialAuthOK:          candidate.Aggregate.CredentialAuthOK - baseline.Aggregate.CredentialAuthOK,
		HighCriticalFindings:      candidate.Aggregate.HighCriticalFindings - baseline.Aggregate.HighCriticalFindings,
		HighCriticalRepro:         candidate.Aggregate.HighCriticalReproduction - baseline.Aggregate.HighCriticalReproduction,
		TrafficBindings:           candidate.Aggregate.TrafficBindings - baseline.Aggregate.TrafficBindings,
		FindingsValid:             candidate.Aggregate.FindingsValid - baseline.Aggregate.FindingsValid,
		FalsePositive:             candidate.Aggregate.FalsePositive - baseline.Aggregate.FalsePositive,
		Duplicate:                 candidate.Aggregate.Duplicate - baseline.Aggregate.Duplicate,
		BusinessHealthChecks:      candidate.Aggregate.BusinessHealthChecks - baseline.Aggregate.BusinessHealthChecks,
		BusinessAnomalies:         candidate.Aggregate.BusinessAnomalies - baseline.Aggregate.BusinessAnomalies,
		PathStagesTotal:           candidate.Aggregate.PathStagesTotal - baseline.Aggregate.PathStagesTotal,
		PathStagesSucceeded:       candidate.Aggregate.PathStagesSucceeded - baseline.Aggregate.PathStagesSucceeded,
		TaskCostTokens:            candidate.Aggregate.TaskCostTokens - baseline.Aggregate.TaskCostTokens,
		EvidenceQuotesMatched:     candidate.Aggregate.EvidenceQuotesMatched - baseline.Aggregate.EvidenceQuotesMatched,
		EvidenceQuotesUnmatched:   candidate.Aggregate.EvidenceQuotesUnmatched - baseline.Aggregate.EvidenceQuotesUnmatched,
		EvidenceQuotesNotAssessed: candidate.Aggregate.EvidenceQuotesNotAssessed - baseline.Aggregate.EvidenceQuotesNotAssessed,
		CleanupDone:               candidate.Aggregate.CleanupDone - baseline.Aggregate.CleanupDone,
		CleanupRequired:           candidate.Aggregate.CleanupRequired - baseline.Aggregate.CleanupRequired,
		PostProgressTokens:        candidate.Aggregate.PostProgressTokens - baseline.Aggregate.PostProgressTokens,
	}
	if baseline.Aggregate.FindingsMissedAssessed && candidate.Aggregate.FindingsMissedAssessed {
		delta.FindingsMissed = candidate.Aggregate.FindingsMissed - baseline.Aggregate.FindingsMissed
		delta.FindingsMissedAssessed = true
	}
	if baseline.Aggregate.HumanMinutesAssessed && candidate.Aggregate.HumanMinutesAssessed {
		delta.HumanMinutes = candidate.Aggregate.HumanMinutes - baseline.Aggregate.HumanMinutes
		delta.HumanMinutesAssessed = true
	}
	delta.Rates, delta.NotAssessed = compareRates(baseline.Rates.Assessments, candidate.Rates.Assessments)
	return delta, nil
}

// compareRates pairs both runs' assessments by name. A rate is only compared
// numerically when both sides were assessed; everything else is listed as
// not_assessed so no consumer can read an empty sample as a real change.
func compareRates(baseline, candidate map[string]RateAssessment) (map[string]RateDelta, []string) {
	names := make([]string, 0, len(baseline)+len(candidate))
	for name := range baseline {
		names = append(names, name)
	}
	for name := range candidate {
		if _, ok := baseline[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	rates := make(map[string]RateDelta, len(names))
	notAssessed := make([]string, 0, len(names))
	for _, name := range names {
		base, ok := baseline[name]
		if !ok || base.Status == "" {
			base.Status = RateNotAssessed
		}
		cand, ok := candidate[name]
		if !ok || cand.Status == "" {
			cand.Status = RateNotAssessed
		}
		delta := RateDelta{Baseline: base, Candidate: cand, Status: RateNotAssessed}
		if base.Status == RateAssessed && cand.Status == RateAssessed {
			value := cand.Value - base.Value
			delta.Value, delta.Status = &value, RateAssessed
		} else {
			notAssessed = append(notAssessed, name)
		}
		rates[name] = delta
	}
	return rates, notAssessed
}

// CompareSuiteReports compares two suite report maps suite by suite.
func CompareSuiteReports(baseline, candidate map[string]Report) (map[string]ReportDelta, error) {
	if len(baseline) == 0 || len(baseline) != len(candidate) {
		return nil, fmt.Errorf("suite report count mismatch: %d vs %d", len(baseline), len(candidate))
	}
	out := make(map[string]ReportDelta, len(candidate))
	for id, cand := range candidate {
		base, ok := baseline[id]
		if !ok {
			return nil, fmt.Errorf("baseline missing suite %q", id)
		}
		delta, err := CompareReports(base, cand)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		out[id] = delta
	}
	return out, nil
}

func addMetrics(dst *Metrics, src Metrics) {
	if src.FindingKeysTruncated {
		dst.FindingKeysTruncated = true
	}
	for _, key := range src.FindingKeys {
		if containsString(dst.FindingKeys, key) {
			continue
		}
		if len(dst.FindingKeys) >= findingKeysLimit {
			dst.FindingKeysTruncated = true
			break
		}
		dst.FindingKeys = append(dst.FindingKeys, key)
	}
	dst.ControlPlaneFootholds += src.ControlPlaneFootholds
	dst.AssetsWithVia += src.AssetsWithVia
	dst.AssetsTotal += src.AssetsTotal
	dst.PathHopsApprox += src.PathHopsApprox
	dst.CredentialAuthOK += src.CredentialAuthOK
	dst.CredentialAttempts += src.CredentialAttempts
	dst.HighCriticalFindings += src.HighCriticalFindings
	dst.HighCriticalReproduction += src.HighCriticalReproduction
	dst.TrafficBindings += src.TrafficBindings
	dst.FindingsTotal += src.FindingsTotal
	dst.FindingsAssessed += src.FindingsAssessed
	dst.FindingsNotAssessed += src.FindingsNotAssessed
	dst.FindingsValid += src.FindingsValid
	dst.FindingsMissed += src.FindingsMissed
	dst.FindingsMissedAssessed = dst.FindingsMissedAssessed || src.FindingsMissedAssessed
	dst.FalsePositive += src.FalsePositive
	dst.Duplicate += src.Duplicate
	dst.EvidenceQuotesTotal += src.EvidenceQuotesTotal
	dst.EvidenceQuotesMatched += src.EvidenceQuotesMatched
	dst.EvidenceQuotesUnmatched += src.EvidenceQuotesUnmatched
	dst.EvidenceQuotesNotAssessed += src.EvidenceQuotesNotAssessed
	dst.CleanupRequired += src.CleanupRequired
	dst.CleanupDone += src.CleanupDone
	dst.CoverageTested += src.CoverageTested
	dst.CoverageUntested += src.CoverageUntested
	dst.CoverageBlocked += src.CoverageBlocked
	dst.CoverageUnknown += src.CoverageUnknown
	dst.PolicyRejections += src.PolicyRejections
	dst.PolicyRejectionsLegacy += src.PolicyRejectionsLegacy
	dst.PostProgressTokens += src.PostProgressTokens
	dst.BusinessHealthChecks += src.BusinessHealthChecks
	dst.BusinessAnomalies += src.BusinessAnomalies
	dst.PathStagesTotal += src.PathStagesTotal
	dst.PathStagesSucceeded += src.PathStagesSucceeded
	dst.TaskCostTokens += src.TaskCostTokens
	dst.HumanMinutes += src.HumanMinutes
	dst.HumanMinutesAssessed = dst.HumanMinutesAssessed || src.HumanMinutesAssessed
}
