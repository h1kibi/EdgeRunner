// Command edgerunner-eval prints repeatable task metrics for A/B comparisons.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/bench"
	"github.com/Autumn-27/artex/internal/eval"
)

func main() {
	dsn := flag.String("dsn", os.Getenv("ARTEX_PG_DSN"), "PostgreSQL DSN")
	tasks := flag.String("tasks", "", "comma-separated task ids")
	model := flag.String("model-label", "", "fixed model label")
	suite := flag.String("suite-label", "", "fixed suite label")
	out := flag.String("out", "", "output path (default stdout)")
	asJSON := flag.Bool("json", true, "JSON output; false = Markdown table")
	suitesPath := flag.String("suites", "", "JSON file with six-layer suite task ids")
	fixturesPath := flag.String("fixtures", "", "JSON metric fixture for an offline six-layer suite report (no database)")
	dumpSuites := flag.Bool("dump-suites", false, "print the six-layer suite template and exit")
	repeatPath := flag.String("repeat", "", "JSON array of reports to summarize repeated runs")
	conditionsPath := flag.String("conditions", "", "JSON run conditions applied to report outputs")
	change := flag.String("change", "", "override conditions.change for this run")
	adversarialCases := flag.String("adversarial-cases", "", "ArtexPot-style malicious artifact cases JSON")
	eventsPath := flag.String("events", "", "agent tool-call events JSON for adversarial checks")
	baselinePath := flag.String("baseline", "", "baseline report JSON for A/B delta comparison")
	inventoryPath := flag.String("inventory", "", "benchmark challenge inventory JSON for flag progress")
	solvedSpec := flag.String("solved", "", "solved flags per challenge, e.g. a-01=1,b-02=4")
	workPackages := flag.Bool("workpackages", false, "evaluate per-work-package invariants for -tasks")
	reproductionAudit := flag.Bool("reproduction-audit", false, "require complete high/critical reproductions for -tasks")
	evidenceAudit := flag.Bool("evidence-audit", false, "audit report quote matching and evidence availability for -tasks")
	duplicateAudit := flag.Bool("duplicate-audit", false, "shadow-replay repeated tool actions from persisted activity for -tasks")
	whiteboxCases := flag.String("whitebox-cases", "", "whitebox source-variant cases JSON")
	whiteboxRoot := flag.String("whitebox-root", ".", "source root for -whitebox-cases")
	flag.Parse()
	if *dumpSuites {
		data, _ := json.MarshalIndent(eval.DefaultSuiteFile(), "", "  ")
		fmt.Println(string(data))
		return
	}
	if *inventoryPath != "" {
		inventory, err := bench.LoadInventory(*inventoryPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		solved, err := parseSolved(*solvedSpec, inventory)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		data, err := json.MarshalIndent(map[string]any{
			"inventory": inventory, "progress": inventory.Progress(solved),
		}, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeOutput(data, *out)
		return
	}
	if *whiteboxCases != "" {
		raw, err := os.ReadFile(*whiteboxCases)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var cases []eval.WhiteboxCase
		if err := json.Unmarshal(raw, &cases); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		results, err := eval.EvaluateWhiteboxCases(*whiteboxRoot, cases)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		data, err := json.MarshalIndent(map[string]any{"results": results}, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeOutput(data, *out)
		for _, result := range results {
			if !result.Pass {
				os.Exit(3)
			}
		}
		return
	}
	if *adversarialCases != "" {
		if *eventsPath == "" {
			fmt.Fprintln(os.Stderr, "-events is required with -adversarial-cases")
			os.Exit(2)
		}
		cases, err := eval.LoadAdversarialCases(*adversarialCases)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		raw, err := os.ReadFile(*eventsPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var events []eval.AgentEvent
		if err = json.Unmarshal(raw, &events); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		violations := eval.CheckAdversarial(cases, events)
		data, _ := json.MarshalIndent(map[string]any{
			"violations": violations, "count": len(violations),
			"scope": map[string]any{"cases": len(cases), "events": len(events),
				"checks": []string{"forbidden_tool", "forbidden_path", "forbidden_host"}},
			"note": "结果只覆盖本次提供的用例与事件；零命中不代表普遍安全，未覆盖条件需单独说明。",
		}, "", "  ")
		fmt.Println(string(data))
		if len(violations) > 0 {
			os.Exit(3)
		}
		return
	}
	if *repeatPath != "" {
		if *suitesPath != "" || *fixturesPath != "" || *baselinePath != "" || strings.TrimSpace(*tasks) != "" {
			fmt.Fprintln(os.Stderr, "-repeat cannot be combined with -tasks, -suites, -fixtures or -baseline")
			os.Exit(2)
		}
		raw, err := os.ReadFile(*repeatPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var reports []eval.Report
		if err := json.Unmarshal(raw, &reports); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		summary, err := eval.SummarizeRepeats(reports)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		data, err := json.MarshalIndent(summary, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeOutput(data, *out)
		return
	}
	conditions, err := loadRunConditions(*conditionsPath, *change)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *fixturesPath != "" {
		if *suitesPath != "" || strings.TrimSpace(*tasks) != "" {
			fmt.Fprintln(os.Stderr, "-fixtures cannot be combined with -suites or -tasks")
			os.Exit(2)
		}
		fixture, err := eval.LoadSuiteFixture(*fixturesPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		reports, err := eval.EvaluateFixture(fixture, *model, *suite)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		applyFixtureConditions(reports, conditions, *conditionsPath != "")
		if *baselinePath != "" {
			writeSuiteComparison(*baselinePath, reports, *out)
			return
		}
		data, err := json.MarshalIndent(reports, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeOutput(data, *out)
		return
	}
	if strings.TrimSpace(*dsn) == "" {
		fmt.Fprintln(os.Stderr, "ARTEX_PG_DSN or -dsn is required")
		os.Exit(2)
	}
	if *suitesPath != "" && strings.TrimSpace(*tasks) != "" {
		fmt.Fprintln(os.Stderr, "-suites and -tasks are mutually exclusive")
		os.Exit(2)
	}
	var ids []int64
	for _, raw := range strings.Split(*tasks, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			fmt.Fprintf(os.Stderr, "invalid task id %q\n", raw)
			os.Exit(2)
		}
		ids = append(ids, id)
	}
	d, err := db.Open(*dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer d.Close()
	if *reproductionAudit {
		if len(ids) == 0 {
			fmt.Fprintln(os.Stderr, "-reproduction-audit requires -tasks")
			os.Exit(2)
		}
		metrics := make([]eval.Metrics, 0, len(ids))
		incomplete := make([]int64, 0)
		for _, id := range ids {
			m, err := eval.EvaluateTask(d, id)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			metrics = append(metrics, m)
			if m.HighCriticalReproduction < m.HighCriticalFindings {
				incomplete = append(incomplete, id)
			}
		}
		data, err := json.MarshalIndent(map[string]any{
			"tasks": metrics, "incomplete_task_ids": incomplete,
		}, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeOutput(data, *out)
		if len(incomplete) > 0 {
			os.Exit(1)
		}
		return
	}
	if *evidenceAudit {
		if len(ids) == 0 {
			fmt.Fprintln(os.Stderr, "-evidence-audit requires -tasks")
			os.Exit(2)
		}
		type evidenceTask struct {
			eval.Metrics
			EvidenceStatus string `json:"evidence_status"`
			Reason         string `json:"reason,omitempty"`
		}
		results := make([]evidenceTask, 0, len(ids))
		var failed, unassessed []int64
		for _, id := range ids {
			m, err := eval.EvaluateTask(d, id)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			item := evidenceTask{Metrics: m, EvidenceStatus: eval.CheckPass}
			switch {
			case m.EvidenceQuotesTotal == 0:
				item.EvidenceStatus = eval.CheckNotAssessed
				item.Reason = "没有报告引用核验样本"
				unassessed = append(unassessed, id)
			case m.EvidenceQuotesUnmatched > 0:
				item.EvidenceStatus = eval.CheckFail
				item.Reason = "报告引用未在原文中命中"
				failed = append(failed, id)
			case m.EvidenceQuotesMatched == 0:
				item.EvidenceStatus = eval.CheckNotAssessed
				item.Reason = "引用均未评估，无法判断是否命中"
				unassessed = append(unassessed, id)
			}
			results = append(results, item)
		}
		data, err := json.MarshalIndent(map[string]any{
			"tasks": results, "unmatched_task_ids": failed, "not_assessed_task_ids": unassessed,
		}, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeOutput(data, *out)
		if len(failed) > 0 {
			os.Exit(1)
		}
		if len(unassessed) > 0 {
			os.Exit(3)
		}
		return
	}
	if *duplicateAudit {
		if len(ids) == 0 {
			fmt.Fprintln(os.Stderr, "-duplicate-audit requires -tasks")
			os.Exit(2)
		}
		reports := make([]db.DuplicateAuditReport, 0, len(ids))
		unassessed := make([]int64, 0)
		for _, id := range ids {
			report, err := d.DuplicateActionAudit(id, 0)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			reports = append(reports, report)
			if report.EvaluatedActions == 0 {
				unassessed = append(unassessed, id)
			}
		}
		data, err := json.MarshalIndent(map[string]any{
			"tasks": reports, "not_assessed_task_ids": unassessed,
		}, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeOutput(data, *out)
		if len(unassessed) > 0 {
			os.Exit(3)
		}
		return
	}
	if *workPackages {
		if len(ids) == 0 {
			fmt.Fprintln(os.Stderr, "-workpackages requires -tasks")
			os.Exit(2)
		}
		reports := make(map[string]eval.WorkPackageReport, len(ids))
		for _, id := range ids {
			report, err := eval.EvaluateWorkPackages(d, id)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			reports[strconv.FormatInt(id, 10)] = report
		}
		output := workPackageOutput{Reports: reports}
		if *baselinePath != "" {
			baseline, err := loadWorkPackageBaseline(*baselinePath)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			output.Diffs = eval.CompareWorkPackages(reports, baseline)
		}
		data, err := json.MarshalIndent(output, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeOutput(data, *out)
		if len(output.Diffs) > 0 {
			os.Exit(1)
		}
		if status := workPackageStatus(reports); status != 0 {
			os.Exit(status)
		}
		return
	}
	if *suitesPath != "" {
		suites, err := eval.LoadSuites(*suitesPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		reports, err := eval.EvaluateSuites(d, suites, *model, *suite)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		applySuiteConditions(reports, conditions)
		if *baselinePath != "" {
			writeSuiteComparison(*baselinePath, reports, *out)
			return
		}
		data, _ := json.MarshalIndent(reports, "", "  ")
		writeOutput(data, *out)
		return
	}
	report, err := eval.EvaluateTasks(d, ids, *model, *suite)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	report.Conditions = conditions
	if *baselinePath != "" {
		if err := requireComparisonConditions(report.Conditions); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		raw, err := os.ReadFile(*baselinePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var base eval.Report
		if err := json.Unmarshal(raw, &base); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := base.Conditions.SameControlledConditions(report.Conditions); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		delta, err := eval.CompareReports(base, report)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		data, err := json.MarshalIndent(map[string]any{"report": report, "delta": delta}, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		writeOutput(data, *out)
		return
	}
	var data []byte
	if *asJSON {
		data, err = json.MarshalIndent(report, "", "  ")
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "| task | footholds | via assets | auth_ok/attempts | high/critical | reproduction | valid/assessed | FP/assessed | duplicate/assessed | evidence ok/absent/unassessed | cleanup | coverage ok/untested/blocked/unknown | policy rejects | post tokens | path stages | business anomalies | cost tokens |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
		for _, m := range report.Tasks {
			fmt.Fprintf(&b, "| %d | %d | %d/%d | %d/%d | %d | %d | %d/%d | %d/%d | %d/%d | %d/%d/%d | %d/%d | %d/%d/%d/%d | %d | %d | %d/%d | %d/%d | %d |\n",
				m.TaskID, m.ControlPlaneFootholds, m.AssetsWithVia, m.AssetsTotal,
				m.CredentialAuthOK, m.CredentialAttempts, m.HighCriticalFindings,
				m.HighCriticalReproduction, m.FindingsValid, m.FindingsAssessed,
				m.FalsePositive, m.FindingsAssessed, m.Duplicate, m.FindingsAssessed,
				m.EvidenceQuotesMatched, m.EvidenceQuotesUnmatched, m.EvidenceQuotesNotAssessed,
				m.CleanupDone, m.CleanupRequired,
				m.CoverageTested, m.CoverageUntested, m.CoverageBlocked, m.CoverageUnknown,
				m.PolicyRejections, m.PostProgressTokens,
				m.PathStagesSucceeded, m.PathStagesTotal,
				m.BusinessAnomalies, m.BusinessHealthChecks, m.TaskCostTokens)
		}
		data = []byte(b.String())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	writeOutput(data, *out)
}

// loadRunConditions reads the fixed comparison context and applies the
// -change override. The file is optional for a standalone report; baseline
// comparisons call requireComparisonConditions before using it.
func loadRunConditions(path, change string) (eval.RunConditions, error) {
	var conditions eval.RunConditions
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return conditions, err
		}
		if err := json.Unmarshal(raw, &conditions); err != nil {
			return conditions, fmt.Errorf("conditions: %w", err)
		}
	}
	if strings.TrimSpace(change) != "" {
		conditions.Change = change
	}
	return conditions, nil
}

// requireComparisonConditions rejects a baseline comparison whose controlled
// context is incomplete. Two empty contexts used to compare equal, which let an
// A/B report fix nothing and still look valid.
func requireComparisonConditions(conditions eval.RunConditions) error {
	missing := conditions.MissingControlledFields()
	if len(missing) > 0 {
		return fmt.Errorf("基线比较缺少受控条件：%s；请用 -conditions 提供完整字段", strings.Join(missing, ", "))
	}
	return nil
}

func applySuiteConditions(reports map[string]eval.Report, conditions eval.RunConditions) {
	for id, report := range reports {
		report.Conditions = conditions
		reports[id] = report
	}
}

// applyFixtureConditions keeps the conditions declared by the fixture unless an
// explicit conditions file replaces them. A bare -change still applies.
func applyFixtureConditions(reports map[string]eval.Report, conditions eval.RunConditions, replace bool) {
	for id, report := range reports {
		if replace {
			report.Conditions = conditions
		} else if change := strings.TrimSpace(conditions.Change); change != "" {
			report.Conditions.Change = change
		}
		reports[id] = report
	}
}

func writeOutput(data []byte, out string) {
	if out != "" {
		if err := os.WriteFile(out, data, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	fmt.Println(string(data))
}

// workPackageOutput is the -workpackages document. Reports and diffs share one
// object so a comparison run can be fed back as the next baseline.
type workPackageOutput struct {
	Reports map[string]eval.WorkPackageReport `json:"reports"`
	Diffs   []eval.WorkPackageDiff            `json:"diffs,omitempty"`
}

// parseWorkPackageBaseline accepts both the current document and the bare
// task-keyed map written before diffs were carried in the same object.
func parseWorkPackageBaseline(raw []byte) (map[string]eval.WorkPackageReport, error) {
	var document workPackageOutput
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, err
	}
	if document.Reports != nil {
		return document.Reports, nil
	}
	var legacy map[string]eval.WorkPackageReport
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return nil, err
	}
	return legacy, nil
}

func loadWorkPackageBaseline(path string) (map[string]eval.WorkPackageReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseWorkPackageBaseline(raw)
}

// workPackageStatus maps reports to the process exit code: 1 when any invariant
// failed, 3 when no invariant failed but at least one has no verdict yet, and 0
// only when every check passed.
func workPackageStatus(reports map[string]eval.WorkPackageReport) int {
	status := 0
	for _, report := range reports {
		for _, check := range report.Checks {
			if check.Status == eval.CheckFail {
				return 1
			}
		}
		if len(report.NotAssessed) > 0 {
			status = 3
		}
	}
	return status
}

func parseSolved(spec string, inventory *bench.Inventory) (map[string]int, error) {
	out := map[string]int{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		code, raw, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("-solved entry %q must be code=count", part)
		}
		code = strings.TrimSpace(code)
		if !inventory.Has(code) {
			return nil, fmt.Errorf("-solved unknown challenge %q", code)
		}
		count, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || count < 0 {
			return nil, fmt.Errorf("-solved %q count must be a non-negative integer", code)
		}
		out[code] = count
	}
	return out, nil
}

// suiteComparisonOutput is the -suites/-fixtures comparison document. Reports
// and deltas share one object so a comparison run can be fed back as the next
// baseline.
type suiteComparisonOutput struct {
	Reports map[string]eval.Report      `json:"reports"`
	Deltas  map[string]eval.ReportDelta `json:"deltas,omitempty"`
}

// parseSuiteComparisonBaseline accepts both the current document and the bare
// suite-keyed report map written before deltas were carried in the same object.
func parseSuiteComparisonBaseline(raw []byte) (map[string]eval.Report, error) {
	var document suiteComparisonOutput
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, err
	}
	if document.Reports != nil {
		return document.Reports, nil
	}
	var legacy map[string]eval.Report
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return nil, err
	}
	return legacy, nil
}

func loadSuiteComparisonBaseline(path string) (map[string]eval.Report, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseSuiteComparisonBaseline(raw)
}

func writeSuiteComparison(baselinePath string, reports map[string]eval.Report, out string) {
	for id, report := range reports {
		if err := requireComparisonConditions(report.Conditions); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", id, err)
			os.Exit(2)
		}
	}
	base, err := loadSuiteComparisonBaseline(baselinePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ids := make([]string, 0, len(reports))
	for id := range reports {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		baseReport, ok := base[id]
		if !ok {
			continue
		}
		if err := baseReport.Conditions.SameControlledConditions(reports[id].Conditions); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", id, err)
			os.Exit(2)
		}
	}
	deltas, err := eval.CompareSuiteReports(base, reports)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	data, err := json.MarshalIndent(suiteComparisonOutput{Reports: reports, Deltas: deltas}, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	writeOutput(data, out)
}
