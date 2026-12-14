package eval

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// RepeatSummary reports single-run results, cross-run volatility and a
// deduplicated cumulative view. Aggregate intentionally counts a task once per
// run; CumulativeDedup keeps only the first occurrence.
type RepeatSummary struct {
	ModelLabel                  string             `json:"model_label"`
	SuiteLabel                  string             `json:"suite_label"`
	Runs                        int                `json:"runs"`
	PerRun                      []Report           `json:"per_run"`
	Aggregate                   Metrics            `json:"aggregate"`
	Rates                       Rates              `json:"rates"`
	Volatility                  map[string]float64 `json:"volatility"`
	CumulativeUniqueTasks       int                `json:"cumulative_unique_tasks"`
	CumulativeUniqueFindings    int                `json:"cumulative_unique_findings"`
	CumulativeFindingsTruncated bool               `json:"cumulative_findings_truncated,omitempty"`
	CumulativeDedup             Metrics            `json:"cumulative_dedup"`
	Note                        string             `json:"note,omitempty"`
}

// SummarizeRepeats validates that every run shares labels, task set and
// controlled conditions, then reports per-run, volatile and cumulative views.
// Change is allowed to differ: it names the experiment variable.
func SummarizeRepeats(reports []Report) (RepeatSummary, error) {
	if len(reports) < 2 {
		return RepeatSummary{}, errors.New("repeat summary requires at least two runs")
	}
	first := reports[0]
	if err := first.RequireComparisonIdentity(); err != nil {
		return RepeatSummary{}, err
	}
	modelLabel := strings.TrimSpace(first.ModelLabel)
	suiteLabel := strings.TrimSpace(first.SuiteLabel)
	for i := range reports {
		report := &reports[i]
		if strings.TrimSpace(report.ModelLabel) != modelLabel {
			return RepeatSummary{}, fmt.Errorf("run %d: model label mismatch: %q vs %q",
				i+1, report.ModelLabel, modelLabel)
		}
		if strings.TrimSpace(report.SuiteLabel) != suiteLabel {
			return RepeatSummary{}, fmt.Errorf("run %d: suite label mismatch: %q vs %q",
				i+1, report.SuiteLabel, suiteLabel)
		}
		if err := validateUniqueTaskIDs(reportTaskIDs(report.Tasks)); err != nil {
			return RepeatSummary{}, fmt.Errorf("run %d: %w", i+1, err)
		}
		if !sameTaskSet(first.Tasks, report.Tasks) {
			return RepeatSummary{}, fmt.Errorf("run %d: task set mismatch: %v vs %v",
				i+1, reportTaskIDs(report.Tasks), reportTaskIDs(first.Tasks))
		}
		if err := first.Conditions.SameControlledConditions(report.Conditions); err != nil {
			return RepeatSummary{}, fmt.Errorf("run %d: %w", i+1, err)
		}
	}

	summary := RepeatSummary{
		ModelLabel: modelLabel,
		SuiteLabel: suiteLabel,
		Runs:       len(reports),
		PerRun:     append([]Report(nil), reports...),
		Volatility: volatility(reports),
		Note: "aggregate 汇总所有运行的单任务指标，同一任务重复运行会计数多次；" +
			"cumulative_dedup 按 task_id 保留首次任务快照，cumulative_unique_tasks 为去重任务数；" +
			"cumulative_unique_findings 按 vulnclass/name/summary 指纹跨运行去重",
	}
	var all []Metrics
	seen := make(map[int64]struct{})
	uniqueFindings := make(map[string]struct{})
	var unique []Metrics
	for _, report := range reports {
		all = append(all, report.Tasks...)
		for _, task := range report.Tasks {
			if task.FindingKeysTruncated {
				summary.CumulativeFindingsTruncated = true
			}
			for _, key := range task.FindingKeys {
				uniqueFindings[key] = struct{}{}
			}
			if _, ok := seen[task.TaskID]; ok {
				continue
			}
			seen[task.TaskID] = struct{}{}
			unique = append(unique, task)
		}
	}
	summary.CumulativeUniqueFindings = len(uniqueFindings)
	summary.Aggregate = AggregateTasks(all)
	summary.Rates = ComputeRates(summary.Aggregate)
	summary.CumulativeUniqueTasks = len(unique)
	summary.CumulativeDedup = AggregateTasks(unique)
	return summary, nil
}

// volatility returns max-min for every rate assessed in all runs. A rate that
// any run could not assess is omitted rather than read as zero variance.
func volatility(reports []Report) map[string]float64 {
	ratesByRun := make([]Rates, len(reports))
	names := make(map[string]struct{})
	for i, report := range reports {
		ratesByRun[i] = reportRates(report)
		for name := range ratesByRun[i].Assessments {
			names[name] = struct{}{}
		}
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	out := make(map[string]float64, len(sorted))
	for _, name := range sorted {
		min, max := 0.0, 0.0
		assessed := true
		for i := range ratesByRun {
			assessment, ok := ratesByRun[i].Assessments[name]
			if !ok || assessment.Status != RateAssessed {
				assessed = false
				break
			}
			if i == 0 || assessment.Value < min {
				min = assessment.Value
			}
			if i == 0 || assessment.Value > max {
				max = assessment.Value
			}
		}
		if assessed {
			out[name] = max - min
		}
	}
	return out
}

// reportRates prefers the persisted assessments and recomputes only when an
// older report did not carry them.
func reportRates(report Report) Rates {
	if len(report.Rates.Assessments) > 0 {
		return report.Rates
	}
	aggregate := report.Aggregate
	if len(report.Tasks) > 0 {
		aggregate = AggregateTasks(report.Tasks)
	}
	return ComputeRates(aggregate)
}
