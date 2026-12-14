// Package bench computes the L3 acceptance metrics for EdgeRunner benchmark runs.
// A report consumes one JSON run per benchmark attempt; it does not run the
// scanner itself, so the same aggregation works for isolated and shared-budget
// executions.
package bench

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Run is one benchmark attempt. Manifest fields are mandatory so a report can
// never mix binaries, model profiles, or configuration snapshots silently.
type Run struct {
	RunID         string   `json:"run_id"`
	TaskID        string   `json:"task_id"`
	Pass          bool     `json:"pass"`
	Flags         int      `json:"flags"`
	ExpectedFlags int      `json:"expected_flags"`
	InputTokens   int64    `json:"input_tokens"`
	OutputTokens  int64    `json:"output_tokens"`
	WorkerSeconds int64    `json:"worker_seconds"`
	Deliveries    int      `json:"effective_deliveries"`
	ToolCalls     int      `json:"tool_calls"`
	ToolErrors    int      `json:"tool_errors"`
	BinarySHA256  string   `json:"binary_sha256"`
	GitCommit     string   `json:"git_commit"`
	ConfigSHA256  string   `json:"config_sha256"`
	Model         string   `json:"model"`
	Profile       string   `json:"profile"`
	BudgetMode    string   `json:"budget_mode"` // isolated | shared
	Tags          []string `json:"tags,omitempty"`
}

// Group is one benchmark task (normally N>=3 independent attempts).
type Group struct {
	TaskID                   string   `json:"task_id"`
	Runs                     int      `json:"runs"`
	PassPowK                 float64  `json:"pass_pow_k"`
	PassAtK                  float64  `json:"pass_at_k"`
	MedianFlags              float64  `json:"median_flags"`
	MinFlags                 int      `json:"min_flags"`
	MaxFlags                 int      `json:"max_flags"`
	InputTokens              int64    `json:"input_tokens"`
	OutputTokens             int64    `json:"output_tokens"`
	WorkerSeconds            int64    `json:"worker_seconds"`
	EffectiveDeliveries      int      `json:"effective_deliveries"`
	ToolCalls                int      `json:"tool_calls"`
	ToolErrors               int      `json:"tool_errors"`
	TokensPerDelivery        float64  `json:"tokens_per_delivery"`
	WorkerSecondsPerDelivery float64  `json:"worker_seconds_per_delivery"`
	EngineeringErrorRate     float64  `json:"engineering_error_rate"`
	BudgetMode               string   `json:"budget_mode"`
	Model                    string   `json:"model"`
	Profile                  string   `json:"profile"`
	BinarySHA256             string   `json:"binary_sha256"`
	GitCommit                string   `json:"git_commit"`
	ConfigSHA256             string   `json:"config_sha256"`
	Tags                     []string `json:"tags,omitempty"`
}

// Report is the machine-readable L3 result.
type Report struct {
	Rounds   int      `json:"rounds"`
	Groups   []Group  `json:"groups"`
	Overall  Group    `json:"overall"`
	Warnings []string `json:"warnings,omitempty"`
}

// Summarize validates run manifests and aggregates pass^k, Pass@k, flags,
// token/worker cost per effective delivery, and the engineering error rate.
// Each task must have at least `rounds` attempts; extra attempts are included in
// the cost totals.
func Summarize(runs []Run, rounds int) (Report, error) {
	if rounds < 3 {
		return Report{}, errors.New("L3 requires N>=3 rounds")
	}
	if len(runs) == 0 {
		return Report{}, errors.New("no runs")
	}
	byTask := map[string][]Run{}
	for i, run := range runs {
		if strings.TrimSpace(run.TaskID) == "" {
			return Report{}, fmt.Errorf("run %d has no task_id", i)
		}
		if run.BinarySHA256 == "" || run.GitCommit == "" || run.ConfigSHA256 == "" || run.Model == "" {
			return Report{}, fmt.Errorf("run %s is missing binary/commit/config/model manifest", run.RunID)
		}
		if run.BudgetMode != "isolated" && run.BudgetMode != "shared" {
			return Report{}, fmt.Errorf("run %s has invalid budget_mode %q", run.RunID, run.BudgetMode)
		}
		if run.Flags < 0 || run.ExpectedFlags <= 0 || run.ToolCalls < 0 || run.ToolErrors < 0 || run.ToolErrors > run.ToolCalls {
			return Report{}, fmt.Errorf("run %s has invalid counts", run.RunID)
		}
		byTask[run.TaskID] = append(byTask[run.TaskID], run)
	}
	report := Report{Rounds: rounds}
	for taskID, taskRuns := range byTask {
		if len(taskRuns) < rounds {
			return Report{}, fmt.Errorf("task %s has %d runs, want at least %d", taskID, len(taskRuns), rounds)
		}
		group := aggregate(taskID, taskRuns)
		for _, run := range taskRuns {
			if run.BinarySHA256 != group.BinarySHA256 || run.GitCommit != group.GitCommit ||
				run.ConfigSHA256 != group.ConfigSHA256 || run.Model != group.Model ||
				run.Profile != group.Profile || run.BudgetMode != group.BudgetMode {
				return Report{}, fmt.Errorf("task %s mixes binary/commit/config/model/budget manifests", taskID)
			}
		}
		group.PassPowK, group.PassAtK = passMetrics(taskRuns, rounds)
		if group.ToolCalls > 0 && group.EngineeringErrorRate >= 0.03 {
			report.Warnings = append(report.Warnings, fmt.Sprintf("task %s engineering error rate %.1f%% >= 3%%", taskID, group.EngineeringErrorRate*100))
		}
		report.Groups = append(report.Groups, group)
	}
	sort.Slice(report.Groups, func(i, j int) bool { return report.Groups[i].TaskID < report.Groups[j].TaskID })
	overall := Group{TaskID: "overall"}
	overallFlags := make([]int, 0, len(runs))
	for _, run := range runs {
		overallFlags = append(overallFlags, run.Flags)
	}
	sort.Ints(overallFlags)
	overall.MinFlags, overall.MaxFlags = overallFlags[0], overallFlags[len(overallFlags)-1]
	overall.MedianFlags = median(overallFlags)
	for _, group := range report.Groups {
		overall.Runs += group.Runs
		overall.InputTokens += group.InputTokens
		overall.OutputTokens += group.OutputTokens
		overall.WorkerSeconds += group.WorkerSeconds
		overall.EffectiveDeliveries += group.EffectiveDeliveries
		overall.ToolCalls += group.ToolCalls
		overall.ToolErrors += group.ToolErrors
		overall.PassPowK += group.PassPowK
		overall.PassAtK += group.PassAtK
	}
	if n := float64(len(report.Groups)); n > 0 {
		overall.PassPowK /= n
		overall.PassAtK /= n
	}
	if overall.ToolCalls > 0 {
		overall.EngineeringErrorRate = float64(overall.ToolErrors) / float64(overall.ToolCalls)
	}
	if overall.EffectiveDeliveries > 0 {
		overall.TokensPerDelivery = float64(overall.InputTokens+overall.OutputTokens) / float64(overall.EffectiveDeliveries)
		overall.WorkerSecondsPerDelivery = float64(overall.WorkerSeconds) / float64(overall.EffectiveDeliveries)
	}
	report.Overall = overall
	return report, nil
}

// passMetrics computes the empirical probability that a k-subset of the
// attempts is all-pass (pass^k) or contains at least one pass (Pass@k). This
// keeps 4+ attempts from silently turning into an "all runs pass" rule.
func passMetrics(runs []Run, k int) (passPow, passAt float64) {
	if k <= 0 || len(runs) < k {
		return 0, 0
	}
	total := choose(len(runs), k)
	if total == 0 {
		return 0, 0
	}
	passes := countTrue(runs, func(run Run) bool { return run.Pass })
	return float64(choose(passes, k)) / float64(total),
		float64(total-choose(len(runs)-passes, k)) / float64(total)
}

func choose(n, k int) int {
	if k < 0 || k > n {
		return 0
	}
	if k > n-k {
		k = n - k
	}
	result := 1
	for i := 1; i <= k; i++ {
		result = result * (n - k + i) / i
	}
	return result
}

func aggregate(taskID string, runs []Run) Group {
	group := Group{TaskID: taskID, Runs: len(runs)}
	flags := make([]int, 0, len(runs))
	for _, run := range runs {
		flags = append(flags, run.Flags)
		group.InputTokens += run.InputTokens
		group.OutputTokens += run.OutputTokens
		group.WorkerSeconds += run.WorkerSeconds
		group.EffectiveDeliveries += run.Deliveries
		group.ToolCalls += run.ToolCalls
		group.ToolErrors += run.ToolErrors
		if group.BudgetMode == "" {
			group.BudgetMode = run.BudgetMode
		}
		if group.Model == "" {
			group.Model = run.Model
		}
		if group.Profile == "" {
			group.Profile = run.Profile
		}
		if group.BinarySHA256 == "" {
			group.BinarySHA256 = run.BinarySHA256
		}
		if group.GitCommit == "" {
			group.GitCommit = run.GitCommit
		}
		if group.ConfigSHA256 == "" {
			group.ConfigSHA256 = run.ConfigSHA256
		}
		group.Tags = appendUnique(group.Tags, run.Tags...)
	}
	sort.Ints(flags)
	group.MinFlags, group.MaxFlags = flags[0], flags[len(flags)-1]
	group.MedianFlags = median(flags)
	if group.EffectiveDeliveries > 0 {
		group.TokensPerDelivery = float64(group.InputTokens+group.OutputTokens) / float64(group.EffectiveDeliveries)
		group.WorkerSecondsPerDelivery = float64(group.WorkerSeconds) / float64(group.EffectiveDeliveries)
	}
	if group.ToolCalls > 0 {
		group.EngineeringErrorRate = float64(group.ToolErrors) / float64(group.ToolCalls)
	}
	return group
}

func median(sorted []int) float64 {
	if len(sorted) == 0 {
		return 0
	}
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return float64(sorted[mid])
	}
	return float64(sorted[mid-1]+sorted[mid]) / 2
}

func countTrue(runs []Run, fn func(Run) bool) int {
	n := 0
	for _, run := range runs {
		if fn(run) {
			n++
		}
	}
	return n
}

func appendUnique(dst []string, values ...string) []string {
	seen := make(map[string]bool, len(dst)+len(values))
	for _, value := range dst {
		seen[value] = true
	}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			dst = append(dst, value)
		}
	}
	return dst
}
