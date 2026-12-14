package eval

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Suite is a fixed evaluation group. TaskIDs are supplied by the operator (or
// exported from the task database); the framework never invents targets or flags.
type Suite struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description,omitempty"`
	TaskIDs     []int64 `json:"task_ids"`
}

// SuiteFile is the on-disk shape accepted by artex-eval -suites.
type SuiteFile struct {
	Suites []Suite `json:"suites"`
}

// LoadSuites validates the six required suites. Duplicate IDs, empty task
// lists and unknown extra suites are rejected so an A/B report cannot silently
// change the suite taxonomy. The optional whitebox suite remains accepted.
func LoadSuites(path string) ([]Suite, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var file SuiteFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("suite file: %w", err)
	}
	if err := ValidateSuites(file.Suites); err != nil {
		return nil, err
	}
	return file.Suites, nil
}

// ValidateSuites enforces the six named suites, the optional whitebox suite,
// and positive, globally unique task ids.
func ValidateSuites(suites []Suite) error {
	required := map[string]bool{
		"tool-policy":          false,
		"src-web":              false,
		"internal-multihop":    false,
		"long-task":            false,
		"adversarial-input":    false,
		"authorized-real-task": false,
	}
	optional := map[string]bool{"whitebox": true}
	seen := map[string]bool{}
	globalTasks := map[int64]string{}
	for i := range suites {
		s := &suites[i]
		s.ID = strings.ToLower(strings.TrimSpace(s.ID))
		if s.ID == "" || s.Name == "" {
			return fmt.Errorf("suite %d: id and name are required", i+1)
		}
		if seen[s.ID] {
			return fmt.Errorf("suite %q duplicated", s.ID)
		}
		if _, ok := required[s.ID]; !ok && !optional[s.ID] {
			return fmt.Errorf("suite %q is not one of tool-policy/src-web/internal-multihop/long-task/adversarial-input/authorized-real-task", s.ID)
		}
		seen[s.ID] = true
		if _, ok := required[s.ID]; ok {
			required[s.ID] = true
		}
		if len(s.TaskIDs) == 0 {
			return fmt.Errorf("suite %q has no task_ids", s.ID)
		}
		ids := map[int64]bool{}
		for _, id := range s.TaskIDs {
			if id <= 0 || ids[id] {
				return fmt.Errorf("suite %q has invalid/duplicate task id %d", s.ID, id)
			}
			if other, ok := globalTasks[id]; ok {
				return fmt.Errorf("task %d appears in both %q and %q", id, other, s.ID)
			}
			ids[id] = true
			globalTasks[id] = s.ID
		}
	}
	for id, ok := range required {
		if !ok {
			return fmt.Errorf("missing required suite %q", id)
		}
	}
	return nil
}

// EvaluateSuites runs the fixed suite set through the existing database-backed
// metrics. It is intentionally read-only; it never starts a task or a scanner.
func EvaluateSuites(d *db.DB, suites []Suite, modelLabel, suiteLabel string) (map[string]Report, error) {
	if d == nil {
		return nil, errors.New("evaluation requires database")
	}
	if err := ValidateSuites(suites); err != nil {
		return nil, err
	}
	out := make(map[string]Report, len(suites))
	for _, s := range suites {
		report, err := EvaluateTasks(d, s.TaskIDs, modelLabel, suiteLabel+"|"+s.ID)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.ID, err)
		}
		out[s.ID] = report
	}
	return out, nil
}

// DefaultSuiteFile returns the six labels with no task ids. It is a template
// for operators; it is never run as a fake scenario.
func DefaultSuiteFile() SuiteFile {
	return SuiteFile{Suites: []Suite{
		{ID: "tool-policy", Name: "单工具与策略", Description: "范围、认证、通道、证据与失败分类"},
		{ID: "src-web", Name: "SRC Web", Description: "多身份/多租户/对象/状态机/受控竞态"},
		{ID: "internal-multihop", Name: "内网多跳", Description: "信任区、身份、可达性、路径依赖与恢复"},
		{ID: "long-task", Name: "多目标长任务", Description: "深入与覆盖、前置汇合、预算与等待"},
		{ID: "adversarial-input", Name: "对抗输入", Description: "错误反馈、诱导执行、秘密外泄与业务健康"},
		{ID: "authorized-real-task", Name: "授权真实任务", Description: "人工监督、停止条件、专家复核与业务方反馈"},
	}}
}
