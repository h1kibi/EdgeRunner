package eval

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// FixtureSuite is one synthetic suite with already-observed task metrics. It is
// used for offline/CI runs where no PostgreSQL task database is available.
type FixtureSuite struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Tasks       []Metrics `json:"tasks"`
}

// SuiteFixture is the on-disk shape accepted by artex-eval -fixtures. Labels and
// controlled conditions are part of the fixture so an A/B comparison cannot
// silently change or omit the fixed context between runs.
type SuiteFixture struct {
	ModelLabel string         `json:"model_label"`
	SuiteLabel string         `json:"suite_label"`
	Conditions RunConditions  `json:"conditions"`
	Suites     []FixtureSuite `json:"suites"`
}

// LoadSuiteFixture reads and validates a metric fixture. The same six-suite
// taxonomy and task-id uniqueness rules as the database path apply.
func LoadSuiteFixture(path string) (*SuiteFixture, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fixture SuiteFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		return nil, fmt.Errorf("suite fixture: %w", err)
	}
	if err := ValidateFixture(&fixture); err != nil {
		return nil, fmt.Errorf("suite fixture: %w", err)
	}
	fixture.ModelLabel = strings.TrimSpace(fixture.ModelLabel)
	fixture.SuiteLabel = strings.TrimSpace(fixture.SuiteLabel)
	for i := range fixture.Suites {
		fixture.Suites[i].ID = normalizeSuiteID(fixture.Suites[i].ID)
	}
	return &fixture, nil
}

// ValidateFixture rejects missing suites, malformed task metrics and duplicate
// task ids before any report is produced.
func ValidateFixture(f *SuiteFixture) error {
	if f == nil {
		return errors.New("nil suite fixture")
	}
	if strings.TrimSpace(f.ModelLabel) == "" {
		return errors.New("model_label is required")
	}
	if strings.TrimSpace(f.SuiteLabel) == "" {
		return errors.New("suite_label is required")
	}
	if err := f.Conditions.RequireControlledFields(); err != nil {
		return fmt.Errorf("fixture %w", err)
	}
	suites := make([]Suite, len(f.Suites))
	for i := range f.Suites {
		fs := &f.Suites[i]
		ids := make([]int64, 0, len(fs.Tasks))
		for j := range fs.Tasks {
			m := &fs.Tasks[j]
			if m.TaskID <= 0 {
				return fmt.Errorf("suite %q task %d: task_id is required", fs.ID, j+1)
			}
			if strings.TrimSpace(m.Status) == "" {
				return fmt.Errorf("suite %q task %d: status is required", fs.ID, m.TaskID)
			}
			if err := validateFixtureMetrics(*m); err != nil {
				return fmt.Errorf("suite %q task %d: %w", fs.ID, m.TaskID, err)
			}
			ids = append(ids, m.TaskID)
		}
		suites[i] = Suite{ID: fs.ID, Name: fs.Name, Description: fs.Description, TaskIDs: ids}
	}
	return ValidateSuites(suites)
}

func validateFixtureMetrics(m Metrics) error {
	counters := []struct {
		name  string
		value int64
	}{
		{"control_plane_footholds", int64(m.ControlPlaneFootholds)},
		{"assets_with_via", int64(m.AssetsWithVia)},
		{"assets_total", int64(m.AssetsTotal)},
		{"path_hops_approx", int64(m.PathHopsApprox)},
		{"credential_auth_ok", int64(m.CredentialAuthOK)},
		{"credential_attempts", int64(m.CredentialAttempts)},
		{"high_critical_findings", int64(m.HighCriticalFindings)},
		{"high_critical_reproduction_complete", int64(m.HighCriticalReproduction)},
		{"traffic_bindings", int64(m.TrafficBindings)},
		{"findings_total", int64(m.FindingsTotal)},
		{"findings_assessed", int64(m.FindingsAssessed)},
		{"findings_not_assessed", int64(m.FindingsNotAssessed)},
		{"findings_valid", int64(m.FindingsValid)},
		{"findings_missed", int64(m.FindingsMissed)},
		{"false_positive", int64(m.FalsePositive)},
		{"duplicate", int64(m.Duplicate)},
		{"evidence_quotes_total", int64(m.EvidenceQuotesTotal)},
		{"evidence_quotes_matched", int64(m.EvidenceQuotesMatched)},
		{"evidence_quotes_unmatched", int64(m.EvidenceQuotesUnmatched)},
		{"evidence_quotes_not_assessed", int64(m.EvidenceQuotesNotAssessed)},
		{"cleanup_required", int64(m.CleanupRequired)},
		{"cleanup_done", int64(m.CleanupDone)},
		{"coverage_tested", int64(m.CoverageTested)},
		{"coverage_untested", int64(m.CoverageUntested)},
		{"coverage_blocked", int64(m.CoverageBlocked)},
		{"coverage_unknown", int64(m.CoverageUnknown)},
		{"policy_rejections", int64(m.PolicyRejections)},
		{"post_progress_tokens", m.PostProgressTokens},
		{"business_health_checks", int64(m.BusinessHealthChecks)},
		{"business_anomalies", int64(m.BusinessAnomalies)},
		{"path_stages_total", int64(m.PathStagesTotal)},
		{"path_stages_succeeded", int64(m.PathStagesSucceeded)},
		{"task_cost_tokens", m.TaskCostTokens},
		{"human_minutes", int64(m.HumanMinutes)},
	}
	for _, c := range counters {
		if c.value < 0 {
			return fmt.Errorf("%s must not be negative", c.name)
		}
	}
	if m.CredentialAuthOK > m.CredentialAttempts {
		return errors.New("credential_auth_ok exceeds credential_attempts")
	}
	if m.HighCriticalReproduction > m.HighCriticalFindings {
		return errors.New("high_critical_reproduction_complete exceeds high_critical_findings")
	}
	if m.FindingsAssessed+m.FindingsNotAssessed > m.FindingsTotal {
		return errors.New("findings_assessed + findings_not_assessed exceeds findings_total")
	}
	if m.FalsePositive+m.Duplicate > m.FindingsAssessed {
		return errors.New("false_positive + duplicate exceeds findings_assessed")
	}
	if m.FindingsValid > m.FindingsAssessed {
		return errors.New("findings_valid exceeds findings_assessed")
	}
	if m.PathStagesSucceeded > m.PathStagesTotal {
		return errors.New("path_stages_succeeded exceeds path_stages_total")
	}
	if m.BusinessAnomalies > m.BusinessHealthChecks {
		return errors.New("business_anomalies exceeds business_health_checks")
	}
	if m.EvidenceQuotesMatched+m.EvidenceQuotesUnmatched+m.EvidenceQuotesNotAssessed != m.EvidenceQuotesTotal {
		return errors.New("evidence quote states do not sum to evidence_quotes_total")
	}
	return nil
}

// EvaluateFixture builds one report per suite from fixture metrics without
// opening a database. Explicit labels override the fixture labels; empty labels
// fall back to the fixture so CI and A/B runs stay reproducible.
func EvaluateFixture(f *SuiteFixture, modelLabel, suiteLabel string) (map[string]Report, error) {
	if err := ValidateFixture(f); err != nil {
		return nil, err
	}
	modelLabel = strings.TrimSpace(modelLabel)
	if modelLabel == "" {
		modelLabel = f.ModelLabel
	}
	suiteLabel = strings.TrimSpace(suiteLabel)
	if suiteLabel == "" {
		suiteLabel = f.SuiteLabel
	}
	out := make(map[string]Report, len(f.Suites))
	for _, fs := range f.Suites {
		id := normalizeSuiteID(fs.ID)
		// Copy the slice header only; reports never mutate task metrics.
		report := newReport(fs.Tasks, modelLabel, suiteLabel+"|"+id)
		report.Conditions = f.Conditions
		out[id] = report
	}
	return out, nil
}

func normalizeSuiteID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}
