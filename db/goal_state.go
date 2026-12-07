package db

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	// GoalKindBounded is a goal with a finite, verifiable completion condition.
	GoalKindBounded = "bounded"
	// GoalKindOpenEnded is a goal that asks for an unbounded amount of work.
	// A verified delivery advances it, but never completes it.
	GoalKindOpenEnded = "open_ended"

	// GoalStatusPartial marks a goal that has verified deliveries but is not met.
	GoalStatusPartial = "partial"
)

// GoalCriterion is one acceptance item of a compound goal. The ID is stable so
// repeated prove_goal calls can bind evidence to the same item.
type GoalCriterion struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// UnmarshalJSON accepts both {"id":"c1","text":"..."} and a bare string, which
// models sometimes emit for the criteria list.
func (c *GoalCriterion) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var text string
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
		c.ID, c.Text = "", text
		return nil
	}
	type goalCriterion GoalCriterion
	var value goalCriterion
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*c = GoalCriterion(value)
	return nil
}

// GoalState is the typed, optional portion of a goal payload. Historical goals
// without the new fields parse to their old text/vulnclass and keep the old
// completion behavior.
type GoalState struct {
	Text               string           `json:"text"`
	VulnClass          string           `json:"vulnclass,omitempty"`
	Kind               string           `json:"kind,omitempty"`
	Criteria           []GoalCriterion  `json:"criteria,omitempty"`
	VerifiedDeliveries int              `json:"verified_deliveries,omitempty"`
	CriterionProofs    map[string]int64 `json:"criterion_proofs,omitempty"`
	GoalStatus         string           `json:"goal_status,omitempty"`
}

// ParseGoalState reads the typed goal fields. Unknown fields are ignored here;
// writers preserve them through the raw payload map.
func ParseGoalState(raw []byte) GoalState {
	var state GoalState
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &state)
	}
	state.Text = strings.TrimSpace(state.Text)
	state.Kind = normalizeGoalKindText(state.Kind)
	return state
}

// IsOpenEnded applies the explicit kind first and falls back to the historical
// text heuristic when no kind was recorded.
func (g GoalState) IsOpenEnded() bool {
	switch g.Kind {
	case GoalKindOpenEnded:
		return true
	case GoalKindBounded:
		return false
	default:
		return GoalIsOpenEnded(g.Text)
	}
}

// NormalizeGoalKind validates an explicit kind. Empty means "not recorded".
func NormalizeGoalKind(value string) (string, error) {
	kind := normalizeGoalKindText(value)
	if strings.TrimSpace(value) == "" {
		return "", nil
	}
	if kind == "" {
		return "", fmt.Errorf("kind 必须为 %s 或 %s", GoalKindBounded, GoalKindOpenEnded)
	}
	return kind, nil
}

func normalizeGoalKindText(value string) string {
	switch strings.ToLower(strings.TrimSpace(strings.ReplaceAll(value, "-", "_"))) {
	case GoalKindBounded:
		return GoalKindBounded
	case GoalKindOpenEnded, "openended":
		return GoalKindOpenEnded
	default:
		return ""
	}
}

// NormalizeGoalCriteria trims the criteria and assigns stable IDs (c1, c2, …)
// to entries that did not provide one. Duplicate IDs and empty texts fail the
// whole batch.
func NormalizeGoalCriteria(values []GoalCriterion) ([]GoalCriterion, error) {
	if len(values) == 0 {
		return nil, nil
	}
	explicit := make(map[string]bool, len(values))
	for _, value := range values {
		id := strings.TrimSpace(value.ID)
		if id == "" {
			continue
		}
		if explicit[id] {
			return nil, fmt.Errorf("验收条目 id %q 重复", id)
		}
		explicit[id] = true
	}
	out := make([]GoalCriterion, 0, len(values))
	used := make(map[string]bool, len(values))
	for i, value := range values {
		text := strings.TrimSpace(value.Text)
		if text == "" {
			return nil, fmt.Errorf("第 %d 个验收条目缺少 text", i+1)
		}
		id := strings.TrimSpace(value.ID)
		if id == "" {
			n := i + 1
			for explicit[fmt.Sprintf("c%d", n)] || used[fmt.Sprintf("c%d", n)] {
				n++
			}
			id = fmt.Sprintf("c%d", n)
		}
		used[id] = true
		out = append(out, GoalCriterion{ID: id, Text: text})
	}
	return out, nil
}

// MissingGoalCriteria returns the acceptance items without a verified proof.
func MissingGoalCriteria(criteria []GoalCriterion, proofs map[string]int64) []GoalCriterion {
	missing := make([]GoalCriterion, 0, len(criteria))
	for _, criterion := range criteria {
		if proofs[criterion.ID] <= 0 {
			missing = append(missing, criterion)
		}
	}
	return missing
}

// GoalProofResult reports how one prove_goal call changed the goal.
type GoalProofResult struct {
	GoalID             int64
	State              string
	OpenEnded          bool
	VerifiedDeliveries int
	MissingCriteria    []GoalCriterion
	Duplicate          bool
}
