package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Structured reproduction object attached to a finding by report_finding. The
// persisted JSON is normalized once at write time (limits + evidence refs); the
// report renderer and DTOs only read it back, they never re-parse free text.
const (
	ReproductionComplete   = "complete"
	ReproductionIncomplete = "incomplete"

	ReproductionEvidenceVerified   = "verified"
	ReproductionEvidenceUnverified = "unverified"

	reproductionEntryPointLimit    = 2000
	reproductionPrerequisiteLimit  = 20
	reproductionPrerequisiteLength = 2000
	reproductionStepLimit          = 30
	reproductionTotalByteLimit     = 64 << 10
)

// ReproductionStep is one numbered request/response exchange. At least one of
// Request, Response, Expected and Proves is non-empty after normalization.
type ReproductionStep struct {
	Request        string   `json:"request,omitempty"`
	Response       string   `json:"response,omitempty"`
	Expected       string   `json:"expected,omitempty"`
	Proves         string   `json:"proves,omitempty"`
	EvidenceRefs   []string `json:"evidence_refs,omitempty"`
	TrafficID      string   `json:"traffic_id,omitempty"`
	EvidenceStatus string   `json:"evidence_status,omitempty"`
}

// Reproduction is the persisted structured reproduction. NormalizeReproduction
// always emits list fields; legacy `{}` rows decode with nil lists, which every
// consumer treats as "no steps".
type Reproduction struct {
	EntryPoint    string             `json:"entry_point"`
	Prerequisites []string           `json:"prerequisites"`
	Steps         []ReproductionStep `json:"steps"`
	Provenance    string             `json:"provenance"`
}

// Status reports whether a documented reproduction contains at least one
// reviewable step with request, response, expected result and proof. Historical
// steps synthesized from activity summaries remain readable for inspection but
// never count as complete: the model did not supply them, and the summary bytes
// do not demonstrate the reported impact.
func (r Reproduction) Status() string {
	if strings.HasPrefix(strings.TrimSpace(r.Provenance), "auto_from_activity") {
		return ReproductionIncomplete
	}
	for _, step := range r.Steps {
		if strings.TrimSpace(step.Request) != "" && strings.TrimSpace(step.Response) != "" &&
			strings.TrimSpace(step.Expected) != "" && strings.TrimSpace(step.Proves) != "" {
			return ReproductionComplete
		}
	}
	return ReproductionIncomplete
}

// Empty reports whether no structured reproduction was supplied. Status is
// still meaningful for an empty object (incomplete).
func (r Reproduction) Empty() bool {
	return r.EntryPoint == "" && len(r.Prerequisites) == 0 && len(r.Steps) == 0 && r.Provenance == ""
}

// NormalizeReproduction validates and normalizes a reproduction object. A nil
// input (reproduction omitted) is valid and yields an empty object; a supplied
// object must carry a non-empty entry_point. Empty steps are dropped before the
// per-step "at least one field" check, so a model cannot smuggle an empty step.
func NormalizeReproduction(in *Reproduction) (Reproduction, error) {
	out := Reproduction{
		EntryPoint:    "",
		Prerequisites: []string{},
		Steps:         []ReproductionStep{},
		Provenance:    "",
	}
	if in == nil {
		return out, nil
	}

	out.EntryPoint = strings.TrimSpace(in.EntryPoint)
	if out.EntryPoint == "" {
		return out, fmt.Errorf("reproduction.entry_point 必填")
	}
	if utf8.RuneCountInString(out.EntryPoint) > reproductionEntryPointLimit {
		return out, fmt.Errorf("reproduction.entry_point 超过 %d 字符", reproductionEntryPointLimit)
	}
	if len(in.Prerequisites) > reproductionPrerequisiteLimit {
		return out, fmt.Errorf("reproduction.prerequisites 最多 %d 条", reproductionPrerequisiteLimit)
	}
	for _, prerequisite := range in.Prerequisites {
		prerequisite = strings.TrimSpace(prerequisite)
		if prerequisite == "" {
			continue
		}
		if utf8.RuneCountInString(prerequisite) > reproductionPrerequisiteLength {
			return out, fmt.Errorf("reproduction.prerequisites 单条超过 %d 字符", reproductionPrerequisiteLength)
		}
		out.Prerequisites = append(out.Prerequisites, prerequisite)
	}
	if len(in.Steps) > reproductionStepLimit {
		return out, fmt.Errorf("reproduction.steps 最多 %d 步", reproductionStepLimit)
	}
	for i, raw := range in.Steps {
		step := ReproductionStep{
			Request:  strings.TrimSpace(raw.Request),
			Response: strings.TrimSpace(raw.Response),
			Expected: strings.TrimSpace(raw.Expected),
			Proves:   strings.TrimSpace(raw.Proves),
		}
		if step.Request == "" && step.Response == "" && step.Expected == "" && step.Proves == "" {
			continue
		}
		refs, err := NormalizeEvidenceRefs(raw.EvidenceRefs)
		if err != nil {
			return out, fmt.Errorf("reproduction.steps[%d].evidence_refs: %w", i, err)
		}
		step.EvidenceRefs = refs
		step.TrafficID = strings.TrimSpace(raw.TrafficID)
		if strings.IndexFunc(step.TrafficID, func(r rune) bool {
			return r == '\n' || r == '\r' || r == '\x00'
		}) >= 0 {
			return out, fmt.Errorf("reproduction.steps[%d].traffic_id 含非法字符", i)
		}
		if step.TrafficID != "" {
			// Only an explicit verification performed by the host is carried over;
			// anything else means "not resolved yet" and must be reported as such.
			if raw.EvidenceStatus != ReproductionEvidenceVerified {
				step.EvidenceStatus = ReproductionEvidenceUnverified
			} else {
				step.EvidenceStatus = ReproductionEvidenceVerified
			}
		}
		out.Steps = append(out.Steps, step)
	}
	out.Provenance = strings.TrimSpace(in.Provenance)

	raw, err := json.Marshal(out)
	if err != nil {
		return out, err
	}
	if len(raw) > reproductionTotalByteLimit {
		return out, fmt.Errorf("reproduction 总长度超过 %d 字节", reproductionTotalByteLimit)
	}
	return out, nil
}

// TaskSourceIDs exposes the task's direct source-task ids to callers that only
// hold an ExplorationStore (the agent tool layer resolves traffic ownership
// against this scope).
func (s *ExplorationStore) TaskSourceIDs(taskID int64) ([]int64, error) {
	return s.db.TaskSourceIDs(taskID)
}
