package agent

import (
	"sort"
)

// UnifiedTarget is the planner-facing target shape. Asset kind stays a string so
// new asset types do not require a planner branch.
type UnifiedTarget struct {
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Zone    string `json:"zone,omitempty"`
	AssetID int64  `json:"asset_id,omitempty"`
}

// UnifiedHypothesis is one coverage-ledger surface/hypothesis pair.
type UnifiedHypothesis struct {
	Surface      string   `json:"surface"`
	Hypothesis   string   `json:"hypothesis"`
	Status       string   `json:"status"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
}

// UnifiedCapability is one capability-ledger entry.
type UnifiedCapability struct {
	Capability string `json:"capability"`
	Subject    string `json:"subject"`
	Status     string `json:"status"`
	Privilege  string `json:"privilege,omitempty"`
	TrustZone  string `json:"trust_zone,omitempty"`
}

// unifiedEngagement projects assets, coverage and capabilities into the three
// planner-facing types. It is read-only and bounded.
func (t *ToolSet) unifiedEngagement(limit int) map[string]any {
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	out := map[string]any{
		"targets": []UnifiedTarget{}, "hypotheses": []UnifiedHypothesis{},
		"capabilities": []UnifiedCapability{}, "counts": map[string]int{},
		"totals": map[string]int{}, "returned": map[string]int{},
		"truncated": false,
		"queries":   map[string]string{"targets": "list_assets", "hypotheses": "list_coverage", "capabilities": "list_capabilities"},
	}
	if t == nil || t.taskID <= 0 {
		return out
	}
	failures := map[string]string{}
	targets := make([]UnifiedTarget, 0, limit)
	if t.as != nil {
		assets, err := t.as.QueryByTask(t.taskID, "", limit, 0)
		if err != nil {
			failures["targets"] = truncRunesValue(err.Error(), 200).(string)
		} else {
			for _, asset := range assets {
				if asset == nil {
					continue
				}
				value := asset.IP
				if value == "" {
					value = asset.Domain
				}
				if value == "" {
					continue
				}
				targets = append(targets, UnifiedTarget{
					Kind: asset.Type, Value: value, Zone: asset.NetworkZone, AssetID: asset.ID,
				})
			}
		}
	}
	hypotheses := make([]UnifiedHypothesis, 0, limit)
	capabilities := make([]UnifiedCapability, 0, limit)
	hypothesesTotal, capabilitiesTotal := 0, 0
	if t.ledgers != nil {
		if summary, err := t.ledgers.SummarizeCoverage(t.taskID); err != nil {
			failures["hypotheses_total"] = truncRunesValue(err.Error(), 200).(string)
		} else {
			hypothesesTotal = summary.Total
		}
		if entries, err := t.ledgers.ListCoverageEntries(t.taskID, limit); err != nil {
			failures["hypotheses"] = truncRunesValue(err.Error(), 200).(string)
		} else {
			for _, entry := range entries {
				hypotheses = append(hypotheses, UnifiedHypothesis{
					Surface: entry.Surface, Hypothesis: entry.Hypothesis, Status: entry.Status,
					EvidenceRefs: entry.EvidenceRefs,
				})
			}
		}
		if summary, err := t.ledgers.SummarizeCapabilities(t.taskID); err != nil {
			failures["capabilities_total"] = truncRunesValue(err.Error(), 200).(string)
		} else {
			capabilitiesTotal = summary.Total
		}
		if entries, err := t.ledgers.ListCapabilityEntries(t.taskID, limit); err != nil {
			failures["capabilities"] = truncRunesValue(err.Error(), 200).(string)
		} else {
			for _, entry := range entries {
				capabilities = append(capabilities, UnifiedCapability{
					Capability: entry.Capability, Subject: entry.Subject, Status: entry.Status,
					Privilege: entry.Privilege, TrustZone: entry.TrustZone,
				})
			}
		}
	}
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].Kind != targets[j].Kind {
			return targets[i].Kind < targets[j].Kind
		}
		return targets[i].Value < targets[j].Value
	})
	out["targets"] = targets
	out["hypotheses"] = hypotheses
	out["capabilities"] = capabilities
	out["counts"] = map[string]int{
		"targets": len(targets), "hypotheses": len(hypotheses), "capabilities": len(capabilities),
	}
	targetsTotal := len(targets)
	if len(targets) == limit {
		targetsTotal = len(targets) + 1 // more may exist; never claim the window is complete
	}
	if hypothesesTotal < len(hypotheses) {
		hypothesesTotal = len(hypotheses)
	}
	if capabilitiesTotal < len(capabilities) {
		capabilitiesTotal = len(capabilities)
	}
	out["totals"] = map[string]int{
		"targets": targetsTotal, "hypotheses": hypothesesTotal, "capabilities": capabilitiesTotal,
	}
	out["returned"] = map[string]int{
		"targets": len(targets), "hypotheses": len(hypotheses), "capabilities": len(capabilities),
	}
	out["truncated"] = len(targets) < targetsTotal || len(hypotheses) < hypothesesTotal ||
		len(capabilities) < capabilitiesTotal
	if len(failures) > 0 {
		// The counts cover only the blocks that were read. Name the failed
		// queries so the planner does not read zero as "nothing exists".
		out["query_failed"] = failures
		out["counts_partial"] = true
	}
	return out
}
