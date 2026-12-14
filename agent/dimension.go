package agent

import (
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Exploration dimensions are the technique axis of the coverage matrix. The planner
// picks one per intent from the real technique the intent will use; the value is
// never inferred from the summary text.
const (
	DimensionRecon           = "recon"
	DimensionAuthz           = "authz"
	DimensionInjection       = "injection"
	DimensionUpload          = "upload"
	DimensionSSRF            = "ssrf"
	DimensionRCE             = "rce"
	DimensionCredentialReuse = "credential_reuse"
	DimensionDataExport      = "data_export"
	DimensionPayment         = "payment"
	DimensionPrivesc         = "privesc"
	DimensionLateral         = "lateral"
	DimensionOther           = "other"
)

// DimensionNames is the ordered list of classified dimensions. "other" is
// deliberately absent: it is counted separately and never becomes a gap.
var DimensionNames = []string{
	DimensionRecon,
	DimensionAuthz,
	DimensionInjection,
	DimensionUpload,
	DimensionSSRF,
	DimensionRCE,
	DimensionCredentialReuse,
	DimensionDataExport,
	DimensionPayment,
	DimensionPrivesc,
	DimensionLateral,
}

// DimensionChoices is the tool-schema enum: the classified dimensions plus the
// explicit "other" fallback.
var DimensionChoices = append(append([]string{}, DimensionNames...), DimensionOther)

// NormalizeDimension maps a declared value to one of DimensionNames, or "other"
// for empty and unknown values. It intentionally accepts only the listed names;
// no keyword guessing.
func NormalizeDimension(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	for _, known := range DimensionNames {
		if d == known {
			return known
		}
	}
	return DimensionOther
}

// isClassifiedDimension reports whether raw names one of the 11 coverage
// dimensions. "other", empty and unrecognized values are false.
func isClassifiedDimension(raw string) bool {
	for _, known := range DimensionNames {
		if strings.EqualFold(strings.TrimSpace(raw), known) {
			return true
		}
	}
	return false
}

// rawPayloadDimension returns the dimension string a node payload declares,
// without normalization.
func rawPayloadDimension(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p struct {
		Dimension string `json:"dimension"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Dimension
}

// intentDimension reads the declared dimension of an intent node. known is false
// for historical intents that predate the field and for unrecognized values, so
// the matrix can count them as unknown instead of crediting coverage.
func intentDimension(n *db.Node) (dimension string, known bool) {
	raw := rawPayloadDimension(n)
	if !isClassifiedDimension(raw) {
		return DimensionOther, false
	}
	return NormalizeDimension(raw), true
}

// Intent risk labels are planning metadata. They do not replace the task
// authorization profile: a low-risk label cannot authorize an action, and a
// high-risk label does not block one by itself.
const (
	IntentRiskLow     = "low"
	IntentRiskMedium  = "medium"
	IntentRiskHigh    = "high"
	IntentRiskUnknown = "unknown"
)

// IntentRiskChoices is the tool-schema enum.
var IntentRiskChoices = []string{IntentRiskLow, IntentRiskMedium, IntentRiskHigh, IntentRiskUnknown}

// NormalizeIntentRisk canonicalizes a declared risk label. Empty and unknown
// values return "" so historical intents do not display a fabricated level.
func NormalizeIntentRisk(raw string) string {
	risk := strings.ToLower(strings.TrimSpace(raw))
	switch risk {
	case IntentRiskLow, IntentRiskMedium, IntentRiskHigh, IntentRiskUnknown:
		return risk
	default:
		return ""
	}
}

// Tactical labels are declared, multi-valued tags. They are not inferred from a
// target response: private access, a file write or a high-privilege reply alone
// does not prove lateral movement, persistence or privilege escalation.
const (
	TacticalUnknown      = "unknown"
	TacticalPersistence  = "persistence"
	TacticalExfiltration = "exfiltration"
)

// TacticalChoices is the tool-schema enum for intent tactics.
var TacticalChoices = append(append([]string{}, DimensionChoices...),
	TacticalUnknown, TacticalPersistence, TacticalExfiltration)

// NormalizeIntentTactics canonicalizes and deduplicates declared tactics. It
// returns false when any value is outside the vocabulary.
func NormalizeIntentTactics(raw []string) ([]string, bool) {
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, value := range raw {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" {
			continue
		}
		valid := false
		for _, allowed := range TacticalChoices {
			if value == allowed {
				valid = true
				break
			}
		}
		if !valid {
			return nil, false
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
		if len(out) >= 8 {
			break
		}
	}
	return out, true
}

// rawPayloadTactics returns the tactics array a node payload declares.
func rawPayloadTactics(n *db.Node) []string {
	if n == nil {
		return nil
	}
	var p struct {
		Tactics []string `json:"tactics"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Tactics
}

// rawPayloadRisk returns the risk string a node payload declares, without
// normalization.
func rawPayloadRisk(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p struct {
		Risk string `json:"risk"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Risk
}
