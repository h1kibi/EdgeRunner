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
