package db

import (
	"fmt"
	"strings"
)

// ToolErrorKind is the single vocabulary for activity.metadata.error_kind. The
// tool-result classifier, the database driver classifier and the credential
// matrix all name a failure with one of these values, so the health panel and
// internal/eval count the same category regardless of which layer observed it.
// wp4 separates target denial, missing permission, temporary unreachability,
// parameter mistakes, platform refusals and tool defects; a value outside this
// set is historical and is counted as ToolErrorUnknown.
const (
	ToolErrorAuthRejected      = "auth_rejected"
	ToolErrorPermissionDenied  = "permission_denied"
	ToolErrorTargetDenied      = "target_denied"
	ToolErrorNotFound          = "not_found"
	ToolErrorTransport         = "transport"
	ToolErrorTimeout           = "timeout"
	ToolErrorParameter         = "parameter"
	ToolErrorMethodUnsupported = "method_unsupported"
	ToolErrorDefect            = "tool_defect"
	ToolErrorPolicyDenied      = "policy_denied"
	ToolErrorUnknown           = "unknown"
)

// NormalizeToolErrorKind maps a computed or stored kind onto the vocabulary.
// It accepts the per-layer names that predate the unified set: the database
// driver's auth_fail/net_err/protocol/query_err, the tool-result classifier's
// network, and the credential matrix's auth_method_unsupported. Database
// protocol/TLS negotiation failures stay target_denied: the target did not
// complete the exchange, and the authentication matrix has always recorded that
// class as a target-side denial rather than an EdgeRunner defect. A query_err carries
// no more specific information than "the database operation failed", so it is a
// tool defect.
func NormalizeToolErrorKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case ToolErrorAuthRejected, "auth_fail":
		return ToolErrorAuthRejected
	case ToolErrorPermissionDenied:
		return ToolErrorPermissionDenied
	case ToolErrorTargetDenied, "protocol":
		return ToolErrorTargetDenied
	case ToolErrorNotFound:
		return ToolErrorNotFound
	case ToolErrorTransport, "network", "net_err":
		return ToolErrorTransport
	case ToolErrorTimeout:
		return ToolErrorTimeout
	case ToolErrorParameter:
		return ToolErrorParameter
	case ToolErrorMethodUnsupported, "auth_method_unsupported":
		return ToolErrorMethodUnsupported
	case ToolErrorDefect, "query_err":
		return ToolErrorDefect
	case ToolErrorPolicyDenied:
		return ToolErrorPolicyDenied
	default:
		return ToolErrorUnknown
	}
}

// isToolErrorKind reports whether kind is already inside the vocabulary. Legacy
// detection asks this instead of "normalizes to unknown" so an explicitly stored
// unknown is not reported as a legacy value.
func isToolErrorKind(kind string) bool {
	switch kind {
	case ToolErrorAuthRejected, ToolErrorPermissionDenied, ToolErrorTargetDenied,
		ToolErrorNotFound, ToolErrorTransport, ToolErrorTimeout, ToolErrorParameter,
		ToolErrorMethodUnsupported, ToolErrorDefect, ToolErrorPolicyDenied,
		ToolErrorUnknown:
		return true
	}
	return false
}

// ToolErrorKindSummary is the health panel's failure breakdown. Counts is
// tool → unified kind → count. LegacyKinds keeps tool → stored kind → count for
// values that are not in the vocabulary, so an old row stays visible instead of
// being silently relabeled; those rows also contribute to Counts[unknown].
type ToolErrorKindSummary struct {
	Counts      map[string]map[string]int `json:"counts"`
	LegacyKinds map[string]map[string]int `json:"legacy_kinds"`
}

// EmptyToolErrorKindSummary returns a summary with initialized maps for callers
// that render the panel while the query is unavailable.
func EmptyToolErrorKindSummary() ToolErrorKindSummary {
	return ToolErrorKindSummary{
		Counts:      map[string]map[string]int{},
		LegacyKinds: map[string]map[string]int{},
	}
}

// ToolErrorKindCounts groups failed tool results by tool and unified error kind.
// Rows written before the metadata existed, or without a kind, fall into
// "unknown"; a row whose kind is outside the vocabulary is counted as unknown
// and listed in LegacyKinds under its stored value. The query is bounded to the
// last seven days so a historical tool defect does not dominate the current
// health panel forever.
func (d *DB) ToolErrorKindCounts() (ToolErrorKindSummary, error) {
	out := EmptyToolErrorKindSummary()
	if d == nil {
		return out, fmt.Errorf("database unavailable")
	}
	rows, err := d.Query(`SELECT COALESCE(tool,''), COALESCE(metadata->>'error_kind',''), COUNT(*)
FROM activity
WHERE kind='tool_result' AND is_error AND created_at > now() - interval '7 days'
GROUP BY 1, 2
ORDER BY 3 DESC
LIMIT 500`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var tool, stored string
		var count int
		if err := rows.Scan(&tool, &stored, &count); err != nil {
			return out, err
		}
		kind := NormalizeToolErrorKind(stored)
		if out.Counts[tool] == nil {
			out.Counts[tool] = map[string]int{}
		}
		out.Counts[tool][kind] += count
		if stored != "" && !isToolErrorKind(stored) {
			if out.LegacyKinds[tool] == nil {
				out.LegacyKinds[tool] = map[string]int{}
			}
			out.LegacyKinds[tool][stored] += count
		}
	}
	return out, rows.Err()
}
