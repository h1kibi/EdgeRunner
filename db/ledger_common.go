package db

import (
	"fmt"
	"strings"
)

// normalizeLedgerEvidenceRefs trims refs and drops blanks so an empty string
// cannot satisfy an evidence requirement.
func normalizeLedgerEvidenceRefs(refs []string) []string {
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if ref = strings.TrimSpace(ref); ref != "" {
			out = append(out, ref)
		}
	}
	return out
}

// validateCoverageEvidence enforces the ledger's anti-self-report rule at the
// persistence boundary, not only in the agent tool schema.
func validateCoverageEvidence(status string, refs []string, reason string) error {
	switch status {
	case CoverageVerified:
		if len(refs) == 0 {
			return fmt.Errorf("verified coverage requires evidence_refs")
		}
	case CoverageTestedNegative, CoverageRuledOut:
		if len(refs) == 0 && strings.TrimSpace(reason) == "" {
			return fmt.Errorf("%s coverage requires evidence_refs or reason", status)
		}
	case CoverageNeedsHuman:
		if strings.TrimSpace(reason) == "" {
			return fmt.Errorf("needs_human coverage requires reason")
		}
	}
	return nil
}

// validateCapabilityEvidence enforces the held/closed evidence rules at the
// persistence boundary.
func validateCapabilityEvidence(status string, refs []string, reason string) error {
	switch status {
	case CapabilityHeld:
		if len(refs) == 0 {
			return fmt.Errorf("held capability requires evidence_refs")
		}
	case CapabilityClosed:
		if len(refs) == 0 && strings.TrimSpace(reason) == "" {
			return fmt.Errorf("closed capability requires evidence_refs or reason")
		}
	}
	return nil
}
