package eval

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/internal/whitebox"
)

// WhiteboxCase is one source variant with the sinks a correct analysis must
// report. Dir is relative to the evaluation root.
type WhiteboxCase struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Dir           string   `json:"dir"`
	ExpectedSinks []string `json:"expected_sinks"`
}

// WhiteboxResult reports whether every expected sink appeared in the candidate
// set. Candidates remain inferred/tainted leads, not confirmed findings.
type WhiteboxResult struct {
	ID         string               `json:"id"`
	Name       string               `json:"name"`
	Pass       bool                 `json:"pass"`
	Missing    []string             `json:"missing,omitempty"`
	Candidates []whitebox.Candidate `json:"candidates"`
}

// EvaluateWhiteboxCases runs the static analyzer over fixed source variants.
func EvaluateWhiteboxCases(root string, cases []WhiteboxCase) ([]WhiteboxResult, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("whitebox root is required")
	}
	if len(cases) == 0 {
		return nil, fmt.Errorf("whitebox cases are empty")
	}
	seen := map[string]bool{}
	base := os.DirFS(root)
	results := make([]WhiteboxResult, 0, len(cases))
	for index, testCase := range cases {
		id := strings.TrimSpace(testCase.ID)
		if id == "" || seen[id] {
			return nil, fmt.Errorf("whitebox case %d: missing/duplicate id", index+1)
		}
		seen[id] = true
		if len(testCase.ExpectedSinks) == 0 {
			return nil, fmt.Errorf("whitebox case %q: expected_sinks is empty", id)
		}
		dir := strings.TrimSpace(testCase.Dir)
		if dir == "" {
			dir = "."
		}
		clean := filepath.ToSlash(filepath.Clean(dir))
		if filepath.IsAbs(dir) || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, fmt.Errorf("whitebox case %q: dir must stay inside the root", id)
		}
		source, err := fs.Sub(base, clean)
		if err != nil {
			return nil, fmt.Errorf("whitebox case %q: %w", id, err)
		}
		candidates, err := whitebox.AnalyzeFS(source, whitebox.Options{MaxFiles: 2000, MaxCandidates: 200})
		if err != nil {
			return nil, fmt.Errorf("whitebox case %q: %w", id, err)
		}
		found := make(map[string]bool, len(candidates))
		for _, candidate := range candidates {
			found[strings.ToLower(candidate.Sink)] = true
		}
		missing := make([]string, 0)
		for _, expected := range testCase.ExpectedSinks {
			if !found[strings.ToLower(strings.TrimSpace(expected))] {
				missing = append(missing, expected)
			}
		}
		results = append(results, WhiteboxResult{
			ID: id, Name: strings.TrimSpace(testCase.Name), Pass: len(missing) == 0,
			Missing: missing, Candidates: candidates,
		})
	}
	return results, nil
}
