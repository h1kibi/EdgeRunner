package eval

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEvaluateWhiteboxCases(t *testing.T) {
	root := t.TempDir()
	source := `package sample

import (
	"net/http"
	"os/exec"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	_ = exec.Command("sh", "-c", q)
}
`
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	results, err := EvaluateWhiteboxCases(root, []WhiteboxCase{
		{ID: "wb-1", Name: "command execution", Dir: ".", ExpectedSinks: []string{"exec.Command"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0].Pass || len(results[0].Candidates) != 1 {
		t.Fatalf("results = %+v", results)
	}
	if !results[0].Candidates[0].Taint || results[0].Candidates[0].Confidence != "tainted" {
		t.Fatalf("candidate = %+v", results[0].Candidates[0])
	}

	failed, err := EvaluateWhiteboxCases(root, []WhiteboxCase{
		{ID: "wb-2", Name: "missing sink", Dir: ".", ExpectedSinks: []string{"db.Query"}},
	})
	if err != nil || failed[0].Pass || len(failed[0].Missing) != 1 {
		t.Fatalf("failed case = %+v err=%v", failed, err)
	}
	if _, err := EvaluateWhiteboxCases(root, []WhiteboxCase{
		{ID: "wb-3", Dir: "../outside", ExpectedSinks: []string{"exec.Command"}},
	}); err == nil {
		t.Fatal("path traversal case accepted")
	}
}
