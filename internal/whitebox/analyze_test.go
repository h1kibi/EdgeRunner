package whitebox

import (
	"testing"
	"testing/fstest"
)

func TestAnalyzeFindsReachableSinkChain(t *testing.T) {
	src := `package sample

import (
	"net/http"
	"os/exec"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	run(r.URL.Query().Get("cmd"))
}

func run(cmd string) {
	_ = exec.Command("sh", "-c", cmd).Run()
}

func unused() {
	_, _ = os.ReadFile("/etc/passwd")
}
`
	fsys := fstest.MapFS{"main.go": &fstest.MapFile{Data: []byte(src)}}
	candidates, err := AnalyzeFS(fsys, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 {
		t.Fatalf("candidates = %+v", candidates)
	}
	candidate := candidates[0]
	if candidate.Entry != "Handler" || candidate.Sink != "exec.Command" ||
		candidate.Confidence != "inferred" ||
		len(candidate.Chain) != 2 || candidate.Chain[0] != "Handler" || candidate.Chain[1] != "run" {
		t.Fatalf("candidate = %+v", candidate)
	}
}

func TestAnalyzeCrossLanguageCandidates(t *testing.T) {
	files := fstest.MapFS{
		"app.php": &fstest.MapFile{Data: []byte(`<?php
function handle() {
    system($_GET['cmd']);
}
`)},
		"server.js": &fstest.MapFile{Data: []byte(`function handler(req, res) {
  exec(req.query.cmd);
}
`)},
		"worker.py": &fstest.MapFile{Data: []byte(`import os

def handler(request):
    os.system(request.GET["cmd"])
`)},
	}
	candidates, err := AnalyzeFS(files, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 3 {
		t.Fatalf("candidates = %+v", candidates)
	}
	languages := map[string]bool{}
	for _, candidate := range candidates {
		languages[candidate.Language] = true
		if candidate.Confidence != "inferred" || len(candidate.Chain) != 2 {
			t.Fatalf("candidate = %+v", candidate)
		}
	}
	for _, language := range []string{"php", "javascript", "python"} {
		if !languages[language] {
			t.Fatalf("missing %s candidate: %+v", language, candidates)
		}
	}
}

func TestAnalyzeMarksIntraproceduralTaint(t *testing.T) {
	src := `package sample

import (
	"net/http"
	"os/exec"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	_ = exec.Command("sh", "-c", q)
}
`
	candidates, err := AnalyzeFS(fstest.MapFS{"main.go": &fstest.MapFile{Data: []byte(src)}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || !candidates[0].Taint || candidates[0].Confidence != "tainted" {
		t.Fatalf("candidates = %+v", candidates)
	}
}

func TestAnalyzeSkipsTestsAndUnreachableMethods(t *testing.T) {
	files := fstest.MapFS{
		"handler.go": &fstest.MapFile{Data: []byte(`package sample

import (
	"net/http"
	"os/exec"
)

type Server struct{}

func (s *Server) Handle(w http.ResponseWriter, r *http.Request) {
	s.run(r.URL.Query().Get("cmd"))
}

func (s *Server) run(cmd string) {
	_ = exec.Command("sh", "-c", cmd)
}

func unreachable() {
	_ = exec.Command("id")
}
`)},
		"handler_test.go": &fstest.MapFile{Data: []byte(`package sample

import "os/exec"

func TestHarness() {
	_ = exec.Command("echo")
}
`)},
	}
	candidates, err := AnalyzeFS(files, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 {
		t.Fatalf("candidates = %+v", candidates)
	}
	if candidates[0].Entry != "Handle" || candidates[0].Chain[0] != "Handle" ||
		candidates[0].Chain[len(candidates[0].Chain)-1] != "run" {
		t.Fatalf("method candidate = %+v", candidates[0])
	}
}
