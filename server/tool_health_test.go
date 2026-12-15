package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestToolHealthReportsCatalogAndRuntimeCounts(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopAllServerTasks(s, m)

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/tools/health", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		RuntimeTools    int                  `json:"runtime_tools"`
		CatalogTools    int                  `json:"catalog_tools"`
		MissingRuntime  []string             `json:"missing_runtime"`
		UnseededRuntime []string             `json:"unseeded_runtime"`
		ExternalTools   []externalToolHealth `json:"external_tools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.RuntimeTools == 0 || out.CatalogTools == 0 {
		t.Fatalf("empty tool inventory: %+v", out)
	}
	for _, key := range out.MissingRuntime {
		if key == "report_finding" {
			t.Fatalf("report_finding reported missing from runtime: %+v", out.MissingRuntime)
		}
	}
	if len(out.ExternalTools) != len(externalToolCatalog) {
		t.Fatalf("external_tools=%d catalog=%d", len(out.ExternalTools), len(externalToolCatalog))
	}
	seen := map[string]bool{}
	for _, tool := range out.ExternalTools {
		seen[tool.Name] = true
		if tool.Category == "" || tool.Phase == "" {
			t.Fatalf("external tool missing category/phase: %+v", tool)
		}
		if tool.Present && tool.Path == "" {
			t.Fatalf("present tool missing path: %+v", tool)
		}
		if !tool.Present && tool.Note == "" {
			t.Fatalf("missing tool missing note: %+v", tool)
		}
	}
	for _, name := range []string{
		"nmap", "naabu", "masscan", "httpx", "katana", "ffuf", "nuclei",
		"wafw00f", "sqlmap", "commix", "dalfox", "playwright", "nxc",
		"impacket", "bloodhound-python", "certipy", "chisel", "ligolo-ng",
		"hashcat", "john",
		"go", "node", "npm", "psql", "git", "bash", "curl", "jq", "openssl",
		"unzip", "tar", "sha256sum", "python3", "ssh", "rg", "netcat",
		"neoreg.py", "semgrep", "codeql", "joern", "pandoc", "interactsh-client",
	} {
		if !seen[name] {
			t.Fatalf("external_tools missing %q", name)
		}
	}
}

func TestExternalToolCatalogEntriesAreComplete(t *testing.T) {
	seen := make(map[string]bool, len(externalToolCatalog))
	for _, spec := range externalToolCatalog {
		if spec.Name == "" || spec.Category == "" || spec.Phase == "" || len(spec.Commands) == 0 {
			t.Fatalf("incomplete catalog spec: %+v", spec)
		}
		if seen[spec.Name] {
			t.Fatalf("duplicate catalog name %q", spec.Name)
		}
		seen[spec.Name] = true
		if strings.TrimSpace(spec.MissingNote) == "" {
			t.Fatalf("catalog %q has no missing note", spec.Name)
		}
	}
}

func TestCollectExternalToolsMarksPresentAndMissing(t *testing.T) {
	present := map[string]string{
		"nmap":                 "/usr/bin/nmap",
		"netexec":              "/usr/local/bin/netexec",
		"impacket-secretsdump": "/opt/venv/bin/impacket-secretsdump",
		"go":                   "/usr/local/go/bin/go",
		"node":                 "/usr/bin/node",
		"python":               "/usr/bin/python",
		"ssh":                  "/usr/bin/ssh",
		"socat":                "/usr/bin/socat",
		"semgrep":              "/usr/local/bin/semgrep",
	}
	lookup := func(command string) (string, error) {
		if path, ok := present[command]; ok {
			return path, nil
		}
		return "", errors.New("not found")
	}
	version := func(path, arg string) string {
		switch {
		case path == "/usr/bin/nmap" && arg == "--version":
			return "Nmap version 7.95"
		case path == "/usr/local/go/bin/go" && arg == "version":
			return "go version go1.26.3 linux/amd64"
		case path == "/usr/bin/node" && arg == "--version":
			return "v22.11.0"
		case path == "/usr/bin/python" && arg == "--version":
			return "Python 3.12.1"
		case path == "/usr/bin/ssh" && arg == "-V":
			return "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
		case path == "/usr/local/bin/semgrep" && arg == "--version":
			return "1.95.0"
		}
		return ""
	}
	got := collectExternalTools(lookup, version)
	if len(got) != len(externalToolCatalog) {
		t.Fatalf("len=%d want=%d", len(got), len(externalToolCatalog))
	}
	byName := make(map[string]externalToolHealth, len(got))
	for _, tool := range got {
		byName[tool.Name] = tool
	}
	nmap := byName["nmap"]
	if !nmap.Present || nmap.Path != "/usr/bin/nmap" || nmap.Version != "Nmap version 7.95" {
		t.Fatalf("nmap=%+v", nmap)
	}
	if nmap.Category != "network" || nmap.Phase != "first" || !nmap.Required {
		t.Fatalf("nmap metadata=%+v", nmap)
	}
	goTool := byName["go"]
	if !goTool.Present || goTool.Path != "/usr/local/go/bin/go" || !strings.Contains(goTool.Version, "go1.26.3") {
		t.Fatalf("go=%+v", goTool)
	}
	if goTool.Category != "base" || goTool.Phase != "first" || !goTool.Required {
		t.Fatalf("go metadata=%+v", goTool)
	}
	node := byName["node"]
	if !node.Present || node.Version != "v22.11.0" {
		t.Fatalf("node=%+v", node)
	}
	python3 := byName["python3"]
	if !python3.Present || python3.Path != "/usr/bin/python" || python3.Version != "Python 3.12.1" {
		t.Fatalf("python3 alias probe=%+v", python3)
	}
	ssh := byName["ssh"]
	if !ssh.Present || ssh.Version != "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" {
		t.Fatalf("ssh stderr version probe=%+v", ssh)
	}
	netcat := byName["netcat"]
	if !netcat.Present || netcat.Path != "/usr/bin/socat" || netcat.Required {
		t.Fatalf("netcat alias probe=%+v", netcat)
	}
	semgrep := byName["semgrep"]
	if !semgrep.Present || semgrep.Version != "1.95.0" || semgrep.Category != "whitebox" || semgrep.Required {
		t.Fatalf("semgrep=%+v", semgrep)
	}
	nxc := byName["nxc"]
	if !nxc.Present || nxc.Path != "/usr/local/bin/netexec" || nxc.Version != "" {
		t.Fatalf("nxc alias probe=%+v", nxc)
	}
	impacket := byName["impacket"]
	if !impacket.Present || impacket.Path != "/opt/venv/bin/impacket-secretsdump" {
		t.Fatalf("impacket=%+v", impacket)
	}
	httpx := byName["httpx"]
	if httpx.Present || httpx.Path != "" || httpx.Note == "" {
		t.Fatalf("httpx=%+v", httpx)
	}
	playwright := byName["playwright"]
	if playwright.Present || playwright.Note == "" {
		t.Fatalf("playwright=%+v", playwright)
	}
	ligolo := byName["ligolo-ng"]
	if ligolo.Present || ligolo.Note == "" {
		t.Fatalf("ligolo-ng=%+v", ligolo)
	}
	codeql := byName["codeql"]
	if codeql.Present || codeql.Category != "whitebox" || codeql.Required || !strings.Contains(codeql.Note, "白盒") {
		t.Fatalf("codeql=%+v", codeql)
	}
	neoreg := byName["neoreg.py"]
	if neoreg.Present || neoreg.Required || !strings.Contains(neoreg.Note, "Web 隧道") {
		t.Fatalf("neoreg.py=%+v", neoreg)
	}
	pandoc := byName["pandoc"]
	if pandoc.Present || pandoc.Required || !strings.Contains(pandoc.Note, "可选") {
		t.Fatalf("pandoc=%+v", pandoc)
	}

	// python3 is preferred when both python3 and python exist.
	preferLookup := func(command string) (string, error) {
		if command == "python3" {
			return "/usr/bin/python3", nil
		}
		if command == "python" {
			return "/usr/bin/python", nil
		}
		return "", errors.New("not found")
	}
	preferred := collectExternalTools(preferLookup, nil)
	for _, tool := range preferred {
		if tool.Name == "python3" && tool.Path != "/usr/bin/python3" {
			t.Fatalf("python3 preference=%+v", tool)
		}
	}
}

func TestHostToolHealthSummaryDistinguishesRequiredAndOptionalMissing(t *testing.T) {
	fixedNow := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	current := fixedNow
	calls := 0
	present := map[string]string{
		"go":      "/usr/bin/go",
		"curl":    "/usr/bin/curl",
		"python":  "/usr/bin/python",
		"ssh":     "/usr/bin/ssh",
		"nmap":    "/usr/bin/nmap",
		"semgrep": "/usr/local/bin/semgrep",
	}
	lookup := func(command string) (string, error) {
		if path, ok := present[command]; ok {
			return path, nil
		}
		return "", errors.New("not found")
	}
	cache := newHostToolHealthCache(func() []externalToolHealth {
		calls++
		return collectExternalTools(lookup, func(string, string) string { return "" })
	}, func() time.Time { return current })

	summary := cache.summary()
	if got := summary["checked_at"]; got != "2026-12-15T10:00:00Z" {
		t.Fatalf("checked_at=%v", got)
	}
	if summary["catalog_total"] != len(externalToolCatalog) {
		t.Fatalf("catalog_total=%v want=%d", summary["catalog_total"], len(externalToolCatalog))
	}
	if summary["present_total"] != 6 || summary["present_required"] != 5 {
		t.Fatalf("counts present_total=%v present_required=%v", summary["present_total"], summary["present_required"])
	}
	requiredMissing, ok := summary["required_missing"].([]string)
	if !ok || !containsString(requiredMissing, "node") || !containsString(requiredMissing, "psql") {
		t.Fatalf("required_missing=%#v", summary["required_missing"])
	}
	if containsString(requiredMissing, "curl") || containsString(requiredMissing, "python3") {
		t.Fatalf("present required tool reported missing: %#v", requiredMissing)
	}
	optionalMissing, ok := summary["optional_missing"].([]string)
	if !ok || !containsString(optionalMissing, "codeql") || !containsString(optionalMissing, "pandoc") || !containsString(optionalMissing, "rg") {
		t.Fatalf("optional_missing=%#v", summary["optional_missing"])
	}
	if containsString(optionalMissing, "semgrep") {
		t.Fatalf("present optional tool reported missing: %#v", optionalMissing)
	}
	if requiredMissing[0] > requiredMissing[len(requiredMissing)-1] || optionalMissing[0] > optionalMissing[len(optionalMissing)-1] {
		t.Fatalf("missing lists not sorted: %#v %#v", requiredMissing, optionalMissing)
	}
	note, _ := summary["note"].(string)
	if !strings.Contains(note, "不安装") || !strings.Contains(note, "不改变工具绑定或授权") {
		t.Fatalf("note=%q", note)
	}

	// Second read within the TTL serves the cache without re-probing.
	_ = cache.summary()
	if calls != 1 {
		t.Fatalf("collect calls within ttl=%d want 1", calls)
	}
	current = fixedNow.Add(hostToolHealthSummaryTTL + time.Second)
	refreshed := cache.summary()
	if calls != 2 {
		t.Fatalf("collect calls after ttl=%d want 2", calls)
	}
	if got := refreshed["checked_at"]; got != "2026-12-15T10:01:01Z" {
		t.Fatalf("refreshed checked_at=%v", got)
	}

	// A separate injected cache never shares state with this one.
	isolated := newHostToolHealthCache(func() []externalToolHealth {
		return []externalToolHealth{{Name: "go", Required: true, Present: true}}
	}, func() time.Time { return fixedNow })
	other := isolated.summary()
	if other["catalog_total"] != 1 || other["present_required"] != 1 || len(other["required_missing"].([]string)) != 0 {
		t.Fatalf("isolated summary=%#v", other)
	}
	if refreshed["catalog_total"] != len(externalToolCatalog) {
		t.Fatalf("shared summary mutated: %#v", refreshed)
	}
}

func TestProbeToolVersionReadsStderr(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("test binary path unavailable: %v", err)
	}
	t.Setenv("ARTEX_TOOL_VERSION_HELPER", "1")
	got := probeToolVersion(exe, "-test.run=^TestProbeToolVersionStderrHelper$")
	if !strings.Contains(got, "OpenSSH_9.6p1") {
		t.Fatalf("probeToolVersion stderr=%q", got)
	}
}

func TestProbeToolVersionStderrHelper(t *testing.T) {
	if os.Getenv("ARTEX_TOOL_VERSION_HELPER") != "1" {
		return
	}
	fmt.Fprintln(os.Stderr, "OpenSSH_9.6p1")
	os.Exit(0)
}
