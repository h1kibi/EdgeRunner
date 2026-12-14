// Package whitebox extracts candidate entry-to-sink call chains from Go source
// so a model can review a variant before attempting dynamic verification. It
// performs structural analysis only: a candidate is not a proven taint flow.
package whitebox

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Candidate is one sink reachable from an HTTP entry through local calls.
type Candidate struct {
	Entry      string   `json:"entry"`
	Sink       string   `json:"sink"`
	File       string   `json:"file"`
	Line       int      `json:"line"`
	Chain      []string `json:"chain"`
	Confidence string   `json:"confidence"`
	Language   string   `json:"language,omitempty"`
	Taint      bool     `json:"taint,omitempty"`
}

// Options bounds the analysis and lets the caller replace the default sinks.
type Options struct {
	MaxFiles      int
	MaxCandidates int
	Sinks         []string
}

// DefaultSinks are the dangerous calls the analyzer follows by default.
var DefaultSinks = []string{
	"exec.Command", "exec.CommandContext",
	"os.ReadFile", "os.WriteFile", "os.Open",
	"db.Query", "db.QueryRow", "db.Exec",
	"http.Get", "http.Post",
	"template.HTML", "unsafe.Pointer",
}

type callSite struct {
	name    string
	sink    string
	file    string
	line    int
	tainted bool
}

type function struct {
	key   string
	name  string
	file  string
	line  int
	entry bool
	calls []callSite
}

// AnalyzeFS walks a Go source tree and returns candidate chains from an entry
// function to a sink call. Unparsable files are skipped; an empty tree yields no
// candidates.
func AnalyzeFS(fsys fs.FS, opts Options) ([]Candidate, error) {
	if fsys == nil {
		return nil, fmt.Errorf("source tree is required")
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = 400
	}
	if opts.MaxCandidates <= 0 {
		opts.MaxCandidates = 100
	}
	sinks := opts.Sinks
	if len(sinks) == 0 {
		sinks = DefaultSinks
	}
	sinkSet := make(map[string]string, len(sinks))
	for _, sink := range sinks {
		sink = strings.TrimSpace(sink)
		if sink != "" {
			sinkSet[strings.ToLower(sink)] = sink
		}
	}

	fset := token.NewFileSet()
	funcs := map[string]*function{}
	var order []string
	files := 0
	if err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == "." {
				return err
			}
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "node_modules", ".git", "testdata":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		if files >= opts.MaxFiles {
			return fs.SkipAll
		}
		files++
		src, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil
		}
		file, err := parser.ParseFile(fset, p, src, 0)
		if err != nil {
			return nil
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			key := functionKey(fn)
			info := &function{
				key: key, name: fn.Name.Name, file: p,
				line: fset.Position(fn.Pos()).Line, entry: isEntry(fn),
			}
			tainted := functionTaint(fn.Body)
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := calleeName(call.Fun)
				if name == "" {
					return true
				}
				display := sinkSet[strings.ToLower(name)]
				info.calls = append(info.calls, callSite{
					name: name, sink: display, file: p, line: fset.Position(call.Pos()).Line,
					tainted: display != "" && callHasTaint(call, tainted),
				})
				return true
			})
			if _, exists := funcs[key]; !exists {
				order = append(order, key)
			}
			funcs[key] = info
		}
		return nil
	}); err != nil {
		return nil, err
	}

	byName := make(map[string][]string, len(funcs))
	for key, fn := range funcs {
		byName[fn.name] = append(byName[fn.name], key)
	}
	callers := map[string][]string{}
	for key, fn := range funcs {
		for _, call := range fn.calls {
			if call.sink != "" {
				continue
			}
			for _, callee := range resolveCallee(call.name, funcs, byName) {
				if callee != key {
					callers[callee] = append(callers[callee], key)
				}
			}
		}
	}
	var entries []string
	for key, fn := range funcs {
		if fn.entry {
			entries = append(entries, key)
		}
	}
	sort.Strings(entries)

	out := make([]Candidate, 0)
	seen := map[string]bool{}
	for _, key := range order {
		fn := funcs[key]
		for _, call := range fn.calls {
			if call.sink == "" {
				continue
			}
			chain := findChain(key, entries, callers)
			if len(chain) == 0 {
				continue
			}
			id := fmt.Sprintf("%s:%d|%s", call.file, call.line, strings.Join(chain, ">"))
			if seen[id] {
				continue
			}
			seen[id] = true
			confidence := "inferred"
			if call.tainted {
				confidence = "tainted"
			}
			out = append(out, Candidate{
				Entry: functionName(chain[0], funcs), Sink: call.sink,
				File: call.file, Line: call.line,
				Chain: functionNames(chain, funcs), Confidence: confidence,
				Language: "go", Taint: call.tainted,
			})
			if len(out) >= opts.MaxCandidates {
				return out, nil
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Entry != out[j].Entry {
			return out[i].Entry < out[j].Entry
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	lexical, err := analyzeLexical(fsys, opts, len(out))
	if err != nil {
		return nil, err
	}
	out = append(out, lexical...)
	if len(out) > opts.MaxCandidates {
		out = out[:opts.MaxCandidates]
	}
	return out, nil
}

func functionKey(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := strings.TrimPrefix(types.ExprString(fn.Recv.List[0].Type), "*")
	if dot := strings.LastIndex(recv, "."); dot >= 0 {
		recv = recv[dot+1:]
	}
	return recv + "." + fn.Name.Name
}

func isEntry(fn *ast.FuncDecl) bool {
	name := strings.ToLower(fn.Name.Name)
	if strings.Contains(name, "handler") || strings.Contains(name, "handle") ||
		strings.EqualFold(name, "ServeHTTP") {
		return true
	}
	if fn.Type.Params == nil {
		return false
	}
	for _, field := range fn.Type.Params.List {
		text := types.ExprString(field.Type)
		if strings.Contains(text, "http.ResponseWriter") || strings.Contains(text, "http.Request") {
			return true
		}
	}
	return false
}

func calleeName(expr ast.Expr) string {
	switch value := expr.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		base := types.ExprString(value.X)
		if base == "" {
			return value.Sel.Name
		}
		return base + "." + value.Sel.Name
	}
	return ""
}

func resolveCallee(name string, funcs map[string]*function, byName map[string][]string) []string {
	if _, ok := funcs[name]; ok {
		return []string{name}
	}
	last := name
	if dot := strings.LastIndex(name, "."); dot >= 0 {
		last = name[dot+1:]
	}
	return byName[last]
}

// findChain walks callers from the sink back to an entry. The returned slice is
// ordered entry → sink.
func findChain(start string, entries []string, callers map[string][]string) []string {
	entrySet := make(map[string]bool, len(entries))
	for _, entry := range entries {
		entrySet[entry] = true
	}
	if entrySet[start] {
		return []string{start}
	}
	type state struct {
		key  string
		path []string // sink → current caller
	}
	queue := []state{{key: start, path: []string{start}}}
	visited := map[string]bool{start: true}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		if len(current.path) > 7 {
			continue
		}
		for _, caller := range callers[current.key] {
			if visited[caller] {
				continue
			}
			path := append(append([]string{}, current.path...), caller)
			if entrySet[caller] {
				for left, right := 0, len(path)-1; left < right; left, right = left+1, right-1 {
					path[left], path[right] = path[right], path[left]
				}
				return path
			}
			visited[caller] = true
			queue = append(queue, state{key: caller, path: path})
		}
	}
	return nil
}

func functionName(key string, funcs map[string]*function) string {
	if fn := funcs[key]; fn != nil {
		return fn.name
	}
	return key
}

func functionNames(keys []string, funcs map[string]*function) []string {
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		out = append(out, functionName(key, funcs))
	}
	return out
}

// functionTaint collects local identifiers assigned from HTTP request sources.
// It is intraprocedural: parameters and cross-function flows stay inferred.
func functionTaint(body *ast.BlockStmt) map[string]bool {
	tainted := map[string]bool{}
	if body == nil {
		return tainted
	}
	for pass := 0; pass < 3; pass++ {
		ast.Inspect(body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.AssignStmt:
				if anyExprTainted(node.Rhs, tainted) {
					for _, lhs := range node.Lhs {
						if id, ok := lhs.(*ast.Ident); ok {
							tainted[id.Name] = true
						}
					}
				}
			case *ast.ValueSpec:
				for index, name := range node.Names {
					if index < len(node.Values) && exprTainted(node.Values[index], tainted) {
						tainted[name.Name] = true
					}
				}
			}
			return true
		})
	}
	return tainted
}

func callHasTaint(call *ast.CallExpr, tainted map[string]bool) bool {
	for _, arg := range call.Args {
		if exprTainted(arg, tainted) {
			return true
		}
	}
	return false
}

func anyExprTainted(exprs []ast.Expr, tainted map[string]bool) bool {
	for _, expr := range exprs {
		if exprTainted(expr, tainted) {
			return true
		}
	}
	return false
}

func exprTainted(expr ast.Expr, tainted map[string]bool) bool {
	if expr == nil {
		return false
	}
	if call, ok := expr.(*ast.CallExpr); ok {
		name := strings.ToLower(calleeName(call.Fun))
		if strings.Contains(name, "formvalue") || strings.Contains(name, "postformvalue") ||
			strings.Contains(name, "query().get") || strings.Contains(name, "header.get") ||
			strings.Contains(name, "form.get") {
			return true
		}
	}
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && tainted[id.Name] {
			found = true
			return false
		}
		return true
	})
	return found
}

// lexicalSinks are line-level dangerous calls for languages where a full call
// graph is not available. They produce candidates only, never taint proof.
var lexicalSinks = map[string][]string{
	".php": {"system(", "exec(", "shell_exec(", "passthru(", "eval(", "unserialize(", "include(", "require("},
	".js":  {"exec(", "execSync(", "eval(", "new Function(", "innerHTML", "dangerouslySetInnerHTML"},
	".ts":  {"exec(", "execSync(", "eval(", "new Function(", "innerHTML", "dangerouslySetInnerHTML"},
	".tsx": {"exec(", "execSync(", "eval(", "new Function(", "innerHTML", "dangerouslySetInnerHTML"},
	".py":  {"os.system(", "subprocess.run(", "subprocess.Popen(", "eval(", "exec(", "pickle.loads(", "yaml.load("},
}

var lexicalEntryPatterns = map[string]*regexp.Regexp{
	".php": regexp.MustCompile(`(?i)^\s*(?:(?:public|private|protected|static|final)\s+)*function\s+([A-Za-z_][A-Za-z0-9_]*)`),
	".js":  regexp.MustCompile(`^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)`),
	".ts":  regexp.MustCompile(`^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)`),
	".tsx": regexp.MustCompile(`^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)`),
	".py":  regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)`),
}

// analyzeLexical scans non-Go files for sink calls and the nearest preceding
// function/route declaration. It is deliberately lexical and labels every hit
// as inferred.
func analyzeLexical(fsys fs.FS, opts Options, existing int) ([]Candidate, error) {
	if existing >= opts.MaxCandidates {
		return nil, nil
	}
	out := make([]Candidate, 0)
	files := 0
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == "." {
				return err
			}
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "node_modules", ".git", "testdata":
				return fs.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(path.Ext(p))
		patterns := lexicalSinks[ext]
		if len(patterns) == 0 {
			return nil
		}
		if files >= opts.MaxFiles {
			return fs.SkipAll
		}
		files++
		info, err := fs.Stat(fsys, p)
		if err != nil || info.Size() > 512<<10 {
			return nil
		}
		raw, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil
		}
		entry := ""
		entryLine := 0
		lines := strings.Split(string(raw), "\n")
		for index, line := range lines {
			lineNumber := index + 1
			if re := lexicalEntryPatterns[ext]; re != nil {
				if match := re.FindStringSubmatch(line); len(match) == 2 {
					entry, entryLine = match[1], lineNumber
					if strings.Contains(line, "function") || strings.Contains(line, "def ") {
						continue
					}
				}
			}
			for _, pattern := range patterns {
				if !strings.Contains(line, pattern) {
					continue
				}
				if entryLine > 0 && lineNumber-entryLine > 120 {
					continue
				}
				label := pattern
				chainEntry := entry
				if chainEntry == "" {
					chainEntry = path.Base(p) + " (top-level)"
				}
				out = append(out, Candidate{
					Entry: chainEntry, Sink: label, File: p, Line: lineNumber,
					Chain: []string{chainEntry, label}, Confidence: "inferred", Language: languageFor(ext),
				})
				if existing+len(out) >= opts.MaxCandidates {
					return fs.SkipAll
				}
				break
			}
		}
		return nil
	})
	return out, err
}

func languageFor(ext string) string {
	switch ext {
	case ".php":
		return "php"
	case ".js":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".py":
		return "python"
	}
	return strings.TrimPrefix(ext, ".")
}
