package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	maxDiffEntries          = 200
	maxDiffPreviewRunes     = 300
	maxDiffJSONDepth        = 128
	diffArtifactThreshold   = 64 << 10
	maxDiffBodyBytes        = maxHTTPResponseSize
	unorderedNoiseArrayPath = "[]"
)

// diffSourceSpec is one side of response_diff. source decides the loader:
// http(s):// URL, traffic:<id>, file:<path>, artifact:<path>, or a task-relative
// path. encoding applies to files only (text or base64).
type diffSourceSpec struct {
	Source      string          `json:"source"`
	Method      string          `json:"method"`
	Headers     json.RawMessage `json:"headers"`
	Body        string          `json:"body"`
	Session     string          `json:"session"`
	HTTPVersion string          `json:"http_version"`
	TimeoutSec  int             `json:"timeout_sec"`
	Encoding    string          `json:"encoding"`
}

type diffResponse struct {
	Source    string
	Status    int
	Headers   http.Header
	Body      []byte
	BodyLen   int64
	Truncated bool
	Note      string
}

type statusDiffOutput struct {
	A       int  `json:"a,omitempty"`
	B       int  `json:"b,omitempty"`
	Changed bool `json:"changed"`
}

type headerDiffOutput struct {
	Name string `json:"name"`
	A    string `json:"a,omitempty"`
	B    string `json:"b,omitempty"`
}

type lengthDiffOutput struct {
	A          int64 `json:"a"`
	B          int64 `json:"b"`
	Changed    bool  `json:"changed"`
	TruncatedA bool  `json:"truncated_a,omitempty"`
	TruncatedB bool  `json:"truncated_b,omitempty"`
}

type valueDiffOutput struct {
	Path       string `json:"path"`
	Kind       string `json:"kind"`
	A          any    `json:"a,omitempty"`
	B          any    `json:"b,omitempty"`
	Credential bool   `json:"credential,omitempty"`
	Note       string `json:"note,omitempty"`
}

type responseDiffOutput struct {
	StatusDiff           *statusDiffOutput  `json:"status_diff"`
	HeaderDiffs          []headerDiffOutput `json:"header_diffs"`
	LengthDiff           lengthDiffOutput   `json:"length_diff"`
	KeysOnlyInA          []string           `json:"keys_only_in_a"`
	KeysOnlyInB          []string           `json:"keys_only_in_b"`
	ValueDiffs           []valueDiffOutput  `json:"value_diffs"`
	NoiseKeys            []string           `json:"noise_keys"`
	EnumerationCandidate bool               `json:"enumeration_candidate"`
	ArtifactRef          string             `json:"artifact_ref,omitempty"`
	Note                 string             `json:"note"`
}

func (t *ToolSet) responseDiff() actool.CoreTool {
	return readTool("response_diff",
		"对比两个响应的结构差异：状态码、关键响应头和正文。来源可为任务目录内文件、http(s) URL 或 traffic:<id>。JSON 对象按键递归比较，数组默认保序；unordered_arrays=true 时按规范化元素集合比较。时间戳、UUID、长十六进制、长 base64 和明显随机串只在双方对应位置都符合规则时忽略。凭据字段只报告存在差异，不输出秘密。差异最多 200 条，超长正文写入任务产物并返回 artifact_ref。enumeration_candidate 只是测试线索，不是漏洞结论。",
		obj(map[string]any{
			"a":                diffSourceSchema("A 侧响应"),
			"b":                diffSourceSchema("B 侧响应"),
			"unordered_arrays": map[string]any{"type": "boolean", "default": false, "description": "JSON 数组按规范化元素集合比较；默认保序"},
		}, "a", "b"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				A               diffSourceSpec `json:"a"`
				B               diffSourceSpec `json:"b"`
				UnorderedArrays bool           `json:"unordered_arrays"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("response_diff 参数不是合法 JSON：" + err.Error()), nil
			}
			if strings.TrimSpace(a.A.Source) == "" || strings.TrimSpace(a.B.Source) == "" {
				return actool.Errorf("a.source 与 b.source 都必填（URL、traffic:<id> 或任务目录内相对路径）"), nil
			}
			ra, err := t.loadDiffResponse(ctx, a.A)
			if err != nil {
				return actool.Errorf("读取 A 侧响应失败：" + err.Error()), nil
			}
			rb, err := t.loadDiffResponse(ctx, a.B)
			if err != nil {
				return actool.Errorf("读取 B 侧响应失败：" + err.Error()), nil
			}
			out := compareDiffResponses(ra, rb, a.UnorderedArrays)
			ref, werr := t.writeDiffArtifact(ra, rb, out)
			if werr != nil {
				out.Note = appendNote(out.Note, "写入产物失败："+werr.Error())
			} else if ref != "" {
				out.ArtifactRef = ref
			}
			return jsonResult(out)
		})
}

func diffSourceSchema(label string) map[string]any {
	return obj(map[string]any{
		"source":       str(label + "来源：http(s):// URL、traffic:<id>，或任务目录内相对路径（可带 file:/artifact: 前缀）"),
		"method":       map[string]any{"type": "string", "enum": []string{"GET", "HEAD"}, "default": "GET", "description": "URL 来源的 HTTP 方法，只允许 GET 或 HEAD"},
		"headers":      map[string]any{"type": "object", "description": "URL 来源的请求头"},
		"body":         str("URL 来源的请求体"),
		"session":      str("URL 来源的 Cookie 会话名，默认 default；none 表示不持久化"),
		"http_version": map[string]any{"type": "string", "enum": []string{"auto", "1.1", "2"}, "description": "URL 来源的 HTTP 协议版本"},
		"timeout_sec":  intp("URL 来源的请求超时秒数，默认 15，范围 1-60"),
		"encoding":     map[string]any{"type": "string", "enum": []string{"text", "base64"}, "description": "文件来源的编码，默认 text"},
	}, "source")
}

func (t *ToolSet) loadDiffResponse(ctx context.Context, spec diffSourceSpec) (*diffResponse, error) {
	src := strings.TrimSpace(spec.Source)
	lower := strings.ToLower(src)
	switch {
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		return t.fetchDiffURL(ctx, spec)
	case strings.HasPrefix(lower, "traffic:"):
		return t.loadDiffTraffic(ctx, strings.TrimSpace(src[len("traffic:"):]))
	default:
		rel := src
		for _, prefix := range []string{"artifact:", "file:"} {
			if strings.HasPrefix(strings.ToLower(rel), prefix) {
				rel = strings.TrimSpace(rel[len(prefix):])
				break
			}
		}
		return t.loadDiffFile(rel, spec.Encoding)
	}
}

func (t *ToolSet) fetchDiffURL(ctx context.Context, spec diffSourceSpec) (*diffResponse, error) {
	u, err := parseHTTPURL(spec.Source)
	if err != nil {
		return nil, err
	}
	method, err := httpMethod(spec.Method)
	if err != nil {
		return nil, err
	}
	if method != http.MethodGet && method != http.MethodHead {
		return nil, fmt.Errorf("response_diff 的 URL 来源只允许 GET 或 HEAD；可能改变目标状态的请求请先用 http_request 执行并比较产物或流量")
	}
	headerMap, err := parseObjectOrStringJSON(spec.Headers, "headers")
	if err != nil {
		return nil, err
	}
	timeout := spec.TimeoutSec
	if timeout <= 0 {
		timeout = 15
	}
	if timeout < 1 {
		timeout = 1
	}
	if timeout > 60 {
		timeout = 60
	}
	httpVersion, err := normalizeHTTPVersion(spec.HTTPVersion)
	if err != nil {
		return nil, err
	}
	// The URL side must use the same outbound gate as every socket tool. The
	// recording proxy applies it again; the explicit check covers host-level
	// tool sets where no proxy is configured.
	if t.guardRef() != nil {
		port := 0
		if rawPort := u.Port(); rawPort != "" {
			port, _ = strconv.Atoi(rawPort)
		}
		if port == 0 {
			if strings.EqualFold(u.Scheme, "https") {
				port = 443
			} else {
				port = 80
			}
		}
		if err := t.checkEgress(ctx, "", u.Hostname(), port, u.String()); err != nil {
			return nil, err
		}
	}
	in := httpRequestInput{
		URL: u.String(), Method: method, Body: spec.Body,
		Session: spec.Session, HTTPVersion: spec.HTTPVersion, TimeoutSec: timeout,
	}
	ex, err := executeHTTPExchange(ctx, t.resolvedHTTPConfig(ctx), in, u, method, headerMap, []byte(spec.Body), "", httpVersion, timeout)
	if err != nil {
		return nil, err
	}
	length := int64(len(ex.Body))
	truncated := length >= maxHTTPResponseSize
	resp := &diffResponse{
		Source: spec.Source, Status: ex.StatusCode, Headers: ex.Headers,
		Body: ex.Body, BodyLen: length, Truncated: truncated,
	}
	if truncated {
		resp.Note = "响应正文达到 2 MiB 上限，仅比较已读取部分"
	}
	return resp, nil
}

func (t *ToolSet) loadDiffTraffic(ctx context.Context, id string) (*diffResponse, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("traffic 来源缺少流量 id")
	}
	if t.trafficEv == nil {
		return nil, fmt.Errorf("当前运行没有流量读取能力")
	}
	if t.taskID <= 0 {
		return nil, fmt.Errorf("流量读取需要任务上下文")
	}
	owner, err := t.trafficEv.ExchangeTaskID(id)
	if err != nil {
		return nil, fmt.Errorf("流量 %s 不存在或无法读取：%w", id, err)
	}
	if owner > 0 && owner != t.taskID {
		return nil, fmt.Errorf("流量 %s 属于其他任务，当前任务无权读取", id)
	}
	var resp *diffResponse
	err = t.trafficEv.ReadEvidence(ctx, []string{id}, func(e traffic.EvidenceExchange) error {
		body, readErr := io.ReadAll(io.LimitReader(e.Response, maxDiffBodyBytes))
		if readErr != nil {
			return readErr
		}
		status, headers := parseEvidenceResponseHead(e.RespHead, e.Status)
		resp = &diffResponse{
			Source: "traffic:" + id, Status: status, Headers: headers,
			Body: body, BodyLen: e.RespLen, Truncated: e.RespLen > int64(len(body)),
		}
		if resp.Truncated {
			resp.Note = "流量正文超过 2 MiB，仅比较已读取部分"
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("流量 %s 没有响应内容", id)
	}
	return resp, nil
}

func parseEvidenceResponseHead(raw string, fallbackStatus int) (int, http.Header) {
	headers := make(http.Header)
	status := fallbackStatus
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) > 0 {
		if fields := strings.Fields(lines[0]); len(fields) >= 2 && strings.HasPrefix(strings.ToUpper(fields[0]), "HTTP/") {
			if parsed, err := strconv.Atoi(fields[1]); err == nil {
				status = parsed
			}
			lines = lines[1:]
		}
	}
	for _, line := range lines {
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			continue
		}
		headers.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	return status, headers
}

func (t *ToolSet) loadDiffFile(rawPath, encoding string) (*diffResponse, error) {
	clean, err := db.ValidateArtifactPath(rawPath)
	if err != nil {
		return nil, err
	}
	if len(t.artifactRoots) == 0 {
		return nil, fmt.Errorf("当前运行没有任务工作目录")
	}
	rel := filepath.FromSlash(clean)
	var data []byte
	var opened string
	for _, root := range t.artifactRoots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		dir, err := os.OpenRoot(root)
		if err != nil {
			continue
		}
		f, err := dir.Open(rel)
		if err != nil {
			dir.Close()
			continue
		}
		info, err := f.Stat()
		if err != nil || info.IsDir() {
			f.Close()
			dir.Close()
			continue
		}
		if info.Size() > maxDiffBodyBytes {
			f.Close()
			dir.Close()
			return nil, fmt.Errorf("文件 %s 超过 %d 字节上限", clean, maxDiffBodyBytes)
		}
		data, err = io.ReadAll(io.LimitReader(f, maxDiffBodyBytes+1))
		f.Close()
		dir.Close()
		if err != nil {
			return nil, fmt.Errorf("读取文件 %s 失败：%w", clean, err)
		}
		if len(data) > maxDiffBodyBytes {
			return nil, fmt.Errorf("文件 %s 超过 %d 字节上限", clean, maxDiffBodyBytes)
		}
		opened = clean
		break
	}
	if opened == "" {
		return nil, fmt.Errorf("文件 %s 不在当前任务工作目录内或不存在", clean)
	}
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "text":
	case "base64":
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("文件 %s 不是合法 base64：%w", opened, err)
		}
		data = decoded
	default:
		return nil, fmt.Errorf("encoding 只接受 text 或 base64")
	}
	return &diffResponse{Source: opened, Body: data, BodyLen: int64(len(data)), Note: "文件来源没有状态码与响应头"}, nil
}

func compareDiffResponses(a, b *diffResponse, unordered bool) responseDiffOutput {
	out := responseDiffOutput{
		HeaderDiffs: make([]headerDiffOutput, 0),
		KeysOnlyInA: make([]string, 0),
		KeysOnlyInB: make([]string, 0),
		ValueDiffs:  make([]valueDiffOutput, 0),
		NoiseKeys:   make([]string, 0),
		LengthDiff:  lengthDiffOutput{A: a.BodyLen, B: b.BodyLen, Changed: a.BodyLen != b.BodyLen, TruncatedA: a.Truncated, TruncatedB: b.Truncated},
	}
	if a.Status > 0 || b.Status > 0 {
		out.StatusDiff = &statusDiffOutput{A: a.Status, B: b.Status, Changed: a.Status > 0 && b.Status > 0 && a.Status != b.Status}
	}
	out.HeaderDiffs = compareKeyHeaders(a.Headers, b.Headers)

	var notes []string
	for _, side := range []struct {
		name string
		resp *diffResponse
	}{{"A", a}, {"B", b}} {
		if side.resp.Note != "" {
			notes = append(notes, side.name+"："+side.resp.Note)
		}
	}

	av, aJSON, aInvalidJSON := parseDiffJSON(a.Body)
	bv, bJSON, bInvalidJSON := parseDiffJSON(b.Body)
	aBinary := looksBinary(a.Body)
	bBinary := looksBinary(b.Body)
	switch {
	case aJSON && bJSON:
		col := &diffCollector{unordered: unordered}
		col.compareJSON("$", av, bv, 0)
		out.KeysOnlyInA = col.keysA
		out.KeysOnlyInB = col.keysB
		out.ValueDiffs = col.values
		out.NoiseKeys = col.noise
		if col.truncated {
			notes = append(notes, fmt.Sprintf("差异条目超过 %d 条，已截断", maxDiffEntries))
		}
	case aBinary || bBinary:
		diffBinaryBodies(&out, a.Body, b.Body)
		notes = append(notes, "至少一侧为二进制正文，只比较哈希与长度")
	default:
		textDiffs, noise, textTruncated := compareTextBodies(a.Body, b.Body)
		out.ValueDiffs = append(out.ValueDiffs, textDiffs...)
		out.NoiseKeys = append(out.NoiseKeys, noise...)
		notes = append(notes, "正文按文本行集合比较")
		if textTruncated {
			notes = append(notes, fmt.Sprintf("差异条目超过 %d 条，已截断", maxDiffEntries))
		}
		if aInvalidJSON || bInvalidJSON {
			which := "A"
			if bInvalidJSON {
				which = "B"
			}
			notes = append(notes, which+" 侧正文以 { 或 [ 开头但不是合法 JSON，按文本处理")
		}
	}
	out.EnumerationCandidate = diffSuggestsEnumeration(out)
	if out.EnumerationCandidate {
		notes = append(notes, "enumeration_candidate 只是测试线索，不是漏洞结论")
	}
	out.Note = strings.Join(notes, "；")
	return out
}

func compareKeyHeaders(a, b http.Header) []headerDiffOutput {
	out := make([]headerDiffOutput, 0)
	for _, name := range keyResponseHeaders {
		if strings.EqualFold(name, "Content-Length") {
			continue
		}
		av := truncateRunes(strings.Join(a.Values(name), ", "), maxDiffPreviewRunes)
		bv := truncateRunes(strings.Join(b.Values(name), ", "), maxDiffPreviewRunes)
		if av == bv {
			continue
		}
		out = append(out, headerDiffOutput{Name: name, A: av, B: bv})
	}
	return out
}

type diffCollector struct {
	unordered  bool
	keysA      []string
	keysB      []string
	values     []valueDiffOutput
	noise      []string
	entryCount int
	truncated  bool
}

func (c *diffCollector) canAdd() bool {
	if c.entryCount >= maxDiffEntries {
		c.truncated = true
		return false
	}
	c.entryCount++
	return true
}

func (c *diffCollector) addKeyA(path string) {
	if c.canAdd() {
		c.keysA = append(c.keysA, truncateRunes(path, maxDiffPreviewRunes))
	}
}

func (c *diffCollector) addKeyB(path string) {
	if c.canAdd() {
		c.keysB = append(c.keysB, truncateRunes(path, maxDiffPreviewRunes))
	}
}

func (c *diffCollector) addValue(d valueDiffOutput) {
	if c.canAdd() {
		d.Path = truncateRunes(d.Path, maxDiffPreviewRunes)
		c.values = append(c.values, d)
	}
}

func (c *diffCollector) addNoise(path string) {
	if len(c.noise) >= maxDiffEntries {
		c.truncated = true
		return
	}
	c.noise = append(c.noise, truncateRunes(path, maxDiffPreviewRunes))
}

func (c *diffCollector) compareJSON(path string, a, b any, depth int) {
	if depth > maxDiffJSONDepth {
		c.addValue(valueDiffOutput{Path: path, Kind: "depth_limit", Note: "嵌套超过比较深度上限"})
		return
	}
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			c.addValue(valueDiffOutput{Path: path, Kind: "type_changed", A: redactedPreview(a), B: redactedPreview(b)})
			return
		}
		keys := make([]string, 0, len(av)+len(bv))
		seen := make(map[string]bool, len(av)+len(bv))
		for k := range av {
			seen[k] = true
			keys = append(keys, k)
		}
		for k := range bv {
			if !seen[k] {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			childPath := path + "." + k
			lv, lok := av[k]
			rv, rok := bv[k]
			switch {
			case lok && rok:
				if isCredentialKey(k) {
					if !jsonValuesEqual(lv, rv) {
						c.addValue(valueDiffOutput{Path: childPath, Kind: "credential_changed", Credential: true, Note: "凭据字段存在差异（值已省略）"})
					}
					continue
				}
				c.compareJSON(childPath, lv, rv, depth+1)
			case lok:
				c.addKeyA(childPath)
			default:
				c.addKeyB(childPath)
			}
		}
	case []any:
		bv, ok := b.([]any)
		if !ok {
			c.addValue(valueDiffOutput{Path: path, Kind: "type_changed", A: redactedPreview(a), B: redactedPreview(b)})
			return
		}
		c.compareArrays(path, av, bv, depth)
	default:
		if jsonValuesEqual(a, b) {
			return
		}
		if bothNoiseValues(a, b) {
			c.addNoise(path)
			return
		}
		c.addValue(valueDiffOutput{Path: path, Kind: "value_changed", A: redactedPreview(a), B: redactedPreview(b)})
	}
}

func (c *diffCollector) compareArrays(path string, a, b []any, depth int) {
	if !c.unordered {
		if len(a) != len(b) {
			c.addValue(valueDiffOutput{Path: path, Kind: "array_length", A: len(a), B: len(b)})
		}
		common := min(len(a), len(b))
		for i := range common {
			if bothNoiseValues(a[i], b[i]) {
				c.addNoise(fmt.Sprintf("%s[%d]", path, i))
				continue
			}
			c.compareJSON(fmt.Sprintf("%s[%d]", path, i), a[i], b[i], depth+1)
		}
		for i := common; i < len(a); i++ {
			c.addValue(valueDiffOutput{Path: fmt.Sprintf("%s[%d]", path, i), Kind: "array_extra_in_a", A: redactedPreview(a[i])})
		}
		for i := common; i < len(b); i++ {
			c.addValue(valueDiffOutput{Path: fmt.Sprintf("%s[%d]", path, i), Kind: "array_extra_in_b", B: redactedPreview(b[i])})
		}
		return
	}

	aCounts, aOriginals := canonicalElementCounts(a)
	bCounts, bOriginals := canonicalElementCounts(b)
	// Noise is only ignorable when both sides carry it. Pair any noise element
	// from A with any noise element from B, then compare the remaining multiset.
	aNoise, bNoise := 0, 0
	for key, n := range aCounts {
		if isNoiseCanonicalElement(key) {
			aNoise += n
		}
	}
	for key, n := range bCounts {
		if isNoiseCanonicalElement(key) {
			bNoise += n
		}
	}
	paired := min(aNoise, bNoise)
	if paired > 0 {
		c.addNoise(path + unorderedNoiseArrayPath)
	}
	aRemaining := removeNoiseElements(aCounts, paired)
	bRemaining := removeNoiseElements(bCounts, paired)
	for _, key := range sortedCountKeys(aRemaining, bRemaining) {
		ac, bc := aRemaining[key], bRemaining[key]
		switch {
		case ac > bc:
			if c.canAdd() {
				c.values = append(c.values, valueDiffOutput{Path: path, Kind: "array_element_only_in_a", A: redactedPreview(aOriginals[key]), Note: diffCountNote(ac - bc)})
			}
		case bc > ac:
			if c.canAdd() {
				c.values = append(c.values, valueDiffOutput{Path: path, Kind: "array_element_only_in_b", B: redactedPreview(bOriginals[key]), Note: diffCountNote(bc - ac)})
			}
		}
	}
}

func diffCountNote(n int) string {
	if n <= 1 {
		return ""
	}
	return fmt.Sprintf("重复 %d 次", n)
}

func canonicalElementCounts(values []any) (map[string]int, map[string]any) {
	counts := make(map[string]int, len(values))
	originals := make(map[string]any, len(values))
	for _, v := range values {
		key := canonicalJSON(v)
		counts[key]++
		if _, ok := originals[key]; !ok {
			originals[key] = v
		}
	}
	return counts, originals
}

func removeNoiseElements(counts map[string]int, extra int) map[string]int {
	out := make(map[string]int, len(counts))
	for key, n := range counts {
		out[key] = n
	}
	keys := make([]string, 0, len(out))
	for key := range out {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if extra <= 0 {
			break
		}
		if !isNoiseCanonicalElement(key) {
			continue
		}
		remove := min(out[key], extra)
		out[key] -= remove
		extra -= remove
		if out[key] == 0 {
			delete(out, key)
		}
	}
	return out
}

func isNoiseCanonicalElement(canonical string) bool {
	var v any
	if err := json.Unmarshal([]byte(canonical), &v); err != nil {
		return false
	}
	return isNoiseValue(v)
}

func sortedCountKeys(a, b map[string]int) []string {
	seen := make(map[string]bool, len(a)+len(b))
	keys := make([]string, 0, len(a)+len(b))
	for key := range a {
		seen[key] = true
		keys = append(keys, key)
	}
	for key := range b {
		if !seen[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func canonicalJSON(v any) string {
	encoded, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(encoded)
}

func jsonValuesEqual(a, b any) bool {
	return canonicalJSON(a) == canonicalJSON(b)
}

func parseDiffJSON(body []byte) (any, bool, bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, false, false
	}
	var v any
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return nil, false, true
	}
	return v, true, false
}

func looksBinary(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	if bytes.IndexByte(body, 0) >= 0 {
		return true
	}
	return !utf8.Valid(body)
}

func diffBinaryBodies(out *responseDiffOutput, a, b []byte) {
	ah := sha256.Sum256(a)
	bh := sha256.Sum256(b)
	if hex.EncodeToString(ah[:]) == hex.EncodeToString(bh[:]) {
		return
	}
	out.ValueDiffs = append(out.ValueDiffs, valueDiffOutput{
		Path: "$", Kind: "binary_hash", A: "sha256:" + hex.EncodeToString(ah[:]), B: "sha256:" + hex.EncodeToString(bh[:]),
	})
}

func compareTextBodies(a, b []byte) ([]valueDiffOutput, []string, bool) {
	aLines := splitDiffLines(a)
	bLines := splitDiffLines(b)
	aCounts := lineCounts(aLines)
	bCounts := lineCounts(bLines)
	for key, n := range aCounts {
		if bn := bCounts[key]; bn > 0 {
			remove := min(n, bn)
			aCounts[key] -= remove
			bCounts[key] -= remove
			if aCounts[key] == 0 {
				delete(aCounts, key)
			}
			if bCounts[key] == 0 {
				delete(bCounts, key)
			}
		}
	}
	// Timestamp-only or UUID-only lines are noise when both sides still carry an
	// unmatched line of that shape.
	aNoise, bNoise := countNoiseLines(aCounts), countNoiseLines(bCounts)
	noise := make([]string, 0)
	paired := min(aNoise, bNoise)
	if paired > 0 {
		noise = append(noise, "$text[noise]")
		aCounts = removeNoiseLines(aCounts, paired)
		bCounts = removeNoiseLines(bCounts, paired)
	}
	// Lines that differ only by an embedded timestamp/UUID/long hash are noise
	// when both sides carry one at the same normalized position.
	aCounts, bCounts, pairedNorm := removeCommonNormalizedLines(aCounts, bCounts)
	if pairedNorm > 0 {
		noise = append(noise, "$text[noise]")
	}
	diffs := make([]valueDiffOutput, 0)
	truncated := false
	add := func(kind, line string, n int) {
		if len(diffs) >= maxDiffEntries {
			truncated = true
			return
		}
		d := valueDiffOutput{Path: "$text", Kind: kind, Note: diffCountNote(n)}
		if kind == "text_line_only_in_a" {
			d.A = redactCredentialText(line, maxDiffPreviewRunes)
		} else {
			d.B = redactCredentialText(line, maxDiffPreviewRunes)
		}
		diffs = append(diffs, d)
	}
	for _, line := range sortedCountKeys(aCounts, nil) {
		if n := aCounts[line]; n > 0 {
			add("text_line_only_in_a", line, n)
		}
	}
	for _, line := range sortedCountKeys(bCounts, nil) {
		if n := bCounts[line]; n > 0 {
			add("text_line_only_in_b", line, n)
		}
	}
	return diffs, noise, truncated
}

func splitDiffLines(body []byte) []string {
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

func lineCounts(lines []string) map[string]int {
	counts := make(map[string]int, len(lines))
	for _, line := range lines {
		counts[line]++
	}
	return counts
}

func countNoiseLines(counts map[string]int) int {
	total := 0
	for line, n := range counts {
		if isNoiseString(line) {
			total += n
		}
	}
	return total
}

func removeNoiseLines(counts map[string]int, extra int) map[string]int {
	out := make(map[string]int, len(counts))
	for line, n := range counts {
		out[line] = n
	}
	lines := make([]string, 0, len(out))
	for line := range out {
		lines = append(lines, line)
	}
	sort.Strings(lines)
	for _, line := range lines {
		if extra <= 0 {
			break
		}
		if !isNoiseString(line) {
			continue
		}
		remove := min(out[line], extra)
		out[line] -= remove
		extra -= remove
		if out[line] == 0 {
			delete(out, line)
		}
	}
	return out
}

func normalizedLineCounts(counts map[string]int) map[string]int {
	out := make(map[string]int, len(counts))
	for line, n := range counts {
		out[normalizeNoiseTokens(line)] += n
	}
	return out
}

func removeCommonNormalizedLines(a, b map[string]int) (map[string]int, map[string]int, int) {
	aNorm, bNorm := normalizedLineCounts(a), normalizedLineCounts(b)
	keys := make([]string, 0, len(aNorm)+len(bNorm))
	seen := make(map[string]bool, len(aNorm)+len(bNorm))
	for key := range aNorm {
		seen[key] = true
		keys = append(keys, key)
	}
	for key := range bNorm {
		if !seen[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	paired := 0
	for _, key := range keys {
		n := min(aNorm[key], bNorm[key])
		if n <= 0 {
			continue
		}
		paired += n
		removeNormalizedKey(a, key, n)
		removeNormalizedKey(b, key, n)
	}
	return a, b, paired
}

func removeNormalizedKey(counts map[string]int, normKey string, total int) {
	lines := make([]string, 0, len(counts))
	for line := range counts {
		if normalizeNoiseTokens(line) == normKey {
			lines = append(lines, line)
		}
	}
	sort.Strings(lines)
	for _, line := range lines {
		if total <= 0 {
			return
		}
		remove := min(counts[line], total)
		counts[line] -= remove
		total -= remove
		if counts[line] == 0 {
			delete(counts, line)
		}
	}
}

var (
	isoTimeTokenRE = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	uuidTokenRE    = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	longHexTokenRE = regexp.MustCompile(`\b(?:0x)?[0-9a-fA-F]{16,}\b`)
)

func normalizeNoiseTokens(line string) string {
	line = isoTimeTokenRE.ReplaceAllString(line, "<noise>")
	line = uuidTokenRE.ReplaceAllString(line, "<noise>")
	line = longHexTokenRE.ReplaceAllString(line, "<noise>")
	return strings.TrimSpace(line)
}

func diffSuggestsEnumeration(out responseDiffOutput) bool {
	if out.StatusDiff != nil && out.StatusDiff.Changed {
		a, b := out.StatusDiff.A, out.StatusDiff.B
		success := func(s int) bool { return s >= 200 && s < 300 }
		denied := func(s int) bool { return s == 401 || s == 403 || s == 404 }
		if (success(a) && denied(b)) || (success(b) && denied(a)) {
			return true
		}
	}
	if len(out.KeysOnlyInA) > 0 || len(out.KeysOnlyInB) > 0 {
		return true
	}
	for _, d := range out.ValueDiffs {
		if d.Kind == "array_length" {
			return true
		}
		leaf := d.Path
		if i := strings.LastIndex(leaf, "."); i >= 0 {
			leaf = leaf[i+1:]
		}
		if i := strings.Index(leaf, "["); i >= 0 {
			leaf = leaf[:i]
		}
		if enumerationKey(leaf) && (isNumericLike(d.A) || isNumericLike(d.B)) {
			return true
		}
	}
	return false
}

func enumerationKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "id", "uid", "user_id", "account_id", "order_id", "record_id", "item_id", "no", "number", "seq":
		return true
	}
	return false
}

func isNumericLike(v any) bool {
	switch value := v.(type) {
	case float64, json.Number:
		return true
	case string:
		_, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		return err == nil
	}
	return false
}

func bothNoiseValues(a, b any) bool {
	return isNoiseValue(a) && isNoiseValue(b)
}

func isNoiseValue(v any) bool {
	switch value := v.(type) {
	case string:
		return isNoiseString(value)
	case float64:
		return isNoiseNumber(value)
	case json.Number:
		f, err := value.Float64()
		return err == nil && isNoiseNumber(f)
	}
	return false
}

var (
	isoTimeRE   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$`)
	uuidRE      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	longHexRE   = regexp.MustCompile(`^(?:0x)?[0-9a-fA-F]{16,}$`)
	longB64RE   = regexp.MustCompile(`^[A-Za-z0-9+/]{16,}={0,2}$`)
	unixSecRE   = regexp.MustCompile(`^\d{10}$`)
	unixMsRE    = regexp.MustCompile(`^\d{13}$`)
	randAlnumRE = regexp.MustCompile(`^[A-Za-z0-9_-]{20,}$`)
)

func isNoiseString(s string) bool {
	value := strings.TrimSpace(s)
	if value == "" {
		return false
	}
	if isoTimeRE.MatchString(value) || uuidRE.MatchString(value) {
		return true
	}
	if unixSecRE.MatchString(value) || unixMsRE.MatchString(value) {
		return true
	}
	if longHexRE.MatchString(value) {
		return true
	}
	if longB64RE.MatchString(value) && hasMixedBase64(value) {
		return true
	}
	if randAlnumRE.MatchString(value) && hasLetterAndDigit(value) && !longHexRE.MatchString(value) {
		return true
	}
	return false
}

func hasMixedBase64(s string) bool {
	hasUpper, hasLower, hasDigit := false, false, false
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		}
	}
	return hasUpper && hasLower && hasDigit
}

func hasLetterAndDigit(s string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		case r >= '0' && r <= '9':
			hasDigit = true
		}
	}
	return hasLetter && hasDigit
}

func isNoiseNumber(v float64) bool {
	if v != float64(int64(v)) {
		return false
	}
	n := int64(v)
	// Unix seconds and milliseconds only: a 10/13-digit number outside these
	// ranges is more likely an identifier than a clock value.
	if n >= 1_000_000_000 && n <= 9_999_999_999 {
		return true
	}
	return n >= 1_000_000_000_000 && n <= 9_999_999_999_999
}

var credentialKeyParts = []string{
	"password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
	"credential", "authorization", "cookie", "privatekey", "private_key", "sessionid",
}

func isCredentialKey(key string) bool {
	normalized := strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.TrimSpace(key)))
	if normalized == "" {
		return false
	}
	for _, part := range credentialKeyParts {
		if strings.Contains(normalized, strings.ReplaceAll(part, "_", "")) {
			return true
		}
	}
	return false
}

func redactedPreview(v any) any {
	return truncatePreview(redactJSONValue(v, 0))
}

func redactJSONValue(v any, depth int) any {
	if depth > maxDiffJSONDepth {
		return "[depth-limit]"
	}
	switch value := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(value))
		for k, child := range value {
			if isCredentialKey(k) {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = redactJSONValue(child, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, child := range value {
			out[i] = redactJSONValue(child, depth+1)
		}
		return out
	}
	return v
}

func truncatePreview(v any) any {
	switch value := v.(type) {
	case string:
		return redactCredentialText(value, maxDiffPreviewRunes)
	case map[string]any, []any:
		encoded := canonicalJSON(value)
		return redactCredentialText(encoded, maxDiffPreviewRunes)
	}
	return v
}

func truncateRunes(s string, limit int) string {
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return string(runes[:limit]) + "…"
}

var credentialLineRE = regexp.MustCompile(`(?i)("?(?:password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|session[_-]?id)"?\s*[:=]\s*)("[^"]*"|[^\s,;&]+)`)

func redactCredentialText(line string, limit int) string {
	return truncateRunes(credentialLineRE.ReplaceAllString(line, "${1}[REDACTED]"), limit)
}

func (t *ToolSet) writeDiffArtifact(a, b *diffResponse, out responseDiffOutput) (string, error) {
	if len(t.artifactRoots) == 0 {
		return "", nil
	}
	need := a.Truncated || b.Truncated || a.BodyLen > diffArtifactThreshold || b.BodyLen > diffArtifactThreshold || strings.Contains(out.Note, "已截断")
	if !need {
		return "", nil
	}
	root := strings.TrimSpace(t.artifactRoots[0])
	if root == "" {
		return "", nil
	}
	dirName := "diff"
	dir := filepath.Join(root, dirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	base := fmt.Sprintf("response-%d", time.Now().UnixNano())
	writeBody := func(side string, body []byte) (string, error) {
		name := filepath.Join(dirName, base+"."+side+".body")
		if err := os.WriteFile(filepath.Join(root, name), body, 0o644); err != nil {
			return "", err
		}
		return filepath.ToSlash(name), nil
	}
	aPath, err := writeBody("a", a.Body)
	if err != nil {
		return "", err
	}
	bPath, err := writeBody("b", b.Body)
	if err != nil {
		return "", err
	}
	manifest := map[string]any{
		"a":    map[string]any{"source": a.Source, "status": a.Status, "body_file": aPath, "body_len": a.BodyLen, "truncated": a.Truncated},
		"b":    map[string]any{"source": b.Source, "status": b.Status, "body_file": bPath, "body_len": b.BodyLen, "truncated": b.Truncated},
		"note": out.Note,
	}
	encoded, _ := json.MarshalIndent(manifest, "", "  ")
	name := filepath.Join(dirName, base+".json")
	if err := os.WriteFile(filepath.Join(root, name), encoded, 0o644); err != nil {
		return "", err
	}
	return "artifact:" + filepath.ToSlash(name), nil
}

func appendNote(note, extra string) string {
	if strings.TrimSpace(note) == "" {
		return extra
	}
	if strings.TrimSpace(extra) == "" {
		return note
	}
	return note + "；" + extra
}
