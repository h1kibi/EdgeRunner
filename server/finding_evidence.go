package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const (
	maxEvidenceQuotes           = 100
	maxEvidenceExcerptBytes     = 8 << 10
	maxEvidenceFileReadBytes    = 2 << 20
	maxEvidenceTrafficBytes     = 2 << 20
	evidenceQuoteMissingExcerpt = "缺少引用原文，未做原文核验"
)

type evidenceQuoteRequest struct {
	Ref     string
	ID      string
	Kind    string
	Excerpt string
}

// evidenceNotAssessedError marks a source that exists but cannot be judged at
// all (over a read limit, empty content, missing row, unreadable storage). A
// read failure is not evidence that the quoted text is absent.
type evidenceNotAssessedError struct{ reason string }

func (e *evidenceNotAssessedError) Error() string { return e.reason }

func evidenceNotAssessed(format string, args ...any) error {
	return &evidenceNotAssessedError{reason: fmt.Sprintf(format, args...)}
}

// parseEvidenceQuotesArg accepts the tool argument forms {"ref":"...","excerpt":"..."}
// and bare "activity:123". All refs are validated before any database write so a
// malformed batch cannot leave half of its quote rows behind.
func parseEvidenceQuotesArg(raw json.RawMessage) ([]evidenceQuoteRequest, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, errors.New("evidence_quotes 必须是数组")
	}
	if len(items) > maxEvidenceQuotes {
		return nil, fmt.Errorf("evidence_quotes 最多 %d 条", maxEvidenceQuotes)
	}
	out := make([]evidenceQuoteRequest, 0, len(items))
	for i, item := range items {
		var ref, excerpt string
		var text string
		if err := json.Unmarshal(item, &text); err == nil {
			ref = text
		} else {
			var obj struct {
				Ref     string `json:"ref"`
				Excerpt string `json:"excerpt"`
			}
			if err := json.Unmarshal(item, &obj); err != nil {
				return nil, fmt.Errorf("第 %d 条证据引用格式无效：需要 {ref,excerpt} 或字符串", i+1)
			}
			ref, excerpt = obj.Ref, obj.Excerpt
		}
		parsed, err := db.ParseEvidenceRef(ref)
		if err != nil {
			return nil, fmt.Errorf("第 %d 条证据引用无效：%w", i+1, err)
		}
		if len(excerpt) > maxEvidenceExcerptBytes {
			return nil, fmt.Errorf("第 %d 条引用原文超过 %d 字节上限", i+1, maxEvidenceExcerptBytes)
		}
		out = append(out, evidenceQuoteRequest{Ref: parsed.String(), Kind: parsed.Kind, ID: parsed.ID, Excerpt: excerpt})
	}
	return out, nil
}

type evidencePart struct {
	text   string
	binary []byte
}

type evidenceContent struct {
	parts []evidencePart
}

func (c *evidenceContent) addText(text string) {
	if strings.TrimSpace(text) != "" {
		c.parts = append(c.parts, evidencePart{text: text})
	}
}

func (c *evidenceContent) addBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	if utf8.Valid(b) && !bytes.ContainsRune(b, 0) {
		c.parts = append(c.parts, evidencePart{text: string(b)})
		return
	}
	c.parts = append(c.parts, evidencePart{binary: b})
}

func (c evidenceContent) empty() bool { return len(c.parts) == 0 }

func (c evidenceContent) digest() string {
	h := sha256.New()
	for _, part := range c.parts {
		if part.binary != nil {
			h.Write([]byte("b"))
			h.Write(part.binary)
			continue
		}
		h.Write([]byte("t"))
		h.Write([]byte(part.text))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c evidenceContent) binaryHashes() []string {
	var out []string
	for _, part := range c.parts {
		if part.binary != nil {
			sum := sha256.Sum256(part.binary)
			out = append(out, hex.EncodeToString(sum[:]))
		}
	}
	return out
}

func (c evidenceContent) texts() []string {
	out := make([]string, 0, len(c.parts))
	for _, part := range c.parts {
		if part.binary == nil {
			out = append(out, part.text)
		}
	}
	return out
}

// evidenceScope is the set of tasks whose evidence the current run may cite:
// the run's own task plus its direct source tasks.
type evidenceScope struct {
	current *Task
	tasks   []int64
	allowed map[int64]*Task
}

func (s *Server) evidenceScopeFor(ctx context.Context) (*evidenceScope, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return nil, errors.New("当前会话未绑定任务，不能核验证据引用")
	}
	current := s.m.ResolveTask(strconv.FormatInt(ri.TaskID, 10))
	if current == nil {
		return nil, errors.New("任务不存在")
	}
	scope := &evidenceScope{current: current, allowed: map[int64]*Task{ri.TaskID: current}}
	scope.tasks = append(scope.tasks, ri.TaskID)
	for _, sourceID := range current.lifecycleSnapshot().SourceTaskIDs {
		if sourceID <= 0 || scope.allowed[sourceID] != nil {
			continue
		}
		task := s.m.ResolveTask(strconv.FormatInt(sourceID, 10))
		if task == nil {
			continue
		}
		scope.allowed[sourceID] = task
		scope.tasks = append(scope.tasks, sourceID)
	}
	return scope, nil
}

// assessEvidenceQuotes resolves every ref and matches its excerpt against the
// cited source. Read failures, missing rows and out-of-scope sources become
// unmatched/not_assessed rows; an error is returned only when the caller cannot
// be given a trustworthy assessment at all.
func (s *Server) assessEvidenceQuotes(ctx context.Context, reqs []evidenceQuoteRequest) ([]db.FindingEvidenceQuote, error) {
	if len(reqs) == 0 {
		return nil, nil
	}
	scope, err := s.evidenceScopeFor(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]db.FindingEvidenceQuote, 0, len(reqs))
	for _, req := range reqs {
		out = append(out, s.assessEvidenceQuote(ctx, scope, req))
	}
	return out, nil
}

func (s *Server) assessEvidenceQuote(ctx context.Context, scope *evidenceScope, req evidenceQuoteRequest) db.FindingEvidenceQuote {
	quote := db.FindingEvidenceQuote{Ref: req.Ref, Excerpt: req.Excerpt, MatchStatus: db.EvidenceQuoteNotAssessed, Reason: evidenceQuoteMissingExcerpt}
	if strings.TrimSpace(req.Excerpt) == "" {
		return quote
	}
	content, err := s.readEvidenceContent(ctx, scope, req)
	if err != nil {
		// Missing rows, out-of-scope sources and unreadable storage cannot prove
		// the excerpt is absent. Only a successful read that does not contain the
		// excerpt counts as unmatched.
		quote.MatchStatus = db.EvidenceQuoteNotAssessed
		quote.Reason = err.Error()
		return quote
	}
	quote.ContentHash = content.digest()
	status, mode, reason := matchEvidenceExcerpt(req.Excerpt, content)
	quote.MatchStatus, quote.MatchMode, quote.Reason = status, mode, reason
	return quote
}

func (s *Server) readEvidenceContent(ctx context.Context, scope *evidenceScope, req evidenceQuoteRequest) (evidenceContent, error) {
	switch req.Kind {
	case "activity":
		id, _ := strconv.ParseInt(req.ID, 10, 64)
		var content evidenceContent
		for _, taskID := range scope.tasks {
			task := scope.allowed[taskID]
			if task == nil || task.Store == nil {
				continue
			}
			activities, err := task.Store.ActivitiesByIDs([]int64{id})
			if err != nil {
				return evidenceContent{}, fmt.Errorf("读取活动记录失败：%v", err)
			}
			for _, activity := range activities {
				content.addText(activity.Summary)
				content.addText(activity.Detail)
			}
		}
		if content.empty() {
			return evidenceContent{}, errors.New("活动记录不存在或不属于当前任务及直接来源任务")
		}
		return content, nil

	case "node":
		id, _ := strconv.ParseInt(req.ID, 10, 64)
		var content evidenceContent
		for _, taskID := range scope.tasks {
			task := scope.allowed[taskID]
			if task == nil || task.Store == nil {
				continue
			}
			node, err := task.Store.GetNode(id)
			if err != nil {
				return evidenceContent{}, fmt.Errorf("读取节点失败：%v", err)
			}
			if node != nil {
				content.addText(string(node.Payload))
				return content, nil
			}
		}
		return evidenceContent{}, errors.New("节点不存在或不属于当前任务及直接来源任务")

	case "finding":
		id, _ := strconv.ParseInt(req.ID, 10, 64)
		finding, err := s.m.pg.GetFinding(id)
		if err != nil {
			return evidenceContent{}, fmt.Errorf("读取漏洞记录失败：%v", err)
		}
		if finding == nil {
			return evidenceContent{}, errors.New("漏洞记录不存在")
		}
		if _, _, allowed := findingProvenanceInTask(scope.current, finding.TaskID); !allowed {
			return evidenceContent{}, errors.New("漏洞记录属于其他任务，当前任务无权读取")
		}
		var content evidenceContent
		content.addText(finding.Summary)
		content.addText(finding.Evidence)
		content.addText(finding.Report)
		return content, nil

	case "traffic":
		if s.m.traffic == nil {
			return evidenceContent{}, evidenceNotAssessed("流量录制存储不可用，未做原文核验")
		}
		owner, err := s.m.traffic.ExchangeTaskID(req.ID)
		if err != nil {
			return evidenceContent{}, errors.New("流量记录不存在或无法读取")
		}
		if owner > 0 && scope.allowed[owner] == nil {
			return evidenceContent{}, fmt.Errorf("流量记录属于任务 %d，当前任务无权读取", owner)
		}
		var content evidenceContent
		err = s.m.traffic.ReadEvidence(ctx, []string{req.ID}, func(exchange traffic.EvidenceExchange) error {
			content.addText(exchange.ReqHead)
			content.addText(exchange.RespHead)
			requestBody, truncated, readErr := readEvidenceBody(exchange.Request)
			if readErr != nil {
				return readErr
			}
			if truncated {
				return evidenceNotAssessed("流量请求正文超过 %d 字节读取上限，未做原文核验", maxEvidenceTrafficBytes)
			}
			responseBody, truncated, readErr := readEvidenceBody(exchange.Response)
			if readErr != nil {
				return readErr
			}
			if truncated {
				return evidenceNotAssessed("流量响应正文超过 %d 字节读取上限，未做原文核验", maxEvidenceTrafficBytes)
			}
			content.addBytes(requestBody)
			content.addBytes(responseBody)
			return nil
		})
		if err != nil {
			return evidenceContent{}, fmt.Errorf("读取流量失败：%w", err)
		}
		if content.empty() {
			return evidenceContent{}, evidenceNotAssessed("流量记录没有可核验的请求或响应内容")
		}
		return content, nil

	case "artifact":
		return s.readEvidenceArtifact(scope, req.ID)

	case "oast":
		return s.readEvidenceOAST(req.ID, scope)

	case "listener":
		var content evidenceContent
		for _, taskID := range scope.tasks {
			task := scope.allowed[taskID]
			if ok, preview := s.m.listenerReferenceResolvable(taskID, task.ExpID, req.ID); ok && preview != "" {
				content.addText(preview)
			}
		}
		if content.empty() {
			return evidenceContent{}, errors.New("监听器回连记录不存在或已超过保留期")
		}
		return content, nil

	case "db":
		var content evidenceContent
		for _, taskID := range scope.tasks {
			for _, output := range s.m.dbReferenceOutputs(scope.allowed[taskID].ExpID, req.ID) {
				content.addText(output)
			}
		}
		if content.empty() {
			return evidenceContent{}, errors.New("未找到该数据库检查编号对应的工具输出")
		}
		return content, nil
	}
	return evidenceContent{}, fmt.Errorf("不支持的证据引用类型 %q", req.Kind)
}

func readEvidenceBody(reader io.Reader) ([]byte, bool, error) {
	if reader == nil {
		return nil, false, nil
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxEvidenceTrafficBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxEvidenceTrafficBytes {
		return nil, true, nil
	}
	return data, false, nil
}

func (s *Server) readEvidenceArtifact(scope *evidenceScope, id string) (evidenceContent, error) {
	for _, taskID := range scope.tasks {
		root := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10))
		path, ok := s.confinedFile(root, filepath.Join(root, filepath.FromSlash(id)))
		if !ok {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			return evidenceContent{}, fmt.Errorf("读取产物失败：%v", err)
		}
		data, err := io.ReadAll(io.LimitReader(file, maxEvidenceFileReadBytes+1))
		file.Close()
		if err != nil {
			return evidenceContent{}, fmt.Errorf("读取产物失败：%v", err)
		}
		if len(data) > maxEvidenceFileReadBytes {
			return evidenceContent{}, evidenceNotAssessed("产物超过 %d 字节读取上限，未做原文核验", maxEvidenceFileReadBytes)
		}
		var content evidenceContent
		content.addBytes(data)
		if content.empty() {
			return evidenceContent{}, evidenceNotAssessed("产物为空，未做原文核验")
		}
		return content, nil
	}
	return evidenceContent{}, errors.New("产物不存在、不是常规文件或路径超出任务目录")
}

func (s *Server) readEvidenceOAST(id string, scope *evidenceScope) (evidenceContent, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return evidenceContent{}, errors.New("带外回调编号无效")
	}
	if osrv := s.m.OAST(); osrv != nil {
		if event, ok := osrv.Lookup(n); ok {
			if event.TaskID <= 0 || scope.allowed[event.TaskID] == nil {
				return evidenceContent{}, errors.New("带外回调证据不属于当前任务或直接来源任务")
			}
			return oastEvidenceContent(event.Protocol, event.At, event.RemoteIP, event.Method, event.Host, event.Path, event.Query, event.BodyPreview, event.Headers), nil
		}
	}
	var token, at, remoteIP, method, path, query, host, headers, bodyPreview string
	err = s.m.pg.QueryRow(`SELECT token,at,remote_ip,method,path,query,host,headers::text,body_preview
FROM oast_interactions WHERE id=$1`, n).Scan(&token, &at, &remoteIP, &method, &path, &query, &host, &headers, &bodyPreview)
	if err != nil {
		return evidenceContent{}, errors.New("带外回调记录不存在")
	}
	owner, found, err := s.m.pg.OASTInteractionTask(n)
	if err != nil || !found {
		return evidenceContent{}, errors.New("带外回调记录归属无法确认")
	}
	if owner <= 0 || scope.allowed[owner] == nil {
		return evidenceContent{}, errors.New("带外回调证据不属于当前任务或直接来源任务")
	}
	var headerMap map[string][]string
	_ = json.Unmarshal([]byte(headers), &headerMap)
	return oastEvidenceContent("", at, remoteIP, method, host, path, query, bodyPreview, headerMap), nil
}

func oastEvidenceContent(protocol, at, remoteIP, method, host, path, query, bodyPreview string, headers map[string][]string) evidenceContent {
	var b strings.Builder
	for _, value := range []string{protocol, at, remoteIP, method, host, path, query, bodyPreview} {
		if value != "" {
			b.WriteString(value)
			b.WriteString("\n")
		}
	}
	for name, values := range headers {
		for _, value := range values {
			b.WriteString(name)
			b.WriteString(": ")
			b.WriteString(value)
			b.WriteString("\n")
		}
	}
	var content evidenceContent
	content.addText(b.String())
	return content
}

func matchEvidenceExcerpt(excerpt string, content evidenceContent) (status, mode, reason string) {
	if hashes := content.binaryHashes(); len(hashes) > 0 {
		want := strings.TrimSpace(excerpt)
		for _, hash := range hashes {
			if strings.EqualFold(want, "sha256:"+hash) {
				return db.EvidenceQuoteMatched, "binary_hash", ""
			}
		}
		if len(content.texts()) == 0 {
			return db.EvidenceQuoteUnmatched, "", "二进制证据只支持 sha256:<hash> 原文引用"
		}
	}
	if matchedMode := matchEvidenceText(excerpt, content.texts()); matchedMode != "" {
		return db.EvidenceQuoteMatched, matchedMode, ""
	}
	return db.EvidenceQuoteUnmatched, "", "引用原文未在证据内容中找到"
}

func matchEvidenceText(excerpt string, texts []string) string {
	for _, text := range texts {
		if strings.Contains(text, excerpt) {
			return "exact"
		}
	}
	stripped := strings.TrimPrefix(excerpt, "\ufeff")
	for _, text := range texts {
		if strings.Contains(strings.TrimPrefix(text, "\ufeff"), stripped) {
			return "normalized_bom"
		}
	}
	normalized := normalizeEvidenceNewlines(excerpt)
	for _, text := range texts {
		if strings.Contains(normalizeEvidenceNewlines(text), normalized) {
			return "normalized_newline"
		}
	}
	if unescaped, changed := jsonUnescapeEvidence(excerpt); changed {
		want := normalizeEvidenceNewlines(strings.TrimPrefix(unescaped, "\ufeff"))
		for _, text := range texts {
			if strings.Contains(normalizeEvidenceNewlines(strings.TrimPrefix(text, "\ufeff")), want) {
				return "normalized_json_unescape"
			}
		}
	}
	return ""
}

func normalizeEvidenceNewlines(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	return strings.ReplaceAll(text, "\r", "\n")
}

func jsonUnescapeEvidence(excerpt string) (string, bool) {
	trimmed := strings.TrimSpace(excerpt)
	if len(trimmed) < 2 || !strings.HasPrefix(trimmed, `"`) || !strings.HasSuffix(trimmed, `"`) {
		return "", false
	}
	var out string
	if json.Unmarshal([]byte(trimmed), &out) != nil {
		return "", false
	}
	if out == excerpt {
		return "", false
	}
	return out, true
}

func (s *Server) evidenceQuoteSummary(quotes []db.FindingEvidenceQuote) string {
	matched, unmatched, notAssessed := 0, 0, 0
	var b strings.Builder
	fmt.Fprintf(&b, "证据引用核验：共 %d 条", len(quotes))
	for _, quote := range quotes {
		switch quote.MatchStatus {
		case db.EvidenceQuoteMatched:
			matched++
		case db.EvidenceQuoteUnmatched:
			unmatched++
		default:
			notAssessed++
		}
	}
	fmt.Fprintf(&b, "，matched %d，unmatched %d，not_assessed %d", matched, unmatched, notAssessed)
	for _, quote := range quotes {
		fmt.Fprintf(&b, "\n- %s：%s", quote.Ref, quote.MatchStatus)
		if quote.MatchMode != "" {
			fmt.Fprintf(&b, "（%s）", quote.MatchMode)
		}
		if quote.Reason != "" {
			fmt.Fprintf(&b, "，%s", quote.Reason)
		}
	}
	return b.String()
}

// seedFindingEvidenceQuoteSchema adds the optional evidence_quotes property to
// an already-seeded system tool row. It preserves the user's other properties,
// description and bindings, and runs once so a later manual removal survives.
func (s *Server) seedFindingEvidenceQuoteSchema() {
	const flag = "finding_evidence_quotes_schema_v1"
	if value, _, _ := s.m.pg.GetSetting(flag); value == "true" {
		return
	}
	raw, err := json.Marshal(s.toolUpdateFindingReport().InputSchema())
	if err != nil {
		log.Printf("[evidence] update_finding_report schema: %v", err)
		return
	}
	var obj struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj.Properties["evidence_quotes"]) == 0 {
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties','evidence_quotes'],$1::jsonb,true),updated_at=now()
WHERE key='update_finding_report' AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? 'evidence_quotes')`, string(obj.Properties["evidence_quotes"])); err != nil {
		log.Printf("[evidence] update_finding_report evidence_quotes schema: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
