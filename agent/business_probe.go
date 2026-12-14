package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

var businessStatusPattern = regexp.MustCompile(`(?m)^HTTP\s+([0-9]{3})\b`)
var businessTrafficPattern = regexp.MustCompile(`traffic:([0-9]+)`)
var businessBodyTruncPattern = regexp.MustCompile(`\[body truncated: showing [0-9]+ of ([0-9]+) characters\]`)
var businessArtifactPattern = regexp.MustCompile(`(?m)^artifact_path:\s*(.+?)\s*$`)
var businessSensitiveHeaderPattern = regexp.MustCompile(`(?im)^(set-cookie|cookie|authorization|proxy-authorization|x-api-key|api-key|x-auth-token):.*$`)

// businessProbeCase is one controlled request in a business comparison.
type businessProbeCase struct {
	Label        string          `json:"label"`
	URL          string          `json:"url"`
	Method       string          `json:"method"`
	Headers      json.RawMessage `json:"headers"`
	Body         string          `json:"body"`
	CredentialID int64           `json:"credential_id"`
	Session      string          `json:"session"`
	Pivot        string          `json:"pivot"`
	TimeoutSec   int             `json:"timeout_sec"`
	ObjectID     any             `json:"object_id"`
	Owner        any             `json:"owner"`
	Tenant       any             `json:"tenant"`
}

// businessControls names the positive and negative cases and the JSON paths
// used to confirm object ownership.
type businessControls struct {
	ownerLabel       string
	denyLabel        string
	objectField      string
	ownerField       string
	tenantField      string
	expectedObjectID string
	group            string
}

// businessObservation is one parsed business_probe response.
type businessObservation struct {
	label         string
	status        int
	bodyPreview   string
	bodyHash      string
	bodyTruncated bool
	bodyBytes     int
	bodyLength    int
	artifactRef   string
	trafficRef    string
	fields        map[string]string
	error         string

	// Case expectations are used only to confirm the positive control; they
	// never create a finding.
	expectedObjectID string
	expectedOwner    string
	expectedTenant   string

	// Observed request signature used to report which single condition changed
	// between the positive and negative control.
	method       string
	url          string
	body         string
	headers      string
	credentialID int64
	session      string
	sessionSet   bool
}

// businessProbe executes a small, deterministic comparison through the existing
// http_request tool. It is not a vulnerability oracle: it reports observed
// status/body differences and a conservative object-ownership verdict, and
// leaves finding creation to the normal evidence workflow.
func (t *ToolSet) businessProbe() actool.CoreTool {
	return writeTool("business_probe",
		"执行一组受控 HTTP 对照请求（匿名/A/B/租户/状态重放），解析响应中的对象 id、owner、tenant 字段，输出自定义正/负对照的归属判定（unauthorized_access_observed/control_consistent/not_proven/unassessed）。请求仍走 http_request 的凭据注入、录包、代理与出站门禁；本工具只做对照，不生成 finding。concurrent=true 时必须声明 test_objects（人工授权的测试对象），并按任务 ProgramProfile.MaxConcurrency 限制实际并发。",
		obj(map[string]any{
			"group":      str("对照组类型：identity/tenant/entrypoint/state/race"),
			"invariant":  str("本次验证的业务不变量"),
			"expected":   str("可选：expected=different 或 status:<code>；省略时只报告差异"),
			"concurrent": map[string]any{"type": "boolean", "default": false, "description": "true 时并发发出全部对照请求，用于受控竞态/状态重放；为 true 时必须同时提供非空的 test_objects；是否构成漏洞仍需人工判断"},
			"test_objects": map[string]any{
				"type":        "array",
				"items":       str("授权测试对象标识，如订单号、账号 id、上传文件 id"),
				"description": "concurrent=true 时必填：本次竞态使用的人工授权测试对象标识。EdgeRunner 只记录声明，不在目标侧校验对象归属",
			},
			"application_model":  str("可选：应用模型名称；与 object 一起使用时读取对象的 id_field/owner_field/tenant_field。只做对照，不生成 finding"),
			"object":             str("可选：应用模型中的对象名，需与 application_model 一起使用"),
			"object_field":       str("可选：对象 id 的 JSON 点路径（如 data.id），优先于应用模型"),
			"owner_field":        str("可选：对象归属人的 JSON 点路径（如 data.owner），优先于应用模型"),
			"tenant_field":       str("可选：对象租户的 JSON 点路径（如 data.tenant），优先于应用模型"),
			"owner_label":        str("可选：拥有者正对照的 case label；缺省取第一个 case"),
			"deny_label":         str("可选：无权限身份负对照的 case label；缺省取最后一个 case"),
			"expected_object_id": str("可选：期望的对象 id，缺省使用 owner case 的 object_id。只做对照，不生成 finding"),
			"cases": map[string]any{"type": "array", "items": obj(map[string]any{
				"label":         str("对照组标签，如 anonymous/A/B/admin"),
				"url":           str("请求 URL"),
				"method":        str("HTTP 方法，默认 GET"),
				"headers":       map[string]any{"type": "object", "description": "请求头"},
				"body":          str("原始请求体"),
				"credential_id": idp("可选：任务凭据 id"),
				"session":       str("可选：Cookie 会话名。不同身份应使用不同会话；省略时按 label 自动隔离，避免 A/B 共用同一 cookie 罐；传 none 表示不持久化 Cookie。"),
				"pivot":         str("可选：跳板名称"),
				"timeout_sec":   intp("可选：超时秒数"),
				"object_id":     str("可选：期望的对象 id，用于与响应字段比对或记录"),
				"owner":         str("可选：期望的对象归属人，用于与响应字段比对或记录"),
				"tenant":        str("可选：期望的租户，用于与响应字段比对或记录"),
			}, "label", "url"), "description": "至少两条对照请求"},
		}, "group", "cases"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Group            string              `json:"group"`
				Invariant        string              `json:"invariant"`
				Expected         string              `json:"expected"`
				Concurrent       bool                `json:"concurrent"`
				TestObjects      []string            `json:"test_objects"`
				ApplicationModel string              `json:"application_model"`
				Object           string              `json:"object"`
				ObjectField      string              `json:"object_field"`
				OwnerField       string              `json:"owner_field"`
				TenantField      string              `json:"tenant_field"`
				OwnerLabel       string              `json:"owner_label"`
				DenyLabel        string              `json:"deny_label"`
				ExpectedObjectID any                 `json:"expected_object_id"`
				Cases            []businessProbeCase `json:"cases"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("business_probe 参数不是合法 JSON：" + err.Error()), nil
			}
			if len(a.Cases) < 2 {
				return actool.Errorf("business_probe 至少需要两条对照请求"), nil
			}
			if len(a.Cases) > 8 {
				return actool.Errorf("business_probe 单次最多 8 条对照请求"), nil
			}
			testObjects := make([]string, 0, len(a.TestObjects))
			for _, object := range a.TestObjects {
				if object = strings.TrimSpace(object); object != "" {
					testObjects = append(testObjects, object)
				}
			}
			if a.Concurrent && len(testObjects) == 0 {
				return actool.Errorf("business_probe 的 concurrent=true 需要 test_objects：请用非空数组声明本次竞态使用的人工授权测试对象（如订单号、账号 id、上传文件 id）；未声明授权测试对象时不允许并发执行"), nil
			}

			controls := businessControls{
				ownerLabel:  strings.TrimSpace(a.OwnerLabel),
				denyLabel:   strings.TrimSpace(a.DenyLabel),
				objectField: strings.TrimSpace(a.ObjectField),
				ownerField:  strings.TrimSpace(a.OwnerField),
				tenantField: strings.TrimSpace(a.TenantField),
				group:       strings.TrimSpace(a.Group),
			}
			controls.expectedObjectID = businessValueString(a.ExpectedObjectID)
			if controls.ownerLabel == "" {
				controls.ownerLabel = strings.TrimSpace(a.Cases[0].Label)
			}
			if controls.denyLabel == "" {
				controls.denyLabel = strings.TrimSpace(a.Cases[len(a.Cases)-1].Label)
			}
			if controls.expectedObjectID == "" {
				for _, c := range a.Cases {
					if strings.EqualFold(strings.TrimSpace(c.Label), controls.ownerLabel) {
						controls.expectedObjectID = businessValueString(c.ObjectID)
						break
					}
				}
			}
			if modelName := strings.TrimSpace(a.ApplicationModel); modelName != "" {
				objectName := strings.TrimSpace(a.Object)
				if objectName == "" {
					return actool.Errorf("business_probe 使用 application_model 时必须提供 object"), nil
				}
				if t.models == nil || t.taskID <= 0 {
					return actool.Errorf("business_probe 读取应用模型需要任务上下文和模型存储；当前运行未配置"), nil
				}
				model, err := t.models.GetApplicationModel(t.taskID, modelName)
				if err != nil {
					return actool.Errorf("读取应用模型失败：" + err.Error()), nil
				}
				if model == nil {
					return actool.Errorf("应用模型不存在：" + modelName), nil
				}
				var object *db.ApplicationObject
				for i := range model.Objects {
					if strings.EqualFold(strings.TrimSpace(model.Objects[i].Name), objectName) {
						object = &model.Objects[i]
						break
					}
				}
				if object == nil {
					return actool.Errorf("应用模型 " + modelName + " 中不存在对象：" + objectName), nil
				}
				if controls.objectField == "" {
					controls.objectField = strings.TrimSpace(object.IDField)
				}
				if controls.ownerField == "" {
					controls.ownerField = strings.TrimSpace(object.OwnerField)
				}
				if controls.tenantField == "" {
					controls.tenantField = strings.TrimSpace(object.TenantField)
				}
			}

			httpTool := t.httpRequest()
			probe := func(c businessProbeCase) businessObservation {
				session, sessionSet := businessProbeSession(c.Label, c.Session)
				method := strings.ToUpper(strings.TrimSpace(c.Method))
				if method == "" {
					method = "GET"
				}
				payload := map[string]any{
					"url": strings.TrimSpace(c.URL), "method": method,
					"body": c.Body, "timeout_sec": c.TimeoutSec, "pivot": c.Pivot,
					"session": session,
				}
				if len(c.Headers) > 0 {
					payload["headers"] = json.RawMessage(c.Headers)
				}
				if c.CredentialID > 0 {
					payload["credential_id"] = c.CredentialID
				}
				raw, _ := json.Marshal(payload)
				res, err := httpTool.Call(ctx, raw, nil)
				text := res.Flatten()
				obs := businessObservation{
					label: strings.TrimSpace(c.Label), fields: map[string]string{},
					expectedObjectID: businessValueString(c.ObjectID),
					expectedOwner:    businessValueString(c.Owner),
					expectedTenant:   businessValueString(c.Tenant),
					method:           method, url: strings.TrimSpace(c.URL), body: c.Body,
					headers: strings.TrimSpace(string(c.Headers)), credentialID: c.CredentialID,
					session: session, sessionSet: sessionSet,
				}
				if err != nil {
					message := strings.TrimSpace(text)
					if message == "" {
						message = err.Error()
					}
					obs.error = truncateRunes(message, 300)
					return obs
				}
				if res.IsError {
					message := strings.TrimSpace(text)
					if message == "" {
						message = "请求失败"
					}
					obs.error = truncateRunes(message, 300)
					return obs
				}
				if m := businessStatusPattern.FindStringSubmatch(text); len(m) == 2 {
					fmt.Sscanf(m[1], "%d", &obs.status)
				}
				if obs.status < 100 || obs.status > 599 {
					obs.error = "缺少有效 HTTP 响应状态"
					return obs
				}
				if m := businessTrafficPattern.FindStringSubmatch(text); len(m) == 2 {
					obs.trafficRef = "traffic:" + m[1]
				}
				inlineBody := ""
				obs.bodyPreview, inlineBody, obs.bodyBytes, obs.bodyLength = parseBusinessProbeBody(&obs, text)
				if inlineBody != "" {
					sum := sha256.Sum256([]byte(inlineBody))
					obs.bodyHash = hex.EncodeToString(sum[:])
				}
				obs.fields = extractBusinessFields(inlineBody, controls.objectField, controls.ownerField, controls.tenantField)
				if obs.artifactRef == "" && len(t.artifactRoots) > 0 {
					if name, err := writeBusinessProbeArtifact(t.artifactRoots[0], obs.label, text); err == nil && name != "" {
						obs.artifactRef = "artifact:" + name
					}
				}
				return obs
			}
			observations := make([]businessObservation, len(a.Cases))
			concurrencyUsed := 1
			if a.Concurrent {
				concurrencyUsed = len(a.Cases)
				if limit := businessProbeConcurrencyLimit(t.engagement.Program); concurrencyUsed > limit {
					concurrencyUsed = limit
				}
				sem := make(chan struct{}, concurrencyUsed)
				var wg sync.WaitGroup
				for i := range a.Cases {
					wg.Add(1)
					go func(i int) {
						defer wg.Done()
						sem <- struct{}{}
						defer func() { <-sem }()
						observations[i] = probe(a.Cases[i])
					}(i)
				}
				wg.Wait()
			} else {
				for i := range a.Cases {
					observations[i] = probe(a.Cases[i])
				}
			}
			refs := make([]string, 0, len(a.Cases)*2)
			observationOut := make([]map[string]any, 0, len(observations))
			for _, obs := range observations {
				observationOut = append(observationOut, businessObservationOutput(obs))
				for _, ref := range []string{obs.trafficRef, obs.artifactRef} {
					if ref == "" || len(refs) >= 16 {
						continue
					}
					refs = appendUniqueString(refs, ref)
				}
			}
			result := compareBusinessObservationsEnhanced(observations, a.Expected, controls)
			verdict, _ := result["verdict"].(string)
			nextStep := "先补齐正/负对照与对象字段，或结合业务不变量人工复核；business_probe 不自动写 finding"
			if verdict == "unauthorized_access_observed" {
				nextStep = "使用 report_finding 记录，附 traffic/artifact 证据，并结合业务不变量与人工复核；business_probe 不自动写 finding"
			}
			out := map[string]any{
				"group": a.Group, "invariant": a.Invariant, "expected": a.Expected, "concurrent": a.Concurrent,
				"observations": observationOut, "comparison": result,
				"impact":        "需结合差异和业务对象判断；本工具只提供对照观测",
				"next_step":     nextStep,
				"evidence_refs": refs,
				"note":          "business_probe 是确定性对照执行器，verdict 仅为观测结论，需要结合业务不变量与人工复核，business_probe 不自动写 finding",
			}
			if a.Concurrent {
				out["test_objects"] = testObjects
				out["concurrency_used"] = concurrencyUsed
			}
			return jsonResult(out)
		})
}

// businessProbeMaxConcurrency is the tool-level ceiling; a task's
// ProgramProfile.MaxConcurrency may lower it but never raise it. A zero or
// unconfigured profile keeps the ceiling.
const businessProbeMaxConcurrency = 8

func businessProbeConcurrencyLimit(profile db.ProgramProfile) int {
	if profile.MaxConcurrency > 0 && profile.MaxConcurrency < businessProbeMaxConcurrency {
		return profile.MaxConcurrency
	}
	return businessProbeMaxConcurrency
}

// writeBusinessProbeArtifact stores the full request/response receipt under the
// task artifact root. The filename is content-addressed and label-scoped, so a
// second identical comparison overwrites the same bytes instead of growing the
// task directory.
func redactBusinessProbeArtifact(text string) string {
	return businessSensitiveHeaderPattern.ReplaceAllStringFunc(text, func(line string) string {
		if idx := strings.IndexByte(line, ':'); idx >= 0 {
			return line[:idx+1] + " [redacted]"
		}
		return "[redacted]"
	})
}

func writeBusinessProbeArtifact(root, label, text string) (string, error) {
	root = strings.TrimSpace(root)
	if root == "" {
		return "", nil
	}
	label = strings.ToLower(strings.TrimSpace(label))
	var safe strings.Builder
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			safe.WriteRune(r)
		}
	}
	if safe.Len() == 0 {
		safe.WriteString("case")
	}
	if safe.Len() > 40 {
		safe.Reset()
		safe.WriteString("case")
	}
	text = redactBusinessProbeArtifact(text)
	sum := sha256.Sum256([]byte(text))
	dir := filepath.Join(root, "business-probe")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s-%x.txt", safe.String(), sum[:8])
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return "", err
	}
	return filepath.ToSlash(filepath.Join("business-probe", name)), nil
}

// parseBusinessProbeBody splits the http_request Flatten text into the inline
// body used for field parsing, a bounded display preview, and body metadata.
// The caller never returns the inline body to the model.
func parseBusinessProbeBody(obs *businessObservation, text string) (string, string, int, int) {
	idx := strings.Index(text, "body:\n")
	if idx < 0 {
		return "", "", 0, 0
	}
	remainder := text[idx+len("body:\n"):]
	if markerIdx := strings.Index(remainder, "\n[body truncated"); markerIdx >= 0 {
		obs.bodyTruncated = true
		markerBlock := remainder[markerIdx:]
		if m := businessBodyTruncPattern.FindStringSubmatch(markerBlock); len(m) == 2 {
			var total int
			fmt.Sscanf(m[1], "%d", &total)
			obs.bodyBytes = total
		}
		if m := businessArtifactPattern.FindStringSubmatch(markerBlock); len(m) == 2 {
			obs.artifactRef = "artifact:" + strings.TrimSpace(m[1])
		}
		remainder = remainder[:markerIdx]
	}
	preview := strings.TrimSpace(remainder)
	bodyLength := len(remainder)
	bodyBytes := len(preview)
	if obs.bodyBytes > 0 {
		bodyBytes = obs.bodyBytes
	}
	return truncateRunes(preview, 240), preview, bodyBytes, bodyLength
}

func businessObservationOutput(obs businessObservation) map[string]any {
	out := map[string]any{
		"label": obs.label, "status": obs.status,
		"body_preview": obs.bodyPreview, "body_sha256": obs.bodyHash, "body_truncated": obs.bodyTruncated,
		"body_bytes": obs.bodyBytes, "body_sha_len": obs.bodyLength,
		"fields": obs.fields,
	}
	if obs.trafficRef != "" {
		out["traffic_ref"] = obs.trafficRef
	}
	if obs.artifactRef != "" {
		out["artifact_ref"] = obs.artifactRef
	}
	if obs.error != "" {
		out["error"] = obs.error
	}
	return out
}

// extractBusinessFields parses the JSON preview and extracts every configured
// non-empty path. A truncated or non-JSON preview yields no fields.
func extractBusinessFields(preview string, paths ...string) map[string]string {
	out := map[string]string{}
	preview = strings.TrimSpace(preview)
	if preview == "" || (preview[0] != '{' && preview[0] != '[') || !json.Valid([]byte(preview)) {
		return out
	}
	dec := json.NewDecoder(strings.NewReader(preview))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return out
	}
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		if value, ok := lookupJSONPath(root, path); ok {
			if value = strings.TrimSpace(value); value != "" {
				out[path] = value
			}
		}
	}
	return out
}

// lookupJSONPath supports a.b.c and a[0].b paths.
func lookupJSONPath(value any, path string) (string, bool) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", false
	}
	current := value
	for i := 0; i < len(path); {
		switch path[i] {
		case '.':
			if i == 0 {
				return "", false
			}
			i++
			if i >= len(path) || path[i] == '.' || path[i] == ']' {
				return "", false
			}
		case '[':
			end := strings.IndexByte(path[i:], ']')
			if end < 0 {
				return "", false
			}
			index, err := strconv.Atoi(strings.TrimSpace(path[i+1 : i+end]))
			if err != nil || index < 0 {
				return "", false
			}
			items, ok := current.([]any)
			if !ok || index >= len(items) {
				return "", false
			}
			current = items[index]
			i += end + 1
		default:
			j := i
			for j < len(path) && path[j] != '.' && path[j] != '[' {
				j++
			}
			key := path[i:j]
			if key == "" {
				return "", false
			}
			object, ok := current.(map[string]any)
			if !ok {
				return "", false
			}
			next, exists := object[key]
			if !exists {
				return "", false
			}
			current = next
			i = j
		}
	}
	text, ok := businessJSONScalar(current)
	if !ok {
		return "", false
	}
	if len([]rune(text)) > 512 {
		text = string([]rune(text)[:512])
	}
	return text, true
}

func businessJSONScalar(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(v), true
	default:
		return "", false
	}
}

func businessValueString(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

// compareBusinessObservationsEnhanced keeps the legacy status/preview
// comparison and adds a conservative object-ownership verdict. It never
// creates a finding.
func compareBusinessObservationsEnhanced(observations []businessObservation, expected string, controls businessControls) map[string]any {
	legacyInputs := make([]map[string]any, 0, len(observations))
	for _, obs := range observations {
		item := map[string]any{"label": obs.label, "status": obs.status, "body_preview": obs.bodyPreview, "body_sha256": obs.bodyHash}
		if obs.error != "" {
			item["error"] = obs.error
		}
		legacyInputs = append(legacyInputs, item)
	}
	out := compareBusinessObservations(legacyInputs, expected)

	missing := []string{}
	out["verdict"] = "unassessed"
	out["reason"] = ""
	out["missing"] = missing
	out["positive_control"] = false
	out["negative_control_denied"] = false
	out["variable"] = businessProbeVariable(controls.group)
	objectFields := map[string]string{}
	if controls.objectField != "" {
		objectFields["object_field"] = controls.objectField
	}
	if controls.ownerField != "" {
		objectFields["owner_field"] = controls.ownerField
	}
	if controls.tenantField != "" {
		objectFields["tenant_field"] = controls.tenantField
	}
	out["object_fields"] = objectFields

	ownerLabel := strings.TrimSpace(controls.ownerLabel)
	denyLabel := strings.TrimSpace(controls.denyLabel)
	if ownerLabel == "" && len(observations) > 0 {
		ownerLabel = strings.TrimSpace(observations[0].label)
	}
	if denyLabel == "" && len(observations) > 0 {
		denyLabel = strings.TrimSpace(observations[len(observations)-1].label)
	}
	expectedObjectID := strings.TrimSpace(controls.expectedObjectID)
	owner, deny := findBusinessObservation(observations, ownerLabel), findBusinessObservation(observations, denyLabel)
	if expectedObjectID == "" && owner != nil {
		expectedObjectID = owner.expectedObjectID
	}
	out["controls"] = map[string]any{
		"owner_label": ownerLabel, "deny_label": denyLabel, "expected_object_id": expectedObjectID,
	}
	declaredVariable := businessProbeVariable(controls.group)
	variable := declaredVariable
	variableSource := "declared"
	changes := []string{}
	if owner != nil && deny != nil {
		changes = businessVariableChanges(*owner, *deny)
		if len(changes) == 1 {
			variable, variableSource = changes[0], "observed"
		} else if len(changes) > 1 {
			variable, variableSource = "multiple", "observed"
		}
	}
	out["variable"] = variable
	out["variable_source"] = variableSource
	out["variable_control"] = len(changes) == 1
	out["variable_changes"] = changes

	for _, obs := range observations {
		label := obs.label
		if label == "" {
			label = "(未命名)"
		}
		if obs.error != "" {
			missing = append(missing, label+"：请求失败或缺少有效响应（"+obs.error+"）")
			continue
		}
		if obs.status < 200 || obs.status > 599 {
			missing = append(missing, label+"：HTTP 状态 "+strconv.Itoa(obs.status)+" 不在 2xx-5xx")
		}
	}
	if ownerLabel == "" || owner == nil {
		missing = append(missing, "owner control")
	}
	if denyLabel == "" || deny == nil {
		missing = append(missing, "deny control")
	}
	if owner != nil && deny != nil && ownerLabel == denyLabel {
		missing = append(missing, "deny control（正负对照使用了同一个 case）")
	}
	if len(missing) > 0 {
		out["missing"] = missing
		out["reason"] = "缺少可用的正/负对照或有效响应，对象归属无法评估"
		return out
	}

	if reason := businessTruncatedControlMissing(*owner, *deny, controls); reason != "" {
		missing = append(missing, reason)
		out["missing"] = missing
		out["reason"] = "关键对照响应被截断且缺少对象字段，对象归属无法评估"
		return out
	}
	if owner.status < 200 || owner.status > 299 {
		out["reason"] = "拥有者正对照请求未成功（HTTP " + strconv.Itoa(owner.status) + "），测试环境不成立"
		out["missing"] = []string{"owner control status"}
		return out
	}
	if !businessPositiveControl(*owner, controls, expectedObjectID) {
		out["reason"] = "拥有者正对照成功，但响应缺少可确认的对象 id、owner 或 tenant 字段"
		out["missing"] = []string{"owner control object fields"}
		return out
	}
	out["positive_control"] = true

	positiveID := businessPositiveObjectID(*owner, controls, expectedObjectID)
	switch {
	case deny.status == 401 || deny.status == 403 || deny.status == 404:
		out["verdict"] = "control_consistent"
		out["negative_control_denied"] = true
		out["reason"] = "负对照被拒绝（HTTP " + strconv.Itoa(deny.status) + "），正对照成功"
	case deny.status >= 200 && deny.status <= 299:
		if controls.objectField != "" {
			if value := deny.fields[controls.objectField]; value != "" && positiveID != "" && value == positiveID {
				out["verdict"] = "unauthorized_access_observed"
				out["reason"] = "负对照以成功状态返回了正对照的对象 " + value
				return out
			}
		}
		if matched, field := businessSharedOwnership(*owner, *deny, controls); matched {
			out["verdict"] = "unauthorized_access_observed"
			out["reason"] = "负对照以成功状态返回了正对照的 " + field + "：" + deny.fields[field]
			return out
		}
		out["verdict"] = "not_proven"
		out["reason"] = "负对照请求成功，但响应缺少可确认的对象、owner 或 tenant 字段，或值与正对照不同"
	default:
		out["reason"] = "负对照返回 HTTP " + strconv.Itoa(deny.status) + "，无法判断是拒绝还是越权"
		out["missing"] = []string{"deny control status"}
	}
	return out
}

func findBusinessObservation(observations []businessObservation, label string) *businessObservation {
	label = strings.TrimSpace(label)
	if label == "" {
		return nil
	}
	for i := range observations {
		if strings.TrimSpace(observations[i].label) == label {
			return &observations[i]
		}
	}
	for i := range observations {
		if strings.EqualFold(strings.TrimSpace(observations[i].label), label) {
			return &observations[i]
		}
	}
	return nil
}

func businessPositiveControl(owner businessObservation, controls businessControls, expectedObjectID string) bool {
	value := ""
	if controls.objectField != "" {
		value = owner.fields[controls.objectField]
		if expectedObjectID != "" && value != "" && value != expectedObjectID {
			return false
		}
	}
	if owner.expectedOwner != "" && controls.ownerField != "" {
		if observed := owner.fields[controls.ownerField]; observed != "" && observed != owner.expectedOwner {
			return false
		}
	}
	if owner.expectedTenant != "" && controls.tenantField != "" {
		if observed := owner.fields[controls.tenantField]; observed != "" && observed != owner.expectedTenant {
			return false
		}
	}
	if controls.objectField == "" {
		return true
	}
	if value != "" {
		return true
	}
	if controls.ownerField != "" && owner.fields[controls.ownerField] != "" {
		return true
	}
	return controls.tenantField != "" && owner.fields[controls.tenantField] != ""
}

func businessPositiveObjectID(owner businessObservation, controls businessControls, expectedObjectID string) string {
	if controls.objectField != "" {
		if value := owner.fields[controls.objectField]; value != "" {
			return value
		}
	}
	return expectedObjectID
}

func businessSharedOwnership(owner, deny businessObservation, controls businessControls) (bool, string) {
	if controls.ownerField != "" {
		positive := owner.fields[controls.ownerField]
		if positive != "" && deny.fields[controls.ownerField] == positive {
			return true, controls.ownerField
		}
	}
	if controls.tenantField != "" {
		positive := owner.fields[controls.tenantField]
		if positive != "" && deny.fields[controls.tenantField] == positive {
			return true, controls.tenantField
		}
	}
	return false, ""
}

func businessTruncatedControlMissing(owner, deny businessObservation, controls businessControls) string {
	for _, control := range []struct {
		name string
		obs  businessObservation
	}{{"owner control", owner}, {"deny control", deny}} {
		if !control.obs.bodyTruncated {
			continue
		}
		for _, field := range []string{controls.objectField, controls.ownerField, controls.tenantField} {
			field = strings.TrimSpace(field)
			if field == "" {
				continue
			}
			if _, ok := control.obs.fields[field]; !ok {
				return control.name + "：响应截断且缺少字段 " + field
			}
		}
	}
	return ""
}

// businessVariableChanges names the request attributes that differ between the
// positive and negative control. A single change is the controlled variable; two
// or more mean the comparison changed more than one condition at once.
func businessVariableChanges(owner, deny businessObservation) []string {
	out := make([]string, 0, 6)
	add := func(name string, changed bool) {
		if changed {
			out = append(out, name)
		}
	}
	add("method", owner.method != deny.method)
	add("entrypoint", owner.url != deny.url)
	add("headers", owner.headers != deny.headers)
	add("request_body", owner.body != deny.body)
	identityChanged := owner.credentialID != deny.credentialID
	if owner.sessionSet || deny.sessionSet {
		identityChanged = identityChanged || owner.session != deny.session
	}
	add("identity", identityChanged)
	return out
}

// businessProbeSession keeps different case labels in different cookie jars
// unless the caller names a session explicitly. Sharing the default jar across
// A/B would let the second request inherit the first identity's cookies and
// invalidate the comparison.
func businessProbeSession(label, explicit string) (string, bool) {
	explicit = strings.TrimSpace(explicit)
	if explicit != "" {
		return explicit, true
	}
	label = strings.TrimSpace(label)
	if label == "" {
		return "default", false
	}
	sum := sha256.Sum256([]byte(label))
	return fmt.Sprintf("bp-%x", sum[:6]), false
}

func businessProbeVariable(group string) string {
	switch strings.ToLower(strings.TrimSpace(group)) {
	case "identity", "bfla", "tenant", "entrypoint", "state", "race":
		group = strings.ToLower(strings.TrimSpace(group))
		if group == "bfla" {
			return "identity"
		}
		return group
	default:
		return strings.TrimSpace(group)
	}
}

func compareBusinessObservations(observations []map[string]any, expected string) map[string]any {
	out := map[string]any{"different": false, "matched": nil}
	if len(observations) < 2 {
		return out
	}
	for _, obs := range observations {
		if _, failed := obs["error"]; failed {
			// A request that did not produce an HTTP response cannot support a
			// difference or a status expectation; the comparison is unassessed.
			out["different"] = nil
			return out
		}
	}
	statuses := make([]int, 0, len(observations))
	bodies := make([]string, 0, len(observations))
	for _, obs := range observations {
		status, _ := obs["status"].(int)
		statuses = append(statuses, status)
		body, _ := obs["body_preview"].(string)
		if hash, _ := obs["body_sha256"].(string); hash != "" {
			body = "sha256:" + hash
		}
		bodies = append(bodies, body)
	}
	different := false
	for i := 1; i < len(statuses); i++ {
		if statuses[i] != statuses[0] || bodies[i] != bodies[0] {
			different = true
			break
		}
	}
	out["different"] = different
	expected = strings.TrimSpace(strings.ToLower(expected))
	switch {
	case expected == "different":
		out["matched"] = different
	case strings.HasPrefix(expected, "status:"):
		want := strings.TrimPrefix(expected, "status:")
		matched := true
		for _, status := range statuses {
			if fmt.Sprint(status) != want {
				matched = false
				break
			}
		}
		out["matched"] = matched
	case expected == "":
		out["matched"] = nil
	default:
		out["matched"] = nil
	}
	return out
}

func appendUniqueString(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}
