package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// upload_probe sends one real multipart upload through http_request, looks for
// readable landing paths, and registers the created file in task_channels. It
// does not create a finding: a2xx upload response only proves the endpoint
// accepted the request, not that an arbitrary file write succeeded.
func (t *ToolSet) uploadProbe() actool.CoreTool {
	return writeTool("upload_probe",
		"向文件上传端点发送一次真实 multipart上传，复用 http_request的代理、Cookie会话、凭据注入与出站门禁，返回上传状态、Location、响应特征、常见落地路径探测与证据引用；上传被接受时自动把目标侧文件登记到 task_channels（kind=bridge_file，cleanup_required=true，带清理方法）。上传成功不等于任意文件写入成立：需要结合落地路径能否访问、内容类型校验、解析/执行结果判断。不自动生成 finding。",
		obj(map[string]any{
			"url":               str("上传端点完整 URL，必须 http://或 https://开头"),
			"field":             str("文件字段名，默认 file"),
			"filename":          str("上传文件名，默认 artex-upload-probe.txt；可带路径片段用于测试文件名处理"),
			"content_type":      str("文件部分的 Content-Type，默认 text/plain"),
			"content":           str("测试文件内容；省略时写入唯一标记文本"),
			"method":            map[string]any{"type": "string", "enum": []string{"POST", "PUT"}, "default": "POST", "description": "上传方法，默认 POST；PUT用于直接写入型端点"},
			"extra_fields":      map[string]any{"type": "object", "description": "额外表单字段（multipart时写在文件字段之前）"},
			"headers":           map[string]any{"type": "object", "description": "附加请求头"},
			"session":           str("Cookie会话名，默认 upload-probe；与模型其他请求隔离，避免覆盖登录态"),
			"credential_id":     idp("可选：任务凭据 id，由 http_request解密后注入请求头"),
			"credential_header": str("凭据注入的请求头名，默认使用凭据登记的 header_name"),
			"pivot":             str("跳板名称（可选）"),
			"timeout_sec":       intp("单次请求超时秒数，默认15，最大60"),
			"insecure_tls":      boolp("是否跳过 TLS证书校验"),
			"probe_paths":       map[string]any{"type": "boolean", "default": true, "description": "上传后是否 GET探测常见落地路径，默认 true"},
			"landing_paths":     map[string]any{"type": "array", "items": str("候选访问路径或完整 URL"), "description": "可选：自定义落地路径；省略时按端点目录与文件名推导"},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL              string            `json:"url"`
				Field            string            `json:"field"`
				Filename         string            `json:"filename"`
				ContentType      string            `json:"content_type"`
				Content          string            `json:"content"`
				Method           string            `json:"method"`
				ExtraFields      map[string]string `json:"extra_fields"`
				Headers          map[string]any    `json:"headers"`
				Session          string            `json:"session"`
				CredentialID     int64             `json:"credential_id"`
				CredentialHeader string            `json:"credential_header"`
				Pivot            string            `json:"pivot"`
				TimeoutSec       int               `json:"timeout_sec"`
				InsecureTLS      bool              `json:"insecure_tls"`
				ProbePaths       *bool             `json:"probe_paths"`
				LandingPaths     []string          `json:"landing_paths"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("upload_probe参数不是合法 JSON：" + err.Error()), nil
			}
			target, err := parseHTTPURL(strings.TrimSpace(a.URL))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			field := strings.TrimSpace(a.Field)
			if field == "" {
				field = "file"
			}
			filename := sanitizeUploadFilename(strings.TrimSpace(a.Filename))
			if filename == "" {
				filename = "artex-upload-probe.txt"
			}
			contentType := strings.TrimSpace(a.ContentType)
			if contentType == "" {
				contentType = "text/plain"
			}
			content := a.Content
			if content == "" {
				content = "EdgeRunner upload probe " + structuredProbeNonce() + "\n"
			}
			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = "POST"
			}
			if method != "POST" && method != "PUT" {
				return actool.Errorf("method只能是 POST或 PUT"), nil
			}
			session := sanitizeSession(a.Session)
			if session == "" || session == "none" {
				session = "upload-probe"
			}
			headers := map[string]any{}
			for key, value := range a.Headers {
				headers[key] = value
			}
			var body []byte
			if method == "PUT" {
				// A direct-write endpoint receives the raw object; a multipart
				// wrapper would change the bytes the target stores.
				body = []byte(content)
				headers["Content-Type"] = contentType
			} else {
				boundary := "----ARTEXBoundary" + structuredProbeNonce()
				body, err = multipartUploadBody(boundary, field, filename, contentType, []byte(content), a.ExtraFields)
				if err != nil {
					return actool.Errorf("构造 multipart请求体失败：" + err.Error()), nil
				}
				headers["Content-Type"] = "multipart/form-data; boundary=" + boundary
			}
			payload := map[string]any{
				"url": target.String(), "method": method, "headers": headers,
				"body": string(body), "session": session, "timeout_sec": a.TimeoutSec,
				"pivot": strings.TrimSpace(a.Pivot), "insecure_tls": a.InsecureTLS,
			}
			if a.CredentialID > 0 {
				payload["credential_id"] = a.CredentialID
			}
			if header := strings.TrimSpace(a.CredentialHeader); header != "" {
				payload["credential_header"] = header
			}
			upload := t.callHTTPProbe(ctx, payload, "upload-"+filename)

			probePaths := true
			if a.ProbePaths != nil {
				probePaths = *a.ProbePaths
			}
			landingPaths := make([]string, 0, len(a.LandingPaths)+6)
			for _, raw := range a.LandingPaths {
				if path := strings.TrimSpace(raw); path != "" {
					landingPaths = append(landingPaths, path)
				}
			}
			if len(landingPaths) == 0 && probePaths {
				landingPaths = uploadLandingCandidates(target, filename)
			}
			landing := make([]map[string]any, 0, len(landingPaths))
			readableContent := ""
			for _, path := range landingPaths {
				probeURL := path
				if !strings.HasPrefix(probeURL, "http://") && !strings.HasPrefix(probeURL, "https://") {
					base := *target
					if pu, err := url.Parse(path); err == nil {
						pu.Scheme = base.Scheme
						pu.Host = base.Host
						probeURL = pu.String()
					}
				}
				probePayload := map[string]any{
					"url": probeURL, "method": "GET", "session": session,
					"timeout_sec": a.TimeoutSec, "pivot": strings.TrimSpace(a.Pivot),
					"insecure_tls": a.InsecureTLS,
				}
				if a.CredentialID > 0 {
					probePayload["credential_id"] = a.CredentialID
					if header := strings.TrimSpace(a.CredentialHeader); header != "" {
						probePayload["credential_header"] = header
					}
				}
				obs := t.callHTTPProbe(ctx, probePayload, "upload-check")
				entry := map[string]any{
					"url": probeURL, "status": obs.Status, "body_length": obs.BodyLength,
					"body_sha256": obs.BodyHash, "evidence_refs": obs.EvidenceRefs,
				}
				if obs.Location != "" {
					entry["location"] = obs.Location
				}
				if obs.Error != "" {
					entry["error"] = obs.Error
					landing = append(landing, entry)
					continue
				}
				if obs.Status >= 200 && obs.Status < 300 {
					entry["readable"] = true
					if !obs.Truncated && obs.BodyHash == uploadContentHash([]byte(content)) {
						entry["content_matches_uploaded"] = true
						if readableContent == "" {
							readableContent = probeURL
						}
					}
				}
				landing = append(landing, entry)
			}

			accepted := upload.Status >= 200 && upload.Status < 400
			verdict := "not_proven"
			if upload.Error != "" {
				verdict = "unassessed"
			} else if !accepted {
				verdict = "control_consistent"
			}
			out := map[string]any{
				"dimension":       DimensionUpload,
				"url":             target.String(),
				"filename":        filename,
				"field":           field,
				"content_type":    contentType,
				"content_sha256":  uploadContentHash([]byte(content)),
				"content_preview": maskUploadContent([]byte(content), 200),
				"upload":          upload.output(),
				"accepted":        accepted,
				"landing_paths":   landing,
				"verdict":         verdict,
				"impact":          "需结合落地路径可访问性、类型校验与解析/执行结果判断；上传成功不等于任意文件写入成立",
				"next_step":       "访问落地路径确认内容可控且未被类型校验拦截；确认影响后用 report_finding记录，附 artifact/traffic证据",
				"note":            "upload_probe只执行一次真实上传与落地探测，不自动生成 finding",
			}
			out["evidence_refs"] = upload.EvidenceRefs
			if readableContent != "" {
				out["readable_content_url"] = readableContent
			}

			if accepted || readableContent != "" {
				name := uploadChannelName(target, filename)
				channel, deduped, cerr := t.registerToolChannel(db.TaskChannel{
					Kind: "bridge_file", Name: name, State: "active",
					Location: target.String(), Capabilities: []string{"file_upload"},
					CleanupRequired: true,
					CleanupNote:     "删除目标侧文件 " + target.String() + "上传的 " + filename + "；若目标改名或转存，先按落地路径确认实际位置",
				}, "upload_probe上传验证："+target.String())
				switch {
				case cerr != nil:
					log.Printf("[upload_probe]登记清理台账失败 task_id=%d url=%s: %v", t.taskID, target.String(), cerr)
					out["channel_registered"] = false
					out["channel_error"] = cerr.Error()
				default:
					out["channel_registered"] = true
					out["channel_deduplicated"] = deduped
					out["channel"] = channel
					out["cleanup_required"] = channel.CleanupRequired
				}
			}
			return jsonResult(out)
		})
}

// sanitizeUploadFilename removes characters that cannot travel in a
// Content-Disposition filename. Path traversal segments are intentionally kept:
// they are part of what the upload endpoint's filename handling is being tested
// for.
func sanitizeUploadFilename(name string) string {
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "\r", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\x00", "")
	return name
}

// structuredProbeNonce returns a short unique token for multipart boundaries,
// temporary file names and background log names.
func structuredProbeNonce() string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}

// uploadChannelName is stable per target endpoint and filename so a repeated
// probe of the same upload does not grow the cleanup ledger.
func uploadChannelName(target *url.URL, filename string) string {
	host := target.Host
	if host == "" {
		host = target.Hostname()
	}
	name := host + target.EscapedPath() + "#" + filename
	if len([]rune(name)) > 240 {
		name = string([]rune(name)[:240])
	}
	return name
}
