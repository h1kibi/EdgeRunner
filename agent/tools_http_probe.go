package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// httpProbeObservation is the parsed result of one http_request call. The
// structured probes (upload_probe, injection_probe) share it so status, timing,
// body fingerprint and evidence references are read the same way.
type httpProbeObservation struct {
	Label        string
	Status       int
	Location     string
	ElapsedMS    int64
	BodyPreview  string
	Body         string
	BodyHash     string
	BodyLength   int
	Truncated    bool
	ArtifactRef  string
	TrafficRef   string
	Error        string
	EvidenceRefs []string
}

var (
	httpProbeStatusPattern   = regexp.MustCompile(`(?m)^HTTP\s+([0-9]{3})\b`)
	httpProbeLocationPattern = regexp.MustCompile(`(?m)^location:\s*(.+?)\s*$`)
	httpProbeElapsedPattern  = regexp.MustCompile(`(?m)^elapsed_ms:\s*([0-9]+)`)
	httpProbeArtifactPattern = regexp.MustCompile(`(?m)^artifact_path:\s*(.+?)\s*$`)
	httpProbeTrafficPattern  = regexp.MustCompile(`traffic:([0-9]+)`)
)

// callHTTPProbe executes one request through the existing http_request tool,
// keeping its proxy, cookie jar, credential injection, egress check, defense
// pacing and emergency-stop behavior identical to a direct http_request call.
func (t *ToolSet) callHTTPProbe(ctx context.Context, payload map[string]any, label string) httpProbeObservation {
	obs := httpProbeObservation{Label: label}
	raw, err := json.Marshal(payload)
	if err != nil {
		obs.Error = "构造请求失败"
		return obs
	}
	res, callErr := t.httpRequest().Call(ctx, raw, nil)
	text := strings.TrimSpace(res.Flatten())
	if callErr != nil {
		obs.Error = truncateRunes(strings.TrimSpace(callErr.Error()), 300)
		if text != "" {
			obs.Error += "；" + truncateRunes(text, 300)
		}
		return obs
	}
	if res.IsError {
		obs.Error = truncateRunes(text, 300)
		if obs.Error == "" {
			obs.Error = "http_request返回错误"
		}
		return obs
	}
	if m := httpProbeStatusPattern.FindStringSubmatch(text); len(m) == 2 {
		obs.Status, _ = strconv.Atoi(m[1])
	}
	if obs.Status < 100 || obs.Status > 599 {
		obs.Error = truncateRunes(text, 300)
		if obs.Error == "" {
			obs.Error = "缺少有效 HTTP响应状态"
		}
		return obs
	}
	if m := httpProbeLocationPattern.FindStringSubmatch(text); len(m) == 2 {
		obs.Location = strings.TrimSpace(m[1])
	}
	if m := httpProbeElapsedPattern.FindStringSubmatch(text); len(m) == 2 {
		obs.ElapsedMS, _ = strconv.ParseInt(m[1], 10, 64)
	}
	if m := httpProbeTrafficPattern.FindStringSubmatch(text); len(m) == 2 {
		obs.TrafficRef = "traffic:" + m[1]
	}
	if m := httpProbeArtifactPattern.FindStringSubmatch(text); len(m) == 2 {
		obs.ArtifactRef = "artifact:" + strings.TrimSpace(m[1])
		obs.EvidenceRefs = appendUniqueString(obs.EvidenceRefs, obs.ArtifactRef)
	}
	body := ""
	if idx := strings.Index(text, "body:\n"); idx >= 0 {
		body = text[idx+len("body:\n"):]
	}
	if marker := strings.Index(body, "\n[body truncated"); marker >= 0 {
		obs.Truncated = true
		body = body[:marker]
	}
	obs.Body = body
	obs.BodyLength = len(body)
	obs.BodyPreview = truncateRunes(strings.TrimSpace(body), 240)
	sum := sha256.Sum256([]byte(body))
	obs.BodyHash = hex.EncodeToString(sum[:])
	if len(t.artifactRoots) > 0 {
		if name, err := writeBusinessProbeArtifact(t.artifactRoots[0], label, text); err == nil && name != "" {
			obs.ArtifactRef = "artifact:" + name
		}
	}
	for _, ref := range []string{obs.TrafficRef, obs.ArtifactRef} {
		if ref != "" {
			obs.EvidenceRefs = appendUniqueString(obs.EvidenceRefs, ref)
		}
	}
	return obs
}

func (o httpProbeObservation) output() map[string]any {
	out := map[string]any{
		"label": o.Label, "status": o.Status, "elapsed_ms": o.ElapsedMS,
		"body_preview": o.BodyPreview, "body_sha256": o.BodyHash,
		"body_length": o.BodyLength, "truncated": o.Truncated,
		"evidence_refs": o.EvidenceRefs,
	}
	if o.Location != "" {
		out["location"] = o.Location
	}
	if o.Error != "" {
		out["error"] = o.Error
	}
	return out
}

// multipartUploadBody builds one multipart/form-data body. Extra fields are
// written before the file part so a target that stores fields and then the file
// sees a deterministic order.
func multipartUploadBody(boundary, field, filename, contentType string, content []byte, extra map[string]string) ([]byte, error) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.SetBoundary(boundary); err != nil {
		return nil, err
	}
	for _, key := range sortedStringKeys(extra) {
		value := extra[key]
		if key == field || key == "" {
			continue
		}
		if err := writer.WriteField(key, value); err != nil {
			return nil, err
		}
	}
	header := make(textproto.MIMEHeader)
	header.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{
		"name": field, "filename": filename,
	}))
	if contentType != "" {
		header.Set("Content-Type", contentType)
	}
	part, err := writer.CreatePart(header)
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(content); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return body.Bytes(), nil
}

// uploadLandingCandidates derives common readable locations from the upload
// endpoint and the uploaded filename. It never invents a different origin.
func uploadLandingCandidates(target *url.URL, filename string) []string {
	name := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(filename), "\\", "/"), "./")
	name = strings.TrimLeft(name, "/")
	if name == "" {
		return nil
	}
	origin := &url.URL{Scheme: target.Scheme, Host: target.Host}
	base := strings.TrimSuffix(target.EscapedPath(), "/")
	if base == "" {
		base = ""
	}
	paths := []string{
		base + "/" + name,
		base + "/uploads/" + name,
		base + "/files/" + name,
		"/uploads/" + name,
		"/files/" + name,
		"/static/" + name,
	}
	out := make([]string, 0, len(paths))
	seen := map[string]bool{}
	for _, path := range paths {
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		u := *origin
		u.Path = path
		out = append(out, u.String())
	}
	return out
}

func maskUploadContent(content []byte, limit int) string {
	text := strings.TrimSpace(string(content))
	if len(text) > limit {
		return truncateRunes(text, limit)
	}
	return text
}

func uploadContentHash(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func sortedStringKeys(values map[string]string) []string {
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
