package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type zipEntry struct {
	name    string
	content []byte
}

func writeEvidenceZipEntries(t *testing.T, manifest map[string]any, entries map[string][]byte) string {
	t.Helper()
	return writeEvidenceZipAt(t, "evidence/1/1/", manifest, entries)
}

func writeEvidenceZipAt(t *testing.T, prefix string, manifest map[string]any, entries map[string][]byte) string {
	t.Helper()
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	sequence := []zipEntry{{name: prefix + "manifest.json", content: raw}}
	for name, content := range entries {
		sequence = append(sequence, zipEntry{name: name, content: content})
	}
	return writeEvidenceZipSequence(t, sequence)
}

func writeEvidenceZipSequence(t *testing.T, entries []zipEntry) string {
	t.Helper()
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "evidence.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, entry := range entries {
		w, err := zw.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(entry.content); err != nil {
			t.Fatal(err)
		}
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	return zipPath
}

func sha256Hex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func manifestFor(body []byte) map[string]any {
	hash := sha256Hex(body)
	return map[string]any{
		"format": "artex-evidence/v1",
		"binding": map[string]any{
			"id": "1", "finding_id": "1", "snapshot_id": "snap-1",
			"snapshot": map[string]any{"id": "snap-1", "req_hash": hash, "resp_hash": hash},
		},
		"sha256": map[string]string{"request": hash, "response": hash},
	}
}

func httpMessage(head string, body []byte) []byte {
	message := []byte(head + "\n\n")
	return append(message, body...)
}

func manifestV2For(requestHTTP, responseHTTP, body []byte) map[string]any {
	hash := sha256Hex(body)
	return map[string]any{
		"format": "artex-evidence/v2",
		"binding": map[string]any{
			"id": "1", "finding_id": "1", "snapshot_id": "snap-1",
			"snapshot": map[string]any{"id": "snap-1", "req_hash": hash, "resp_hash": hash},
		},
		"sha256": map[string]string{"request": hash, "response": hash},
		"http_sha256": map[string]string{
			"request":  sha256Hex(requestHTTP),
			"response": sha256Hex(responseHTTP),
		},
	}
}

func manifestV3For(original, redacted, requestHTTP, responseHTTP []byte) map[string]any {
	originalHash := sha256Hex(original)
	redactedHash := sha256Hex(redacted)
	return map[string]any{
		"format":           "artex-evidence/v3",
		"redacted":         true,
		"redaction_loaded": true,
		"binding": map[string]any{
			"id": "1", "finding_id": "1", "snapshot_id": "snap-1",
			"snapshot": map[string]any{"id": "snap-1", "req_hash": originalHash, "resp_hash": originalHash},
		},
		"sha256":          map[string]string{"request": redactedHash, "response": redactedHash},
		"original_sha256": map[string]string{"request": originalHash, "response": originalHash},
		"http_sha256": map[string]string{
			"request":  sha256Hex(requestHTTP),
			"response": sha256Hex(responseHTTP),
		},
	}
}

func evidenceEntries(requestHTTP, responseHTTP, requestBody, responseBody []byte) map[string][]byte {
	return map[string][]byte{
		"evidence/1/1/request.http":  requestHTTP,
		"evidence/1/1/request.bin":   requestBody,
		"evidence/1/1/response.http": responseHTTP,
		"evidence/1/1/response.bin":  responseBody,
	}
}

func TestVerifyEvidenceZip(t *testing.T) {
	body := []byte("proof")
	requestHTTP := httpMessage("POST /login HTTP/1.1\r\nHost: evidence.local", body)
	responseHTTP := httpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain", body)
	zipPath := writeEvidenceZipEntries(t, manifestV2For(requestHTTP, responseHTTP, body),
		evidenceEntries(requestHTTP, responseHTTP, body, body))
	summary, err := verify(zipPath, verifyOptions{})
	if err != nil || summary.Manifests != 1 || summary.LegacyV1 != 0 {
		t.Fatalf("verify=%+v err=%v", summary, err)
	}
}

func TestVerifyV3RedactedEvidence(t *testing.T) {
	original := []byte("token=secret")
	redacted := []byte("token=[redacted]")
	requestHTTP := httpMessage("POST /login HTTP/1.1\r\nCookie: [redacted]", redacted)
	responseHTTP := httpMessage("HTTP/1.1 200 OK\r\nSet-Cookie: [redacted]", redacted)
	zipPath := writeEvidenceZipEntries(t, manifestV3For(original, redacted, requestHTTP, responseHTTP),
		evidenceEntries(requestHTTP, responseHTTP, redacted, redacted))
	summary, err := verify(zipPath, verifyOptions{})
	if err != nil || summary.Manifests != 1 {
		t.Fatalf("verify=%+v err=%v", summary, err)
	}
}

func TestVerifyV3RequiresRedactedMarker(t *testing.T) {
	body := []byte("proof")
	httpBody := httpMessage("HTTP/1.1 200 OK", body)
	manifest := manifestV3For(body, body, httpBody, httpBody)
	manifest["redacted"] = false
	zipPath := writeEvidenceZipEntries(t, manifest, evidenceEntries(httpBody, httpBody, body, body))
	if _, err := verify(zipPath, verifyOptions{}); err == nil || !strings.Contains(err.Error(), "not marked redacted") {
		t.Fatalf("verify err = %v, want redacted-marker failure", err)
	}
}

func TestVerifyRejectsIncompleteOrInconsistentEvidence(t *testing.T) {
	body := []byte("HTTP/1.1 200 OK\r\n\r\nproof")
	requestHTTP := []byte("POST /login HTTP/1.1\r\n\r\nproof")
	responseHTTP := body

	missingBinding := manifestV2For(requestHTTP, responseHTTP, body)
	missingBinding["binding"] = map[string]any{"id": "1"}
	if _, err := verify(writeEvidenceZipEntries(t, missingBinding,
		evidenceEntries(requestHTTP, responseHTTP, body, body)), verifyOptions{}); err == nil {
		t.Fatal("manifest without snapshot identity was accepted")
	}

	missingResponse := manifestV2For(requestHTTP, responseHTTP, body)
	entries := evidenceEntries(requestHTTP, responseHTTP, body, body)
	delete(entries, "evidence/1/1/response.bin")
	if _, err := verify(writeEvidenceZipEntries(t, missingResponse, entries), verifyOptions{}); err == nil {
		t.Fatal("manifest without response body was accepted")
	}

	badHash := manifestV2For(requestHTTP, responseHTTP, body)
	badHash["sha256"] = map[string]string{"request": "00", "response": "00"}
	if _, err := verify(writeEvidenceZipEntries(t, badHash,
		evidenceEntries(requestHTTP, responseHTTP, body, body)), verifyOptions{}); err == nil {
		t.Fatal("sha256 mismatch was accepted")
	}
}

func TestVerifyRequiresSnapshotToMatchManifest(t *testing.T) {
	body := []byte("proof")
	requestHTTP := httpMessage("POST /login HTTP/1.1\r\nHost: evidence.local", body)
	responseHTTP := httpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain", body)
	for name, mutate := range map[string]func(map[string]any){
		"missing request hash": func(m map[string]any) {
			m["binding"].(map[string]any)["snapshot"].(map[string]any)["req_hash"] = ""
		},
		"missing response hash": func(m map[string]any) {
			m["binding"].(map[string]any)["snapshot"].(map[string]any)["resp_hash"] = ""
		},
		"request hash disagrees": func(m map[string]any) {
			m["binding"].(map[string]any)["snapshot"].(map[string]any)["req_hash"] = "00"
		},
		"snapshot id disagrees": func(m map[string]any) {
			m["binding"].(map[string]any)["snapshot"].(map[string]any)["id"] = "snap-2"
		},
	} {
		t.Run(name, func(t *testing.T) {
			manifest := manifestV2For(requestHTTP, responseHTTP, body)
			mutate(manifest)
			zipPath := writeEvidenceZipEntries(t, manifest,
				evidenceEntries(requestHTTP, responseHTTP, body, body))
			if _, err := verify(zipPath, verifyOptions{}); err == nil || !strings.Contains(err.Error(), "snapshot") && !strings.Contains(err.Error(), "binding") {
				t.Fatalf("verify err = %v, want snapshot/binding consistency failure", err)
			}
		})
	}
}

func TestVerifyRejectsManifestOutsideItsBindingPath(t *testing.T) {
	body := []byte("proof")
	requestHTTP := httpMessage("POST /login HTTP/1.1\r\nHost: evidence.local", body)
	responseHTTP := httpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain", body)
	manifest := manifestV2For(requestHTTP, responseHTTP, body)
	entries := map[string][]byte{
		"evidence/2/1/request.http":  requestHTTP,
		"evidence/2/1/request.bin":   body,
		"evidence/2/1/response.http": responseHTTP,
		"evidence/2/1/response.bin":  body,
	}
	if _, err := verify(writeEvidenceZipAt(t, "evidence/2/1/", manifest, entries), verifyOptions{}); err == nil || !strings.Contains(err.Error(), "disagree with export path") {
		t.Fatalf("moved manifest err = %v, want binding/path mismatch", err)
	}
}

func TestVerifyRejectsDuplicateZipPathsAfterNormalization(t *testing.T) {
	body := []byte("proof")
	requestHTTP := httpMessage("POST /login HTTP/1.1\r\nHost: evidence.local", body)
	responseHTTP := httpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain", body)
	manifest := manifestV2For(requestHTTP, responseHTTP, body)
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	base := []zipEntry{
		{name: "evidence/1/1/manifest.json", content: raw},
		{name: "evidence/1/1/request.http", content: requestHTTP},
		{name: "evidence/1/1/request.bin", content: body},
		{name: "evidence/1/1/response.http", content: responseHTTP},
		{name: "evidence/1/1/response.bin", content: body},
	}
	for name, duplicate := range map[string]string{
		"dot segment":    "evidence/1/1/./request.bin",
		"parent segment": "evidence/1/1/x/../request.bin",
		"backslash":      "evidence\\1\\1\\response.bin",
	} {
		t.Run(name, func(t *testing.T) {
			entries := append(append([]zipEntry{}, base...), zipEntry{name: duplicate, content: body})
			if _, err := verify(writeEvidenceZipSequence(t, entries), verifyOptions{}); err == nil || !strings.Contains(err.Error(), "duplicate ZIP entry") {
				t.Fatalf("verify err = %v, want duplicate path rejection", err)
			}
		})
	}
}

func TestVerifyRejectsHTTPContentThatDoesNotCarryTheHashedBody(t *testing.T) {
	body := []byte("HTTP/1.1 200 OK\r\n\r\nproof")
	requestHTTP := httpMessage("POST /login HTTP/1.1\r\nHost: evidence.local", body)
	responseHTTP := httpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain", body)
	for name, httpContent := range map[string][]byte{
		"replaced body": []byte("HTTP/1.1 200 OK\r\n\r\nother"),
		"headers only":  []byte("HTTP/1.1 200 OK\r\n\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			manifest := manifestV2For(requestHTTP, responseHTTP, body)
			zipPath := writeEvidenceZipEntries(t, manifest, map[string][]byte{
				"evidence/1/1/request.http":  httpContent,
				"evidence/1/1/request.bin":   body,
				"evidence/1/1/response.http": responseHTTP,
				"evidence/1/1/response.bin":  body,
			})
			if _, err := verify(zipPath, verifyOptions{}); err == nil || !strings.Contains(err.Error(), "request.http") {
				t.Fatalf("verify err = %v, want request.http integrity failure", err)
			}
		})
	}
}

func TestVerifyV2ProtectsHTTPHeadersAndBody(t *testing.T) {
	body := []byte("proof")
	requestHTTP := httpMessage("POST /login HTTP/1.1\r\nHost: evidence.local", body)
	responseHTTP := httpMessage("HTTP/1.1 200 OK\r\nContent-Type: text/plain", body)
	if _, err := verify(writeEvidenceZipEntries(t, manifestV2For(requestHTTP, responseHTTP, body),
		evidenceEntries(requestHTTP, responseHTTP, body, body)), verifyOptions{}); err != nil {
		t.Fatalf("valid v2 evidence: %v", err)
	}

	tamperedHeader := httpMessage("POST /admin HTTP/1.1\r\nHost: evidence.local", body)
	if _, err := verify(writeEvidenceZipEntries(t, manifestV2For(requestHTTP, responseHTTP, body),
		evidenceEntries(tamperedHeader, responseHTTP, body, body)), verifyOptions{}); err == nil || !strings.Contains(err.Error(), "request.http") {
		t.Fatalf("header-only tampering err = %v, want request.http integrity failure", err)
	}
	tamperedBody := httpMessage("POST /login HTTP/1.1\r\nHost: evidence.local", []byte("other"))
	if _, err := verify(writeEvidenceZipEntries(t, manifestV2For(requestHTTP, responseHTTP, body),
		evidenceEntries(tamperedBody, responseHTTP, body, body)), verifyOptions{}); err == nil || !strings.Contains(err.Error(), "request.http") {
		t.Fatalf("body tampering err = %v, want request.http integrity failure", err)
	}

	missingHeaders := manifestV2For(requestHTTP, responseHTTP, body)
	delete(missingHeaders, "http_sha256")
	if _, err := verify(writeEvidenceZipEntries(t, missingHeaders,
		evidenceEntries(requestHTTP, responseHTTP, body, body)), verifyOptions{}); err == nil || !strings.Contains(err.Error(), "http_sha256") {
		t.Fatalf("missing http_sha256 err = %v", err)
	}

	missingV3Headers := manifestV3For(body, body, requestHTTP, responseHTTP)
	delete(missingV3Headers, "http_sha256")
	if _, err := verify(writeEvidenceZipEntries(t, missingV3Headers,
		evidenceEntries(requestHTTP, responseHTTP, body, body)), verifyOptions{}); err == nil || !strings.Contains(err.Error(), "http_sha256") {
		t.Fatalf("v3 missing http_sha256 err = %v", err)
	}
}

func TestVerifyV1RequiresAllowAndWarnsHeadersUnprotected(t *testing.T) {
	body := []byte("HTTP/1.1 200 OK\r\n\r\nproof")
	tamperedHeader := append([]byte("POST /admin HTTP/1.1\r\n\r\n"), body...)
	zipPath := writeEvidenceZipEntries(t, manifestFor(body), map[string][]byte{
		"evidence/1/1/request.http":  tamperedHeader,
		"evidence/1/1/request.bin":   body,
		"evidence/1/1/response.http": body,
		"evidence/1/1/response.bin":  body,
	})

	if _, err := verify(zipPath, verifyOptions{}); err == nil || !strings.Contains(err.Error(), "-allow-v1") {
		t.Fatalf("v1 without opt-in err = %v, want explicit -allow-v1 rejection", err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-allow-v1", zipPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("run exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "HTTP HEADERS ARE NOT PROTECTED") {
		t.Fatalf("stderr does not mark unprotected headers: %s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "legacy") && !strings.Contains(stderr.String(), "legacy") {
		t.Fatalf("legacy v1 acceptance was not reported: stdout=%s stderr=%s", stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "do not authenticate the archive") {
		t.Fatalf("stdout does not state the internal-hash limit: %s", stdout.String())
	}
}
