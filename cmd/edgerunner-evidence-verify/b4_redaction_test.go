package main

import (
	"strings"
	"testing"
)

func TestVerifyV3RejectsUnloadedRedaction(t *testing.T) {
	body := []byte("proof")
	httpBody := httpMessage("HTTP/1.1 200 OK", body)
	manifest := manifestV3For(body, body, httpBody, httpBody)
	manifest["redaction_loaded"] = false
	zipPath := writeEvidenceZipEntries(t, manifest, evidenceEntries(httpBody, httpBody, body, body))
	if _, err := verify(zipPath, verifyOptions{}); err == nil ||
		!strings.Contains(err.Error(), "redaction_loaded") {
		t.Fatalf("verify err = %v, want redaction_loaded rejection", err)
	}
}
