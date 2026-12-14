package server

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
)

func writeFindingsEvidenceZip(out io.Writer, findings []*db.DBFinding, stage string, now time.Time, redact func(string) string) error {
	zw := zip.NewWriter(out)
	if err := writeFindingsZipEntries(zw, findings, stage, now, redact); err != nil {
		zw.Close()
		return err
	}
	return zw.Close()
}

func writeFindingsZipEntries(zw *zip.Writer, findings []*db.DBFinding, stage string, now time.Time, redact func(string) string) error {
	if redact == nil {
		return errors.New("导出需要脱敏回调；任务密钥未加载时不能导出未脱敏证据")
	}
	redacted := true
	redactionLoaded := true
	store := evidence.New(nil, nil, stage) // private export copy; not subject to GC
	used := map[string]bool{}
	for _, f := range findings {
		// FindingFilename sanitizes before redaction. A replacement value such as
		// credential:<id> can reintroduce illegal filename characters, so clean the
		// final name again and deduplicate on the exact entry name.
		base := report.SafeExportFilename(strings.TrimSuffix(redact(report.FindingFilename(f)), ".md"))
		if strings.TrimSpace(base) == "" {
			base = fmt.Sprintf("finding-%d", f.ID)
		}
		name := base + ".md"
		for n := 2; used[name]; n++ {
			name = fmt.Sprintf("%s-%d.md", base, n)
		}
		used[name] = true
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(w, redact(report.SingleFindingMarkdown(f, now))); err != nil {
			return err
		}
		for _, b := range f.TrafficBindings {
			prefix := fmt.Sprintf("evidence/%d/%d/", f.ID, b.ID)
			httpSHA256 := map[string]string{}
			bodySHA256 := map[string]string{}
			for _, side := range []string{"request", "response"} {
				if err := func() error {
					body, _, err := store.OpenBody(b.Snapshot, side)
					if err != nil {
						return err
					}
					defer body.Close()
					w, err := zw.Create(prefix + side + ".http")
					if err != nil {
						return err
					}
					head := b.Snapshot.ReqHead
					if side == "response" {
						head = b.Snapshot.RespHead
					}
					rawBody, err := io.ReadAll(body)
					if err != nil {
						return err
					}
					bodyBytes := []byte(redact(string(rawBody)))
					headBytes := []byte(redact(strings.TrimRight(head, "\r\n") + "\n\n"))
					// Hash the exact bytes written to .http. This covers the
					// human-readable header block as well as the body; the body
					// remains independently pinned by the sha256 map.
					httpBytes := append(headBytes, bodyBytes...)
					if _, err = w.Write(httpBytes); err != nil {
						return err
					}
					sum := sha256.Sum256(httpBytes)
					httpSHA256[side] = hex.EncodeToString(sum[:])
					w, err = zw.Create(prefix + side + ".bin")
					if err != nil {
						return err
					}
					if _, err = w.Write(bodyBytes); err != nil {
						return err
					}
					bodySum := sha256.Sum256(bodyBytes)
					bodySHA256[side] = hex.EncodeToString(bodySum[:])
					return nil
				}(); err != nil {
					return err
				}
			}
			// Write the manifest after the evidence entries so http_sha256 covers
			// the bytes actually placed in the archive.
			w, err := zw.Create(prefix + "manifest.json")
			if err != nil {
				return err
			}
			binding := b
			binding.Note = redact(binding.Note)
			binding.Snapshot.ReqHead = redact(binding.Snapshot.ReqHead)
			binding.Snapshot.RespHead = redact(binding.Snapshot.RespHead)
			binding.Snapshot.URL = redact(binding.Snapshot.URL)
			binding.Snapshot.Method = redact(binding.Snapshot.Method)
			binding.Snapshot.ContentType = redact(binding.Snapshot.ContentType)
			binding.Snapshot.SourceTrafficID = redact(binding.Snapshot.SourceTrafficID)
			manifest := struct {
				Format          string                    `json:"format"`
				Redacted        bool                      `json:"redacted"`
				RedactionLoaded bool                      `json:"redaction_loaded"`
				Binding         *db.FindingTrafficBinding `json:"binding"`
				SHA256          map[string]string         `json:"sha256"`
				OriginalSHA256  map[string]string         `json:"original_sha256"`
				HTTPSHA256      map[string]string         `json:"http_sha256"`
			}{
				// v3 records that a redaction pass ran with the task credentials
				// loaded. hashes cover the bytes actually written; original_sha256
				// keeps the stored evidence hashes available for offline comparison.
				Format:          "artex-evidence/v3",
				Redacted:        redacted,
				RedactionLoaded: redactionLoaded,
				Binding:         &binding,
				SHA256:          bodySHA256,
				OriginalSHA256: map[string]string{
					"request":  b.Snapshot.ReqHash,
					"response": b.Snapshot.RespHash,
				},
				HTTPSHA256: httpSHA256,
			}
			if err = json.NewEncoder(w).Encode(manifest); err != nil {
				return err
			}
		}
	}
	return nil
}

func redactFindingsForExport(findings []*db.DBFinding, redact func(string) string) []*db.DBFinding {
	if redact == nil {
		return findings
	}
	out := make([]*db.DBFinding, 0, len(findings))
	for _, source := range findings {
		if source == nil {
			continue
		}
		finding := *source
		finding.Name = redact(finding.Name)
		finding.Summary = redact(finding.Summary)
		finding.Evidence = redact(finding.Evidence)
		finding.Report = redact(finding.Report)
		finding.TriageReason = redact(finding.TriageReason)
		finding.TaskDescription = redact(finding.TaskDescription)
		finding.Reproduction.EntryPoint = redact(finding.Reproduction.EntryPoint)
		finding.Reproduction.Provenance = redact(finding.Reproduction.Provenance)
		finding.Reproduction.Prerequisites = append([]string(nil), finding.Reproduction.Prerequisites...)
		for i := range finding.Reproduction.Prerequisites {
			finding.Reproduction.Prerequisites[i] = redact(finding.Reproduction.Prerequisites[i])
		}
		finding.Reproduction.Steps = append([]db.ReproductionStep(nil), finding.Reproduction.Steps...)
		for i := range finding.Reproduction.Steps {
			finding.Reproduction.Steps[i].Request = redact(finding.Reproduction.Steps[i].Request)
			finding.Reproduction.Steps[i].Response = redact(finding.Reproduction.Steps[i].Response)
			finding.Reproduction.Steps[i].Expected = redact(finding.Reproduction.Steps[i].Expected)
			finding.Reproduction.Steps[i].Proves = redact(finding.Reproduction.Steps[i].Proves)
		}
		finding.TrafficBindings = append([]db.FindingTrafficBinding(nil), finding.TrafficBindings...)
		for i := range finding.TrafficBindings {
			finding.TrafficBindings[i].Note = redact(finding.TrafficBindings[i].Note)
			finding.TrafficBindings[i].Snapshot.URL = redact(finding.TrafficBindings[i].Snapshot.URL)
			finding.TrafficBindings[i].Snapshot.Method = redact(finding.TrafficBindings[i].Snapshot.Method)
			finding.TrafficBindings[i].Snapshot.ContentType = redact(finding.TrafficBindings[i].Snapshot.ContentType)
			finding.TrafficBindings[i].Snapshot.SourceTrafficID = redact(finding.TrafficBindings[i].Snapshot.SourceTrafficID)
		}
		out = append(out, &finding)
	}
	return out
}

func buildFindingsEvidenceZip(path string, findings []*db.DBFinding, stage string, now time.Time, redact func(string) string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := writeFindingsEvidenceZip(f, findings, stage, now, redact)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	// Re-read every compressed entry to validate the finished ZIP, including CRCs,
	// before the caller starts an HTTP download response.
	archive, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			return err
		}
		_, readErr := io.Copy(io.Discard, r)
		if err := errors.Join(readErr, r.Close()); err != nil {
			return err
		}
	}
	return nil
}
