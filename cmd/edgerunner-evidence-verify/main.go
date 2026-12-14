// Command edgerunner-evidence-verify validates the sha256 fields in a findings
// evidence ZIP without a database or the running server.
//
// The hashes are internal to the archive: they prove that each entry matches
// its manifest, not that the archive itself is authentic. An attacker who
// rewrites an entry and the manifest together produces a consistent ZIP, so a
// digest recorded before transfer (or a signature) is still required.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
)

const (
	// v1 protects only the request/response bodies recorded in sha256. The .http
	// entries are checked for a trailing copy of that body, but their header
	// blocks carry no independent hash.
	evidenceFormatV1 = "artex-evidence/v1"
	// v2 adds http_sha256 over each complete .http entry, so both the header
	// block and the body of the rendered HTTP message are covered.
	evidenceFormatV2 = "artex-evidence/v2"
	// v3 adds a redaction pass. sha256 covers the redacted bytes actually
	// written; original_sha256 keeps the stored evidence hashes so the binding
	// snapshot can still be checked.
	evidenceFormatV3 = "artex-evidence/v3"
)

type manifest struct {
	Format          string            `json:"format"`
	Redacted        bool              `json:"redacted"`
	RedactionLoaded bool              `json:"redaction_loaded"`
	Binding         json.RawMessage   `json:"binding"`
	SHA256          map[string]string `json:"sha256"`
	OriginalSHA256  map[string]string `json:"original_sha256"`
	HTTPSHA256      map[string]string `json:"http_sha256"`
}

type evidenceBinding struct {
	ID         json.RawMessage `json:"id"`
	FindingID  json.RawMessage `json:"finding_id"`
	SnapshotID string          `json:"snapshot_id"`
	Snapshot   struct {
		ID       string `json:"id"`
		ReqHash  string `json:"req_hash"`
		RespHash string `json:"resp_hash"`
	} `json:"snapshot"`
}

type verifyOptions struct {
	AllowV1 bool
}

type verifySummary struct {
	Manifests int
	LegacyV1  int
}

func validateManifest(name string, m manifest, files map[string]*zip.File) error {
	if len(m.Binding) == 0 || string(m.Binding) == "null" {
		return fmt.Errorf("%s: manifest binding is missing", name)
	}
	var binding evidenceBinding
	if err := json.Unmarshal(m.Binding, &binding); err != nil {
		return fmt.Errorf("%s: binding is not a JSON object: %w", name, err)
	}
	if len(binding.ID) == 0 || string(binding.ID) == "null" ||
		len(binding.FindingID) == 0 || string(binding.FindingID) == "null" {
		return fmt.Errorf("%s: binding lacks id or finding_id", name)
	}
	if err := validateManifestPath(name, binding); err != nil {
		return err
	}
	if strings.TrimSpace(binding.SnapshotID) == "" || binding.Snapshot.ID != binding.SnapshotID {
		return fmt.Errorf("%s: binding snapshot identity is missing or inconsistent", name)
	}
	if strings.TrimSpace(binding.Snapshot.ReqHash) == "" || strings.TrimSpace(binding.Snapshot.RespHash) == "" {
		return fmt.Errorf("%s: binding snapshot hashes are missing", name)
	}
	for _, side := range []string{"request", "response"} {
		want := strings.TrimSpace(m.SHA256[side])
		if want == "" {
			return fmt.Errorf("%s: sha256 for %s is missing", name, side)
		}
		snapshotHash := binding.Snapshot.ReqHash
		if side == "response" {
			snapshotHash = binding.Snapshot.RespHash
		}
		if m.Format == evidenceFormatV3 {
			original := strings.TrimSpace(m.OriginalSHA256[side])
			if original == "" {
				return fmt.Errorf("%s: original_sha256 for %s is missing", name, side)
			}
			if !strings.EqualFold(snapshotHash, original) {
				return fmt.Errorf("%s: binding snapshot %s hash disagrees with original_sha256", name, side)
			}
		} else if !strings.EqualFold(snapshotHash, want) {
			return fmt.Errorf("%s: binding snapshot %s hash disagrees with manifest", name, side)
		}
		prefix := strings.TrimSuffix(name, "manifest.json")
		binName := prefix + side + ".bin"
		bin, ok := files[path.Clean(binName)]
		if !ok {
			return fmt.Errorf("%s: missing %s", name, binName)
		}
		body, err := readZipFile(bin)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, want) {
			return fmt.Errorf("%s: %s sha256 mismatch", name, side)
		}
		httpName := prefix + side + ".http"
		httpFile, ok := files[path.Clean(httpName)]
		if !ok {
			return fmt.Errorf("%s: missing %s", name, httpName)
		}
		httpContent, err := readZipFile(httpFile)
		if err != nil {
			return err
		}
		httpWant := strings.TrimSpace(m.HTTPSHA256[side])
		if httpWant == "" {
			if m.Format == evidenceFormatV2 || m.Format == evidenceFormatV3 {
				return fmt.Errorf("%s: http_sha256 for %s is missing", name, side)
			}
		} else {
			sum := sha256.Sum256(httpContent)
			if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, httpWant) {
				return fmt.Errorf("%s: %s sha256 mismatch", name, httpName)
			}
		}
		if err := validateHTTPMessage(httpName, httpContent, body); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// validateManifestPath ties the manifest to the export directory. The exporter
// writes evidence/<finding_id>/<binding_id>/manifest.json, so a manifest moved
// to another binding's directory would otherwise pass its own self-consistent
// hashes while presenting the wrong finding evidence.
func validateManifestPath(name string, binding evidenceBinding) error {
	parts := strings.Split(name, "/")
	if len(parts) != 4 || parts[0] != "evidence" || parts[3] != "manifest.json" {
		return fmt.Errorf("%s: manifest path must be evidence/<finding_id>/<binding_id>/manifest.json", name)
	}
	pathFinding, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return fmt.Errorf("%s: manifest path finding id is not an integer", name)
	}
	pathBinding, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return fmt.Errorf("%s: manifest path binding id is not an integer", name)
	}
	bindingID, err := jsonInteger(binding.ID)
	if err != nil {
		return fmt.Errorf("%s: binding id is not an integer: %w", name, err)
	}
	findingID, err := jsonInteger(binding.FindingID)
	if err != nil {
		return fmt.Errorf("%s: binding finding_id is not an integer: %w", name, err)
	}
	if bindingID != pathBinding || findingID != pathFinding {
		return fmt.Errorf("%s: binding id=%d finding_id=%d disagree with export path %d/%d",
			name, bindingID, findingID, pathFinding, pathBinding)
	}
	return nil
}

func jsonInteger(raw json.RawMessage) (int64, error) {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return 0, err
	}
	switch v := value.(type) {
	case string:
		return strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	case float64:
		return int64(v), nil
	default:
		return 0, fmt.Errorf("unsupported JSON type %T", value)
	}
}

// validateHTTPMessage checks that the human-readable .http rendering still
// carries the same body whose hash the manifest records. The exporter writes
// "<header>\n\n<body>", so a truncated or replaced body must fail even when the
// .bin entry is intact. Older artifacts may store the bare body, which also
// satisfies the suffix check. Header bytes are pinned separately by the v2
// http_sha256 field; v1 manifests cannot assert that the header was unchanged.
func validateHTTPMessage(name string, content, body []byte) error {
	if len(content) == 0 {
		return fmt.Errorf("empty %s", name)
	}
	if !bytes.HasSuffix(content, body) {
		return fmt.Errorf("%s does not end with the hashed body", name)
	}
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("edgerunner-evidence-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	allowV1 := fs.Bool("allow-v1", false,
		"accept legacy artex-evidence/v1 manifests (v1 hashes cover bodies only; HTTP headers are NOT protected)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, `usage: edgerunner-evidence-verify [-allow-v1] <findings-evidence.zip>

Validates each evidence manifest against the request/response entries in the ZIP.
The default rejects legacy artex-evidence/v1 manifests because they do not hash
HTTP headers. -allow-v1 accepts them only for historical archives and prints a
warning that header changes are undetected.

Internal hashes only show that entries agree with their manifest. They do not
authenticate the ZIP against a rewrite that changes both, so compare an
externally recorded digest or signature as well.
`)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	summary, err := verify(fs.Arg(0), verifyOptions{AllowV1: *allowV1})
	if err != nil {
		fmt.Fprintln(stderr, "FAIL:", err)
		return 1
	}
	fmt.Fprintf(stdout, "OK: %d evidence manifest(s) verified\n", summary.Manifests)
	if summary.LegacyV1 > 0 {
		fmt.Fprintf(stderr, "\nWARNING: -allow-v1 accepted %d legacy %s manifest(s).\n"+
			"WARNING: v1 hashes cover request/response BODIES ONLY. HTTP HEADERS ARE NOT PROTECTED:\n"+
			"         changing a request line or header goes undetected. Re-export as %s for header coverage.\n",
			summary.LegacyV1, evidenceFormatV1, evidenceFormatV2)
	}
	fmt.Fprintln(stdout, "NOTE: internal hashes detect inconsistent edits only; they do not authenticate the archive against a rewrite that updates both the entries and their manifest. Check an externally recorded digest or signature.")
	return 0
}

func verify(zipPath string, opts verifyOptions) (verifySummary, error) {
	var summary verifySummary
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return summary, err
	}
	defer zr.Close()
	files := make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		name := normalizedZipPath(f.Name)
		if previous, exists := files[name]; exists {
			return summary, fmt.Errorf("duplicate ZIP entry after path normalization: %q and %q both resolve to %q",
				previous.Name, f.Name, name)
		}
		files[name] = f
	}
	for name, f := range files {
		if path.Base(name) != "manifest.json" {
			continue
		}
		raw, err := readZipFile(f)
		if err != nil {
			return summary, err
		}
		var m manifest
		if err = json.Unmarshal(raw, &m); err != nil {
			return summary, fmt.Errorf("%s: invalid JSON: %w", name, err)
		}
		switch m.Format {
		case evidenceFormatV3:
			if !m.Redacted {
				return summary, fmt.Errorf("%s: %s manifest is not marked redacted", name, evidenceFormatV3)
			}
			if !m.RedactionLoaded {
				return summary, fmt.Errorf("%s: %s manifest claims redaction but redaction_loaded is false", name, evidenceFormatV3)
			}
		case evidenceFormatV1:
			if !opts.AllowV1 {
				return summary, fmt.Errorf("%s: legacy %s rejected: v1 hashes cover only bodies, not HTTP headers; rerun with -allow-v1 to accept this known gap",
					name, evidenceFormatV1)
			}
			summary.LegacyV1++
		case evidenceFormatV2:
		default:
			return summary, fmt.Errorf("%s: unsupported manifest format %q", name, m.Format)
		}
		if err := validateManifest(name, m, files); err != nil {
			return summary, err
		}
		summary.Manifests++
	}
	if summary.Manifests == 0 {
		return summary, fmt.Errorf("no artex-evidence/v1, v2 or v3 manifests found")
	}
	return summary, nil
}

// normalizedZipPath gives every entry the same spelling used for manifest
// lookups. Duplicate entries that only differ by "./", "..", or a backslash
// separator would otherwise let a verifier read one copy while an extractor
// writes another.
func normalizedZipPath(name string) string {
	return path.Clean(strings.ReplaceAll(name, "\\", "/"))
}

func readZipFile(f *zip.File) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}
