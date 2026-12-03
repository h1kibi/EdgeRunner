package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestScrubToolInputUsesRegisteredRedactor(t *testing.T) {
	secret := "341b658c-e848-43c1-a1cf-f6d4017d1786"
	intercept.RegisterSecretRedactor(func(text string) string {
		return strings.ReplaceAll(text, secret, "[REDACTED]")
	})
	defer intercept.RegisterSecretRedactor(nil)

	in := json.RawMessage(`{"command":"curl -H 'BENCHMARK_TOKEN: ` + secret + `' http://target/","timeout_sec":10}`)
	out := string(scrubToolInput("Bash", in))
	if strings.Contains(out, secret) {
		t.Fatalf("secret survived scrubbing: %s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("redaction marker missing: %s", out)
	}
}
