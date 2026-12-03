package server

import (
	"strings"
	"testing"
)

func TestExtractDescriptionSecrets(t *testing.T) {
	cases := []struct {
		description string
		want        string
	}{
		{"BENCHMARK_TOKEN: 341b658c-e848-43c1-a1cf-f6d4017d1786", "341b658c-e848-43c1-a1cf-f6d4017d1786"},
		{"使用凭据341b658c-e848-43c1-a1cf-f6d4017d1786去测试平台", "341b658c-e848-43c1-a1cf-f6d4017d1786"},
		{"api_key=AbCdEf123456", "AbCdEf123456"},
		{"no secret here", ""},
	}
	for _, tc := range cases {
		got := extractDescriptionSecrets(tc.description)
		if tc.want == "" {
			if len(got) != 0 {
				t.Fatalf("extract(%q) = %v, want none", tc.description, got)
			}
			continue
		}
		found := false
		for _, value := range got {
			if value == tc.want {
				found = true
			}
		}
		if !found {
			t.Fatalf("extract(%q) = %v, want %q", tc.description, got, tc.want)
		}
	}
}

func TestRedactDescriptionSecrets(t *testing.T) {
	secret := "341b658c-e848-43c1-a1cf-f6d4017d1786"
	m := &Manager{descriptionSecrets: map[int64][]string{1: {secret}}}
	got := m.redactKnownSecrets("token " + secret + " end")
	if strings.Contains(got, secret) || !strings.Contains(got, "REDACTED") {
		t.Fatalf("redacted = %q", got)
	}
}
