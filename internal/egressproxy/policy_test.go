package egressproxy

import (
	"context"
	"errors"
	"net"
	"testing"
)

func resolverFor(m map[string][]net.IP, calls *int) ResolveFunc {
	return func(_ context.Context, host string) ([]net.IP, error) {
		if calls != nil {
			*calls++
		}
		ips, ok := m[host]
		if !ok {
			return nil, errors.New("not found")
		}
		return ips, nil
	}
}

func TestPolicyDefaultDenyAndDomainAllow(t *testing.T) {
	pol, err := NewPolicy(PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := pol.CheckHost(context.Background(), resolverFor(nil, nil), "example.com", 443)
	if err != nil || dec.Allowed || dec.Reason != "default_deny" {
		t.Fatalf("default decision=%+v err=%v", dec, err)
	}

	pol, err = NewPolicy(PolicyConfig{
		AllowedDomains: []string{"example.com", ".example.org"},
		DeniedDomains:  []string{"bad.example.com"},
		AllowedCIDRs:   []string{"203.0.113.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := resolverFor(map[string][]net.IP{
		"example.com":      {net.ParseIP("203.0.113.10")},
		"a.example.org":    {net.ParseIP("203.0.113.20")},
		"bad.example.com":  {net.ParseIP("203.0.113.30")},
		"loop.example.org": {net.ParseIP("127.0.0.1")},
	}, nil)
	for _, tc := range []struct {
		host   string
		ok     bool
		reason string
	}{
		{"example.com", true, "allowed_domain"},
		{"a.example.org", true, "allowed_domain"},
		{"bad.example.com", false, "denied_domain"},
		{"loop.example.org", false, "blocked_loopback"},
		{"other.example.net", false, "domain_not_allowed"},
	} {
		dec, err := pol.CheckHost(context.Background(), res, tc.host, 443)
		if err != nil && tc.ok {
			t.Fatalf("%s err=%v", tc.host, err)
		}
		if dec.Allowed != tc.ok || dec.Reason != tc.reason {
			t.Errorf("%s decision=%+v want allowed=%v reason=%s", tc.host, dec, tc.ok, tc.reason)
		}
	}
}

func TestPolicyMultipleDNSAnswersMustAllPass(t *testing.T) {
	pol, err := NewPolicy(PolicyConfig{AllowedDomains: []string{"example.com"}, AllowedCIDRs: []string{"203.0.113.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	res := resolverFor(map[string][]net.IP{
		"multi.example.org": {net.ParseIP("203.0.113.10"), net.ParseIP("10.0.0.5")},
		"ok.example.org":    {net.ParseIP("203.0.113.11")},
	}, nil)
	pol, err = NewPolicy(PolicyConfig{AllowedDomains: []string{".example.org"}, AllowedCIDRs: []string{"203.0.113.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := pol.CheckHost(context.Background(), res, "multi.example.org", 443)
	if err != nil || dec.Allowed || dec.Reason != "ip_not_allowed" {
		t.Fatalf("multi decision=%+v err=%v", dec, err)
	}
	dec, err = pol.CheckHost(context.Background(), res, "ok.example.org", 443)
	if err != nil || !dec.Allowed || len(dec.PinnedIPs) != 1 || !dec.PinnedIPs[0].Equal(net.ParseIP("203.0.113.11")) {
		t.Fatalf("ok decision=%+v err=%v", dec, err)
	}
	// A later resolver failure must not fall back to the previous result.
	failRes := func(context.Context, string) ([]net.IP, error) { return nil, errors.New("dns down") }
	pol2, err := NewPolicy(PolicyConfig{AllowedDomains: []string{"example.com"}, AllowedCIDRs: []string{"203.0.113.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	dec, err = pol2.CheckHost(context.Background(), failRes, "example.com", 443)
	if err == nil || dec.Allowed || dec.Reason != "dns_resolution_failed" {
		t.Fatalf("resolver failure decision=%+v err=%v", dec, err)
	}
}

func TestPolicyCIDRAndPermanentBlocks(t *testing.T) {
	pol, err := NewPolicy(PolicyConfig{
		AllowedCIDRs: []string{"10.0.0.0/8", "169.254.0.0/16"},
		DeniedCIDRs:  []string{"10.9.0.0/16"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host   string
		port   int
		ok     bool
		reason string
	}{
		{"10.1.2.3", 445, true, "allowed_ip"},
		{"10.9.1.2", 445, false, "denied_cidr"},
		{"169.254.169.254", 80, false, "blocked_metadata"},
		{"127.0.0.1", 80, false, "blocked_loopback"},
		{"[::1]", 80, false, "blocked_loopback"},
		{"192.168.1.1", 80, false, "ip_not_allowed"},
	} {
		dec, err := pol.CheckHost(context.Background(), nil, tc.host, tc.port)
		if err != nil && tc.ok {
			t.Fatalf("%s err=%v", tc.host, err)
		}
		if dec.Allowed != tc.ok || dec.Reason != tc.reason {
			t.Errorf("%s decision=%+v want allowed=%v reason=%s", tc.host, dec, tc.ok, tc.reason)
		}
	}
}

func TestParseTargetForms(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		port    int
		host    string
		outPort int
		ok      bool
	}{
		{"example.com:443", 0, "example.com", 443, true},
		{"example.com", 8443, "example.com", 8443, true},
		{"[2001:db8::1]:443", 0, "2001:db8::1", 443, true},
		{"2001:db8::1", 443, "2001:db8::1", 443, true},
		{"http://example.com", 443, "", 0, false},
		{"example.com:0", 0, "", 0, false},
		{"example.com:443", 80, "", 0, false},
	} {
		host, port, err := ParseTarget(tc.raw, tc.port)
		if (err == nil) != tc.ok {
			t.Errorf("%q/%d err=%v want ok=%v", tc.raw, tc.port, err, tc.ok)
			continue
		}
		if tc.ok && (host != tc.host || port != tc.outPort) {
			t.Errorf("%q/%d = %q/%d want %q/%d", tc.raw, tc.port, host, port, tc.host, tc.outPort)
		}
	}
}

func TestPolicyRejectsInvalidConfig(t *testing.T) {
	for _, cfg := range []PolicyConfig{
		{AllowedDomains: []string{"http://example.com"}},
		{AllowedDomains: []string{"bad domain"}},
		{AllowedCIDRs: []string{"not-a-cidr"}},
		{DeniedCIDRs: []string{"10.0.0.0/99"}},
	} {
		if _, err := NewPolicy(cfg); err == nil {
			t.Errorf("invalid config accepted: %+v", cfg)
		}
	}
	if _, err := NewPolicy(PolicyConfig{AllowedDomains: []string{"Example.COM."}}); err != nil {
		t.Fatalf("normalized domain rejected: %v", err)
	}
}
