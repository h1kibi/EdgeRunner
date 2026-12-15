package agent

import (
	"encoding/json"
	"testing"
)

func TestCyberMapSearchDoesNotAcquireMutationLease(t *testing.T) {
	hosts := classifyToolWriteHosts("cybermap_search", json.RawMessage(`{"provider":"fofa","query":"ip=\"203.0.113.7\""}`))
	if len(hosts) != 0 {
		t.Fatalf("cybermap_search acquired mutation lease hosts: %v", hosts)
	}
}
