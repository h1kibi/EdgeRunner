package db

import (
	"fmt"
	"net"
	"strings"
)

// NormalizeAuthorizedCIDRs validates and canonicalizes a pre-authorized intranet
// envelope. Duplicate spellings of the same network collapse to one canonical
// value; an invalid entry fails the whole batch before anything is written.
func NormalizeAuthorizedCIDRs(cidrs []string) ([]string, error) {
	out := make([]string, 0, len(cidrs))
	seen := map[string]bool{}
	for _, raw := range cidrs {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return nil, fmt.Errorf("无效 CIDR %q：%w", value, err)
		}
		key := network.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out, nil
}
