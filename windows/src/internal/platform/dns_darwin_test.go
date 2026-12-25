//go:build darwin

package platform

import "testing"

func TestParseScutilPhysicalIPv4DNS(t *testing.T) {
	sample := `
DNS configuration

resolver #1
  nameserver[0] : 1.1.1.1
  flags    : Request A records
  reach    : 0x00000002 (Reachable)

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : rt
  nameserver[0] : 192.168.0.1
  if_index : 12 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  nameserver[0] : 198.19.254.2
  if_index : 20 (utun4)
  flags    : Scoped, Request A records
  reach    : 0x00000002 (Reachable)
`
	if got := parseScutilPhysicalIPv4DNS(sample, "en0"); got != "192.168.0.1" {
		t.Fatalf("expected 192.168.0.1 for en0, got %q", got)
	}
	if got := parseScutilPhysicalIPv4DNS(sample, ""); got != "1.1.1.1" {
		t.Fatalf("expected 1.1.1.1 fallback when no preferred iface, got %q", got)
	}
}
