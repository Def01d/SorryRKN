//go:build darwin

package platform

import "testing"

func TestParseConflictingVPNRoutes(t *testing.T) {
	netstatHapp := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            169.254.10.1       UGScg             utun225
default            192.168.0.1        UGScIg                en0
8/5                169.254.10.1       UGSc              utun225
128.0/1            169.254.10.1       UGSc              utun225
`
	if got := ParseConflictingVPNRoutes(netstatHapp, ""); got != "utun225" {
		t.Fatalf("expected utun225, got %q", got)
	}
	if got := ParseConflictingVPNRoutes(netstatHapp, "utun225"); got != "" {
		t.Fatalf("expected ignored utun225 to return empty, got %q", got)
	}

	netstatScopedOnly := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.0.1        UGScg                 en0
default            link#15            UCSIg             utun0
0/1                198.19.254.1       UGSc              utun4
`
	if got := ParseConflictingVPNRoutes(netstatScopedOnly, ""); got != "utun4" {
		t.Fatalf("expected utun4 from 0/1 split route while skipping scoped utun0, got %q", got)
	}

	netstatClean := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.0.1        UGScg                 en0
default            link#15            UCSIg             utun0
default            link#16            UCSIg             utun1
`
	if got := ParseConflictingVPNRoutes(netstatClean, ""); got != "" {
		t.Fatalf("expected no conflict on clean routing table, got %q", got)
	}
}

func TestDetectConflictingVPNAppHint(t *testing.T) {
	psSample := `
/Applications/SorryRKN.app/Contents/Resources/sorryrkn-engine user-server
/Library/Application Support/SorryRKN/helper/sing-box run -c stdin
/Applications/Happ.app/Contents/MacOS/core/xray
/Applications/Happ.app/Contents/MacOS/Happ
`
	if got := DetectConflictingVPNAppHint(psSample); got != "Happ" {
		t.Fatalf("expected Happ hint, got %q", got)
	}

	psSorryRKNOnly := `
/Applications/SorryRKN.app/Contents/Resources/sorryrkn-engine user-server
/Library/Application Support/SorryRKN/helper/sing-box run -c stdin
`
	if got := DetectConflictingVPNAppHint(psSorryRKNOnly); got != "" {
		t.Fatalf("expected empty hint when only SorryRKN runs, got %q", got)
	}
}
