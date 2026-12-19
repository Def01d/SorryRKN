//go:build darwin

package platform

import (
	"os"
	"strings"
	"testing"
)

func TestBuildAndValidatePFRules(t *testing.T) {
	baseConf, err := os.ReadFile("/etc/pf.conf")
	if err != nil {
		t.Fatal(err)
	}
	mainConf := BuildMainPFConfig(string(baseConf))
	if !strings.HasPrefix(mainConf, "set skip on lo0\n") || !strings.Contains(mainConf, `anchor "com.sorryrkn/*"`) {
		t.Fatalf("expected set skip on lo0 + anchor in main PF conf:\n%s", mainConf)
	}
	if err := ValidatePFRules(mainConf); err != nil {
		t.Fatalf("pfctl validation failed for main PF conf: %v", err)
	}

	shield, err := BuildTransitionShieldRules("203.0.113.10", 2096)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(shield, "pass quick on lo0 all no state") || !strings.Contains(shield, "203.0.113.10 port 2096") || !strings.Contains(shield, "block drop out quick all") {
		t.Fatalf("unexpected transition shield rules:\n%s", shield)
	}
	if err := ValidatePFRules(shield); err != nil {
		t.Fatalf("pfctl validation failed for transition shield: %v\n%s", err, shield)
	}

	global, err := BuildGlobalKillSwitchRules("utun7", "203.0.113.10", 8443, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(global, "pass quick on utun7 all") || !strings.Contains(global, "pass quick on lo0 all no state") || !strings.Contains(global, "192.168.0.0/16") {
		t.Fatalf("unexpected global kill switch rules:\n%s", global)
	}
	if err := ValidatePFRules(global); err != nil {
		t.Fatalf("pfctl validation failed for global rules: %v\n%s", err, global)
	}

	if _, err := BuildGlobalKillSwitchRules("SorryRKN-Tunnel", "203.0.113.10", 443, false); err == nil {
		t.Fatal("expected non-utun interface name rejection")
	}
	if _, err := BuildTransitionShieldRules("not-an-ip", 443); err == nil {
		t.Fatal("expected invalid IP rejection")
	}
}
