//go:build darwin

package platform

import "testing"

func TestMatchMacProcess(t *testing.T) {
	if !MatchMacProcess("/Applications/Telegram.app/Contents/MacOS/Telegram", "/Applications/Telegram.app") {
		t.Fatal("expected bundle prefix match for main binary")
	}
	if !MatchMacProcess("/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)", "/Applications/Google Chrome.app") {
		t.Fatal("expected bundle prefix match for Chrome Helper subprocess")
	}
	if MatchMacProcess("/Applications/Telegram Lite.app/Contents/MacOS/Telegram Lite", "/Applications/Telegram.app") {
		t.Fatal("must not match sibling app bundle with shared prefix")
	}
	if !MatchMacProcess("/usr/bin/curl", "curl") || MatchMacProcess("/usr/bin/curl-config", "curl") {
		t.Fatal("basename match failed")
	}
	if !MatchMacProcess("/opt/homebrew/bin/python3", "/opt/homebrew/bin/python3") {
		t.Fatal("exact path match failed")
	}
}

func TestDiscoverMacAppsIncludesInstalledOrRunning(t *testing.T) {
	apps, err := DiscoverMacApps()
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) == 0 {
		t.Fatal("expected at least one macOS app or process")
	}
}
