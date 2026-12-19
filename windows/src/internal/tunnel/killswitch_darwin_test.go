//go:build darwin

package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"sorryrkn/internal/mirage"
)

func TestMacOSConfigPrecedenceKillSwitchOverExclusions(t *testing.T) {
	p, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none#Test")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := configForOptions(context.Background(), p, Options{
		ExcludedApps:      []string{"/Applications/Telegram.app", "/Applications/Safari.app"},
		KillSwitchApps:    []string{"/Applications/Telegram.app", "curl"},
		DirectDomains:     []string{"example.ru"},
		VerifyInboundPort: 18080,
		VerifyInboundUser: "v_user",
		VerifyInboundPass: "v_pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	inbounds := cfg["inbounds"].([]object)
	if _, hasIface := inbounds[0]["interface_name"]; hasIface {
		t.Fatalf("macOS TUN must omit interface_name so kernel assigns utunN")
	}
	if len(inbounds) != 2 || inbounds[1]["tag"] != "verify-in" {
		t.Fatalf("expected verify-in SOCKS5 inbound, got %+v", inbounds)
	}
	route := cfg["route"].(object)
	if route["find_process"] != true {
		t.Fatal("expected find_process=true")
	}
	rules := route["rules"].([]object)
	if rules[0]["action"] != "hijack-dns" || rules[1]["outbound"] != "vpn" || rules[2]["outbound"] != "direct" || rules[3]["outbound"] != "vpn" {
		t.Fatalf("expected verify-in + kill-switch loopback + kill-switch strict vpn before LAN/direct: %+v", rules)
	}
	ksRegexes := rules[3]["process_path_regex"].([]string)
	rxApp := regexp.MustCompile(ksRegexes[0])
	if !rxApp.MatchString("/Applications/Telegram.app/Contents/MacOS/Telegram") ||
		!rxApp.MatchString("/Applications/Telegram.app/Contents/Helpers/Helper") ||
		rxApp.MatchString("/Applications/Telegram Lite.app/Contents/MacOS/Telegram Lite") {
		t.Fatalf("macOS bundle regex mismatch for %q", ksRegexes[0])
	}
	// Ensure excluded list dropped Telegram since Kill Switch owns it.
	foundSafariExcluded := false
	for _, r := range rules {
		if r["outbound"] == "direct" {
			if _, hasCIDR := r["ip_cidr"]; hasCIDR {
				continue
			}
			if arr, ok := r["process_path_regex"].([]string); ok {
				if len(arr) != 1 || !regexp.MustCompile(arr[0]).MatchString("/Applications/Safari.app/Contents/MacOS/Safari") {
					t.Fatalf("expected only Safari in direct excluded apps, got %v", arr)
				}
				foundSafariExcluded = true
			}
		}
	}
	if !foundSafariExcluded {
		t.Fatal("expected Safari exclusion rule preserved")
	}

	dnsCfg := cfg["dns"].(object)
	dnsRules := dnsCfg["rules"].([]object)
	if dnsRules[0]["server"] != "remote" {
		t.Fatalf("expected first DNS rule to force Kill Switch apps to remote server, got %+v", dnsRules[0])
	}
}

func TestSingBoxCheckValidatesGeneratedVPNAndGuardConfigs(t *testing.T) {
	singBox := filepath.Join("..", "..", "..", "..", "macos", "runtime", "tunnel", "sing-box")
	if _, err := os.Stat(singBox); err != nil {
		t.Skip("sing-box binary not staged at macos/runtime/tunnel/sing-box")
	}

	p, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none#Test")
	if err != nil {
		t.Fatal(err)
	}
	vpnCfg, err := configForOptions(context.Background(), p, Options{
		ExcludedApps:      []string{"/Applications/Safari.app"},
		KillSwitchApps:    []string{"/Applications/Telegram.app", "curl"},
		DirectDomains:     []string{"example.ru"},
		VerifyInboundPort: 19080,
		VerifyInboundUser: "u1",
		VerifyInboundPass: "p1",
	})
	if err != nil {
		t.Fatal(err)
	}
	guardCfg, err := GuardConfigForOptions(Options{
		KillSwitchApps: []string{"/Applications/Telegram.app", "curl"},
	})
	if err != nil {
		t.Fatal(err)
	}
	vpnNoDirectCfg, err := configForOptions(context.Background(), p, Options{})
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	for name, obj := range map[string]object{"vpn.json": vpnCfg, "vpn_nodirect.json": vpnNoDirectCfg, "guard.json": guardCfg} {
		raw, err := json.MarshalIndent(obj, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(tmpDir, name)
		if err := os.WriteFile(cfgPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(singBox, "check", "-c", cfgPath).CombinedOutput()
		if err != nil {
			t.Fatalf("sing-box check failed for %s: %v\nOutput: %s\nConfig:\n%s", name, err, string(out), string(raw))
		}
	}
}

func TestDarwinVaultSaveLoadRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.dat")
	want := Library{
		Sources: []Source{{
			Name:     "TestMac",
			URL:      "https://example.invalid/sub",
			Profiles: []Profile{{Name: "Node1", Protocol: "vless", Link: "vless://" + fakeUUID + "@127.0.0.1:443"}},
		}},
		SelectedSource: 0,
		SelectedNode:   0,
	}
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("vault roundtrip mismatch: got %+v want %+v", got, want)
	}
}

func TestDarwinControllerIPLeakGateRejectsRealIPAndDropsToGuard(t *testing.T) {
	fakeSB := filepath.Join(t.TempDir(), "fake-sing-box.sh")
	script := "#!/bin/sh\necho 'INFO[0000] sing-box started (0.01s)'\ncat >/dev/null\nsleep 30\n"
	if err := os.WriteFile(fakeSB, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	ctrl := NewDarwinController(fakeSB, false)
	ctrl.WatchdogTick = 50 * time.Millisecond
	ctrl.DetectConflictingVPNFn = func(string) (string, string) { return "", "" }
	ctrl.DetectRealIPFn = func(context.Context) (string, error) { return "198.51.100.77", nil }
	// Simulate leak: VPN probe returns the exact real IP!
	ctrl.VerifyExitIPFn = func(context.Context, string, string, string) (string, error) { return "198.51.100.77", nil }

	p, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none#Test")
	if err != nil {
		t.Fatal(err)
	}
	err = ctrl.ConnectVPN(context.Background(), DarwinOptions{
		Profile:           p,
		KillSwitchEnabled: true,
		KillSwitchApps:    []string{"/Applications/Telegram.app"},
		VerifyIP:          true,
	})
	if err == nil {
		t.Fatal("expected error when exit IP matches real IP")
	}
	st := ctrl.Status()
	if st.State != KSStateGuard || !st.GuardActive || st.VPNConnected {
		t.Fatalf("expected fallback to GUARD state on IP leak, got %+v", st)
	}
	ctrl.Disarm()
	if st := ctrl.Status(); st.State != KSStateOff {
		t.Fatalf("expected OFF after Disarm, got %+v", st)
	}
}

func TestDarwinControllerVerifiesCleanIPAndDropsToGuardOnFailure(t *testing.T) {
	fakeSB := filepath.Join(t.TempDir(), "fake-sing-box.sh")
	script := "#!/bin/sh\necho 'INFO[0000] sing-box started (0.01s)'\ncat >/dev/null\nsleep 30\n"
	if err := os.WriteFile(fakeSB, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	ctrl := NewDarwinController(fakeSB, false)
	ctrl.WatchdogTick = 40 * time.Millisecond
	ctrl.WatchdogFailThreshold = 2
	ctrl.ReconnectDelays = []time.Duration{20 * time.Millisecond, 20 * time.Millisecond}
	ctrl.DetectConflictingVPNFn = func(string) (string, string) { return "", "" }
	ctrl.DetectRealIPFn = func(context.Context) (string, error) { return "198.51.100.77", nil }

	var failWatch atomic.Bool
	ctrl.VerifyExitIPFn = func(context.Context, string, string, string) (string, error) {
		if failWatch.Load() {
			return "", errors.New("tunnel dropped")
		}
		return "203.0.113.55", nil
	}

	p, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none#Test")
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.ConnectVPN(context.Background(), DarwinOptions{
		Profile:           p,
		KillSwitchEnabled: true,
		KillSwitchApps:    []string{"/Applications/Telegram.app"},
		VerifyIP:          true,
	}); err != nil {
		t.Fatalf("unexpected connect error: %v", err)
	}
	st := ctrl.Status()
	if st.State != KSStateVerified || !st.VPNConnected || st.VPNExitIP != "203.0.113.55" {
		t.Fatalf("expected VERIFIED state with 203.0.113.55, got %+v", st)
	}

	// Trigger watchdog drop
	failWatch.Store(true)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ctrl.Status().State == KSStateGuard {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	st = ctrl.Status()
	if st.State != KSStateGuard || !st.GuardActive || st.VPNConnected {
		t.Fatalf("expected automatic transition to GUARD on watchdog failure, got %+v", st)
	}
	ctrl.Disarm()
}

func TestDarwinControllerMirageSurvivesRequestContextCancel(t *testing.T) {
	fakeSB := filepath.Join(t.TempDir(), "fake-sing-box.sh")
	var writtenCfg atomic.Value
	_ = writtenCfg
	// Capture stdin config into a temp file so we can read Mirage's ephemeral SOCKS5 port.
	capPath := filepath.Join(t.TempDir(), "captured-cfg.json")
	script := "#!/bin/sh\necho 'INFO[0000] sing-box started (0.01s)'\ncat > " + capPath + "\nsleep 30\n"
	if err := os.WriteFile(fakeSB, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	ctrl := NewDarwinController(fakeSB, false)
	ctrl.DetectConflictingVPNFn = func(string) (string, string) { return "", "" }
	ctrl.DetectRealIPFn = func(context.Context) (string, error) { return "198.51.100.77", nil }
	ctrl.VerifyExitIPFn = func(context.Context, string, string, string) (string, error) { return "203.0.113.55", nil }

	sec, pin, _, _, _ := mirage.GenerateCredentials("edge.example.org")
	p, _, err := parseNode("mirage://" + sec + "@127.0.0.1:2096?sni=edge.example.org&pin=" + pin + "#MiragePersist")
	if err != nil {
		t.Fatal(err)
	}

	reqCtx, reqCancel := context.WithCancel(context.Background())
	if err := ctrl.ConnectVPN(reqCtx, DarwinOptions{
		Profile:  p,
		VerifyIP: true,
	}); err != nil {
		t.Fatalf("ConnectVPN failed: %v", err)
	}
	// Immediately cancel the HTTP request context (just like net/http does after returning 200 OK).
	reqCancel()
	time.Sleep(150 * time.Millisecond)

	raw, err := os.ReadFile(capPath)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	outs := parsed["outbounds"].([]any)
	first := outs[0].(map[string]any)
	port := int(first["server_port"].(float64))
	addr := net.JoinHostPort(first["server"].(string), strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("Mirage bridge died after request context cancellation (%s): %v", addr, err)
	}
	_ = conn.Close()
	ctrl.Disarm()
}

func TestDarwinControllerAutoReconnectsOnTransientDrop(t *testing.T) {
	fakeSB := filepath.Join(t.TempDir(), "fake-sing-box.sh")
	script := "#!/bin/sh\necho 'INFO[0000] sing-box started (0.01s)'\ncat >/dev/null\nsleep 30\n"
	if err := os.WriteFile(fakeSB, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	ctrl := NewDarwinController(fakeSB, false)
	ctrl.WatchdogTick = 30 * time.Millisecond
	ctrl.WatchdogFailThreshold = 2
	ctrl.ReconnectDelays = []time.Duration{25 * time.Millisecond, 25 * time.Millisecond}
	ctrl.DetectConflictingVPNFn = func(string) (string, string) { return "", "" }
	ctrl.DetectRealIPFn = func(context.Context) (string, error) { return "198.51.100.77", nil }

	var calls atomic.Int32
	ctrl.VerifyExitIPFn = func(context.Context, string, string, string) (string, error) {
		n := calls.Add(1)
		switch {
		case n == 1:
			return "203.0.113.55", nil // initial connect
		case n <= 4:
			return "", errors.New("temporary hiccup") // 2 watchdog fails + 1st reconnect attempt fail
		default:
			return "203.0.113.88", nil // 2nd reconnect attempt succeeds
		}
	}

	p, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none#Test")
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.ConnectVPN(context.Background(), DarwinOptions{
		Profile:           p,
		KillSwitchEnabled: true,
		KillSwitchApps:    []string{"/Applications/Telegram.app"},
		VerifyIP:          true,
	}); err != nil {
		t.Fatalf("unexpected connect error: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	recovered := false
	for time.Now().Before(deadline) {
		st := ctrl.Status()
		if st.State == KSStateVerified && st.VPNExitIP == "203.0.113.88" {
			recovered = true
			break
		}
		if st.State == KSStateGuard {
			t.Fatalf("controller dropped to GUARD instead of auto-reconnecting: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !recovered {
		t.Fatalf("expected controller to auto-reconnect to 203.0.113.88, got %+v", ctrl.Status())
	}
	ctrl.Disarm()
}

func TestDarwinControllerRealIPLeakDropsImmediatelyWithoutRetry(t *testing.T) {
	fakeSB := filepath.Join(t.TempDir(), "fake-sing-box.sh")
	script := "#!/bin/sh\necho 'INFO[0000] sing-box started (0.01s)'\ncat >/dev/null\nsleep 30\n"
	if err := os.WriteFile(fakeSB, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	ctrl := NewDarwinController(fakeSB, false)
	ctrl.WatchdogTick = 30 * time.Millisecond
	ctrl.WatchdogFailThreshold = 3
	ctrl.ReconnectDelays = []time.Duration{5 * time.Second}
	ctrl.DetectConflictingVPNFn = func(string) (string, string) { return "", "" }
	ctrl.DetectRealIPFn = func(context.Context) (string, error) { return "198.51.100.77", nil }

	var calls atomic.Int32
	ctrl.VerifyExitIPFn = func(context.Context, string, string, string) (string, error) {
		if calls.Add(1) == 1 {
			return "203.0.113.55", nil
		}
		return "198.51.100.77", nil
	}

	p, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none#Test")
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.ConnectVPN(context.Background(), DarwinOptions{
		Profile:           p,
		KillSwitchEnabled: true,
		KillSwitchApps:    []string{"/Applications/Telegram.app"},
		VerifyIP:          true,
	}); err != nil {
		t.Fatalf("unexpected connect error: %v", err)
	}

	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if ctrl.Status().State == KSStateGuard {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st := ctrl.Status()
	if st.State != KSStateGuard || !st.GuardActive || st.VPNConnected {
		t.Fatalf("expected immediate GUARD transition on real IP leak, got %+v", st)
	}
	if gotCalls := calls.Load(); gotCalls > 2 {
		t.Fatalf("expected immediate leak drop without extra reconnect probes, got %d VerifyExitIPFn calls", gotCalls)
	}
	ctrl.Disarm()
}

func TestDarwinControllerDisconnectCancelsAutoReconnect(t *testing.T) {
	fakeSB := filepath.Join(t.TempDir(), "fake-sing-box.sh")
	script := "#!/bin/sh\necho 'INFO[0000] sing-box started (0.01s)'\ncat >/dev/null\nsleep 30\n"
	if err := os.WriteFile(fakeSB, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	ctrl := NewDarwinController(fakeSB, false)
	ctrl.WatchdogTick = 30 * time.Millisecond
	ctrl.WatchdogFailThreshold = 1
	ctrl.ReconnectDelays = []time.Duration{400 * time.Millisecond}
	ctrl.DetectConflictingVPNFn = func(string) (string, string) { return "", "" }
	ctrl.DetectRealIPFn = func(context.Context) (string, error) { return "198.51.100.77", nil }

	var calls atomic.Int32
	ctrl.VerifyExitIPFn = func(context.Context, string, string, string) (string, error) {
		if calls.Add(1) == 1 {
			return "203.0.113.55", nil
		}
		return "", errors.New("lost")
	}

	p, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none#Test")
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.ConnectVPN(context.Background(), DarwinOptions{
		Profile:  p,
		VerifyIP: true,
	}); err != nil {
		t.Fatalf("unexpected connect error: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ctrl.Status().State == KSStateConnecting {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err := ctrl.DisconnectVPN(false); err != nil {
		t.Fatalf("DisconnectVPN failed: %v", err)
	}
	time.Sleep(600 * time.Millisecond)
	if st := ctrl.Status(); st.State != KSStateOff || st.VPNConnected {
		t.Fatalf("expected controller to remain OFF after DisconnectVPN during reconnect, got %+v", st)
	}
}

func TestDarwinControllerRejectsConflictingActiveVPN(t *testing.T) {
	markerPath := filepath.Join(t.TempDir(), "started.marker")
	fakeSB := filepath.Join(t.TempDir(), "fake-sing-box.sh")
	script := "#!/bin/sh\ntouch " + markerPath + "\necho 'INFO[0000] sing-box started (0.01s)'\nsleep 5\n"
	if err := os.WriteFile(fakeSB, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}

	ctrl := NewDarwinController(fakeSB, false)
	realIPCalled := false
	ctrl.DetectRealIPFn = func(context.Context) (string, error) {
		realIPCalled = true
		return "203.0.113.99", nil
	}
	ctrl.DetectConflictingVPNFn = func(string) (string, string) {
		return "utun225", "Happ"
	}

	p, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none#Test")
	if err != nil {
		t.Fatal(err)
	}
	err = ctrl.ConnectVPN(context.Background(), DarwinOptions{
		Profile:  p,
		VerifyIP: true,
	})
	if err == nil {
		t.Fatal("expected error when conflicting VPN is active")
	}
	if realIPCalled {
		t.Fatal("expected conflict check to run before DetectRealIPFn")
	}
	if _, serr := os.Stat(markerPath); !os.IsNotExist(serr) {
		t.Fatal("expected sing-box NOT to start when conflicting VPN is active")
	}
	st := ctrl.Status()
	if st.State != KSStateError || st.RealIP != "" {
		t.Fatalf("expected clean error state without polluted RealIP, got %+v", st)
	}
}
