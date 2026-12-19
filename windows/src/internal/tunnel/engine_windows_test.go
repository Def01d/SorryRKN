package tunnel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"
	"golang.org/x/sys/windows"
)

func runtimeDir(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(root, "runtime", "tunnel", "sing-box.exe")); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("required CI tunnel runtime missing")
		}
		t.Skip("run scripts/setup-tunnel.ps1 to verify against the pinned engine")
	}
	return root
}
func TestPinnedEngineAcceptsSupportedProfiles(t *testing.T) {
	root := runtimeDir(t)
	var profiles []Profile
	for _, link := range samples() {
		p, _, err := parseNode(link)
		if err != nil {
			t.Fatal(err)
		}
		profiles = append(profiles, p)
	}
	for _, p := range profiles {
		t.Run(p.Protocol, func(t *testing.T) {
			cfg, err := engineConfig(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(filepath.Join(root, "runtime", "tunnel", "sing-box.exe"), "check", "-c", "stdin")
			cmd.Stdin = bytes.NewReader(cfg)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("check: %s", out)
			}
		})
		t.Run(p.Protocol+"_excluded", func(t *testing.T) {
			cfg, err := engineConfigOptions(context.Background(), p, Options{
				ExcludedApps:  []string{"eXpress.exe", "steam.exe"},
				DirectDomains: []string{"corp.example.ru"},
			})
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(filepath.Join(root, "runtime", "tunnel", "sing-box.exe"), "check", "-c", "stdin")
			cmd.Stdin = bytes.NewReader(cfg)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("check with exclusions: %s", out)
			}
		})
	}
}

func TestLibraryHidesSubscriptionAndProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "library.dat")
	secret := "example-secret-631"
	want := Library{Sources: []Source{{Name: "fixture", URL: "https://example.org/token/" + secret, Profiles: []Profile{{Name: "fixture", Link: secret}}}}}
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte(secret)) {
		t.Fatal("cleartext library")
	}
	got, err := Load(path)
	if err != nil || got.Sources[0].URL != want.Sources[0].URL || got.Sources[0].Profiles[0].Link != secret {
		t.Fatal("library roundtrip failed")
	}
}
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}
func startFixture(t *testing.T, s *Session, root string, cfg object) {
	t.Helper()
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.start(root, b); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
}

func TestEngineStopsGracefully(t *testing.T) {
	root := runtimeDir(t)
	var session Session
	startFixture(t, &session, root, object{"log": object{"level": "info"}, "inbounds": []object{{"type": "socks", "listen": "127.0.0.1", "listen_port": freePort(t)}}})
	child := session.child
	session.Stop()
	<-child.done
	if child.exitErr != nil {
		t.Fatalf("engine was forcibly terminated before cleanup: %v", child.exitErr)
	}
}

// The baseline test changes no routes and binds both fixture listeners to loopback.
// Only a disposable GitHub runner gets the explicit opt-in to exercise native TUN.
func TestLocalRelay(t *testing.T) {
	for _, protocol := range []string{"naive", "naive-ip", "vless"} {
		t.Run(protocol, func(t *testing.T) { testRelay(t, protocol, false, "") })
	}
}

func TestNaiveRejectsUntrustedPeer(t *testing.T) {
	for _, damage := range []string{"other-root", "wrong-name"} {
		t.Run(damage, func(t *testing.T) { testRelay(t, "naive", false, damage) })
	}
}
func TestIsolatedTUNRelay(t *testing.T) {
	if os.Getenv("SORRYRKN_ISOLATED_TUN_TEST") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("requires isolated hosted runner")
	}
	for _, protocol := range []string{"naive", "vless", "vless-ipv4"} {
		t.Run(protocol, func(t *testing.T) { testRelay(t, protocol, true, "") })
	}
}
func testRelay(t *testing.T, protocol string, useTUN bool, badPeer string) {
	root := runtimeDir(t)
	port := freePort(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "relay fixture reached") }))
	defer origin.Close()
	var remote Session
	inbound := object{"type": "vless", "listen": "127.0.0.1", "listen_port": port, "users": []object{{"uuid": fakeUUID}}}
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?encryption=none", fakeUUID, port)
	if strings.HasPrefix(protocol, "naive") {
		inbound, link = naiveFixture(t, port)
		if protocol == "naive-ip" {
			link = strings.Replace(link, "connect.sorry.test", "127.0.0.1", 1)
		}
		switch badPeer {
		case "other-root":
			_, link = naiveFixture(t, port)
		case "wrong-name":
			link = strings.Replace(link, "connect.sorry.test", "wrong.sorry.test", 1)
		}
	}
	startFixture(t, &remote, root, object{
		"log":       object{"level": "info"},
		"inbounds":  []object{inbound},
		"outbounds": []object{{"type": "direct", "tag": "exit"}},
		"route":     object{"rules": []object{{"ip_cidr": "198.18.78.2/32", "action": "route", "outbound": "exit", "override_address": "127.0.0.1"}, {"action": "reject"}}},
	})
	p, _, err := parseNode(link)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := configForOptions(context.Background(), p, Options{AllowIPv6: protocol != "vless-ipv4"})
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	if !useTUN {
		mixed := freePort(t)
		cfg["inbounds"] = []object{{"type": "socks", "listen": "127.0.0.1", "listen_port": mixed}}
		d, err := proxy.SOCKS5("tcp", "127.0.0.1:"+strconv.Itoa(mixed), nil, &net.Dialer{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		transport.DialContext = d.(proxy.ContextDialer).DialContext
	}
	var client Session
	startFixture(t, &client, root, cfg)
	if !client.Active() {
		t.Fatal("client exited during start")
	}
	if useTUN {
		iface, err := net.InterfaceByName("SorryRKN-Tunnel")
		if err != nil {
			t.Fatal(err)
		}
		for _, dst := range []windows.Sockaddr{&windows.SockaddrInet4{Addr: [4]byte{8, 8, 4, 4}}, &windows.SockaddrInet6{Addr: [16]byte{0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}}} {
			var index uint32
			if err := windows.GetBestInterfaceEx(dst, &index); err != nil || int(index) != iface.Index {
				t.Fatalf("public route did not use production tunnel: interface=%d expected=%d error=%v", index, iface.Index, err)
			}
		}
	}
	hc := http.Client{Transport: transport, Timeout: 6 * time.Second}
	target := strings.Replace(origin.URL, "127.0.0.1", "198.18.78.2", 1)
	resp, err := hc.Get(target)
	if useTUN && err != nil {
		// Windows may still be retiring routes/flows of the previous adapter
		// after the next interface appears. Retry only this idempotent fixture
		// request while waiting for data-plane readiness, with a bounded budget.
		deadline := time.Now().Add(15 * time.Second)
		for err != nil && time.Now().Before(deadline) {
			time.Sleep(150 * time.Millisecond)
			resp, err = hc.Get(target)
		}
	}
	if badPeer != "" {
		if err == nil {
			resp.Body.Close()
			t.Fatal("client accepted mismatched TLS identity")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "relay fixture reached" {
		t.Fatalf("relay failed: %s, %v", body, err)
	}
	if useTUN && protocol == "vless-ipv4" {
		// A stale AAAA result must not complete a TCP handshake and then
		// disappear during TLS. The original v6 TUN route stays installed.
		c, e := net.DialTimeout("tcp6", "[2001:db8::1]:443", 4*time.Second)
		if e == nil {
			c.Close()
			t.Fatal("unreachable IPv6 destination was accepted")
		}
		if os.IsTimeout(e) {
			t.Fatal("IPv6 rejection timed out")
		}
	}
	child := client.child
	client.Stop()
	if child.exitErr != nil {
		t.Fatalf("tunnel was forcibly terminated before route cleanup: %v", child.exitErr)
	}
	if client.Active() {
		t.Fatal("VPN still active after stop")
	}
}

func scrambleCase(name string) string {
	var b strings.Builder
	upper := true
	for _, r := range name {
		s := string(r)
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			if upper {
				s = strings.ToUpper(s)
			} else {
				s = strings.ToLower(s)
			}
			upper = !upper
		}
		b.WriteString(s)
	}
	return b.String()
}

func TestIsolatedTUNProcessExclusion(t *testing.T) {
	if os.Getenv("SORRYRKN_ISOLATED_TUN_TEST") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("requires isolated hosted runner")
	}
	root := runtimeDir(t)
	var hits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "relay fixture reached")
	}))
	defer origin.Close()

	port := freePort(t)
	var remote Session
	inbound := object{"type": "vless", "listen": "127.0.0.1", "listen_port": port, "users": []object{{"uuid": fakeUUID}}}
	link := fmt.Sprintf("vless://%s@127.0.0.1:%d?encryption=none", fakeUUID, port)
	startFixture(t, &remote, root, object{
		"log":       object{"level": "info"},
		"inbounds":  []object{inbound},
		"outbounds": []object{{"type": "direct", "tag": "exit"}},
		"route":     object{"rules": []object{{"ip_cidr": "198.18.78.2/32", "action": "route", "outbound": "exit", "override_address": "127.0.0.1"}, {"action": "reject"}}},
	})
	p, _, err := parseNode(link)
	if err != nil {
		t.Fatal(err)
	}
	target := strings.Replace(origin.URL, "127.0.0.1", "198.18.78.2", 1)

	// Phase 1: without process exclusions, current test executable traverses VPN relay.
	cfgBase, err := configForOptions(context.Background(), p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var c1 Session
	startFixture(t, &c1, root, cfgBase)
	hc1 := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 6 * time.Second}
	resp, err := hc1.Get(target)
	if err != nil {
		deadline := time.Now().Add(15 * time.Second)
		for err != nil && time.Now().Before(deadline) {
			time.Sleep(150 * time.Millisecond)
			resp, err = hc1.Get(target)
		}
	}
	if err != nil {
		t.Fatalf("baseline TUN request failed: %v", err)
	}
	resp.Body.Close()
	if hits.Load() != 1 {
		t.Fatalf("expected 1 baseline hit through VPN relay, got %d", hits.Load())
	}
	c1.Stop()

	// Phase 2: with scrambled-case exclusion matching current test binary (like eXpress.exe vs express.exe),
	// traffic must bypass the VPN outbound directly instead of reaching 198.18.78.2 relay.
	exePath, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	scrambled := scrambleCase(filepath.Base(exePath))
	cfgExcl, err := configForOptions(context.Background(), p, Options{ExcludedApps: []string{scrambled}})
	if err != nil {
		t.Fatal(err)
	}
	var c2 Session
	startFixture(t, &c2, root, cfgExcl)
	iface, err := net.InterfaceByName("SorryRKN-Tunnel")
	if err != nil {
		t.Fatal(err)
	}
	var index uint32
	if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: [4]byte{8, 8, 4, 4}}, &index); err != nil || int(index) != iface.Index {
		t.Fatalf("public route did not use tunnel: interface=%d expected=%d err=%v", index, iface.Index, err)
	}
	hc2 := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second}
	if r2, err2 := hc2.Get(target); err2 == nil {
		r2.Body.Close()
	}
	if hits.Load() != 1 {
		t.Fatalf("excluded process (%s) still routed through VPN relay! hits=%d", scrambled, hits.Load())
	}
	c2.Stop()
}
