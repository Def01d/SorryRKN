package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"sorryrkn/internal/mirage"
)

const fakeUUID = "137001ca-1c37-4f48-a2d3-3d72253b051c"

func samples() []string {
	ss := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:example-pass"))
	vm := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"add":"127.0.0.1","port":"12345","id":"%s","aid":"0","net":"ws","tls":"tls","sni":"example.org","path":"/test","ps":"Fixture"}`, fakeUUID)))
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("A", 32)))
	spki := base64.StdEncoding.EncodeToString(make([]byte, 32))
	sec, pin, _, _, _ := mirage.GenerateCredentials("edge.example.org")
	return []string{
		"vless://" + fakeUUID + "@127.0.0.1:12345?security=reality&pbk=" + key + "&sid=0123&sni=example.org&fp=chrome&flow=xtls-rprx-vision#Reality",
		"vless://" + fakeUUID + "@127.0.0.1:12345?type=grpc&serviceName=test&security=tls#GRPC",
		"vmess://" + vm, "trojan://abc@127.0.0.1:12345?sni=example.org&type=ws&path=/test",
		"ss://" + ss + "@127.0.0.1:12345#Example",
		"hy2://pass@127.0.0.1:12345?sni=example.org&obfs=salamander&obfs-password=obfs&spki=" + spki,
		"mirage://" + sec + "@127.0.0.1:443?sni=edge.example.org&pin=" + pin + "#MirageTest",
	}
}

func TestMixedSubscription(t *testing.T) {
	input := append(samples(), "vless://"+fakeUUID+"@127.0.0.1:443?type=xhttp", "ss://invalid", "trojan://test@127.0.0.1:12345?allowInsecure=1", samples()[0])
	encoded := base64.RawURLEncoding.EncodeToString([]byte(strings.Join(input, "\n")))
	result, err := ImportWithReport(context.Background(), encoded)
	if err != nil || result.Skipped != 3 || len(result.Profiles) != len(samples()) {
		t.Fatalf("mixed subscription: %+v %v", result, err)
	}
	for _, p := range result.Profiles {
		cfg, err := configFor(context.Background(), p)
		if err != nil {
			t.Fatal(err)
		}
		if p.Protocol == "mirage" {
			bridge, err := attachMirageBridge(context.Background(), p, cfg)
			if err != nil {
				t.Fatalf("attachMirageBridge: %v", err)
			}
			_ = bridge.Close()
		}
		if p.Protocol == "hysteria2" {
			outs := cfg["outbounds"].([]object)
			tlsCfg := outs[0]["tls"].(object)
			if _, ok := tlsCfg["certificate_public_key_sha256"]; !ok {
				t.Fatalf("expected certificate_public_key_sha256 on pinned hy2")
			}
		}
	}
	_ = sha256.Size
}

func TestIPv4OnlySSHPolicy(t *testing.T) {
	p, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none")
	if err != nil {
		t.Fatal(err)
	}
	for _, only := range []bool{true, false} {
		opts := Options{AllowIPv6: !only, ExcludedApps: []string{"mail.exe"}, DirectDomains: []string{"corp.example"}}
		cfg, err := configForOptions(context.Background(), p, opts)
		if err != nil {
			t.Fatal(err)
		}
		dns := cfg["dns"].(object)["rules"].([]object)
		if dns[0]["server"] != "direct-dns" || dns[3]["server"] != "direct-dns" || dns[len(dns)-3]["action"] != "evaluate" {
			t.Fatal("direct DNS exclusions or split horizon lost")
		}
		emptyAAAA := dns[4]["query_type"] == "AAAA" && dns[4]["action"] == "predefined" && dns[4]["rcode"] == "NOERROR"
		if emptyAAAA != only {
			t.Fatal("unexpected AAAA policy")
		}
		rules := cfg["route"].(object)["rules"].([]object)
		blocked := false
		for i, rule := range rules {
			if rule["action"] == "reject" && reflect.DeepEqual(rule["ip_cidr"], []string{"2000::/3"}) {
				blocked = true
				if i < 3 || rule["no_drop"] != true {
					t.Fatal("expected fast rejection after app and LAN exclusions")
				}
			}
		}
		if blocked != only || len(cfg["inbounds"].([]object)[0]["address"].([]string)) != 2 {
			t.Fatal("unexpected IPv6 policy or missing IPv6 tunnel route")
		}
	}
}

func TestConfigForExcludedApps(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows path exclusion rules are tested on Windows builds")
	}
	p, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none#Test")
	if err != nil {
		t.Fatal(err)
	}
	base, err := configFor(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	routeBase := base["route"].(object)
	if _, hasFind := routeBase["find_process"]; hasFind {
		t.Fatalf("expected no find_process when excluded apps list is empty")
	}
	if routeBase["default_domain_resolver"] != "direct-dns" {
		t.Fatalf("expected base default_domain_resolver=direct-dns, got %v", routeBase["default_domain_resolver"])
	}
	tunBase := base["inbounds"].([]object)[0]
	tunAddr := tunBase["address"].([]string)
	if tunAddr[0] != "198.19.254.1/30" {
		t.Fatalf("expected non-overlapping TUN IPv4 198.19.254.1/30, got %v", tunAddr)
	}
	tunExcludes := tunBase["route_exclude_address"].([]string)
	hasCorp172 := false
	for _, cidr := range tunExcludes {
		if cidr == "172.16.0.0/12" {
			hasCorp172 = true
		}
	}
	if !hasCorp172 {
		t.Fatalf("missing 172.16.0.0/12 in route_exclude_address: %v", tunExcludes)
	}

	withApps, err := configForOptions(context.Background(), p, Options{
		ExcludedApps:  []string{`"C:\Users\alice\AppData\Local\Programs\eXpress\eXpress.exe"`, "discord", "express.exe"},
		DirectDomains: []string{"corp.example.ru", "EXPRESS.COMPANY"},
	})
	if err != nil {
		t.Fatal(err)
	}
	route := withApps["route"].(object)
	if route["find_process"] != true || route["default_domain_resolver"] != "direct-dns" {
		t.Fatalf("expected find_process=true and default_domain_resolver=direct-dns, got %v / %v", route["find_process"], route["default_domain_resolver"])
	}
	rules := route["rules"].([]object)
	if len(rules) < 7 || rules[0]["action"] != "hijack-dns" || rules[1]["outbound"] != "direct" || rules[2]["outbound"] != "direct" {
		t.Fatalf("unexpected route rule order: %+v", rules)
	}
	gotRegexes, _ := rules[2]["process_path_regex"].([]string)
	if len(gotRegexes) != 2 {
		t.Fatalf("expected 2 deduplicated process_path_regex entries, got %v", gotRegexes)
	}
	rxExpress := regexp.MustCompile(gotRegexes[1]) // sorted: discord.exe, express.exe
	if !rxExpress.MatchString(`C:\Users\alice\AppData\Local\Programs\eXpress\eXpress.exe`) ||
		!rxExpress.MatchString(`EXPRESS.EXE`) ||
		!rxExpress.MatchString(`express.exe`) ||
		rxExpress.MatchString(`C:\Tools\myexpress.exe`) {
		t.Fatalf("unexpected process_path_regex matching for %q", gotRegexes[1])
	}
	foundDirectDomain := false
	for _, r := range rules {
		if r["outbound"] == "direct" && reflect.DeepEqual(r["domain_suffix"], []string{"corp.example.ru", "express.company"}) {
			foundDirectDomain = true
		}
	}
	if !foundDirectDomain {
		t.Fatalf("missing direct domain_suffix rule in %+v", rules)
	}

	dnsCfg := withApps["dns"].(object)
	dnsRules := dnsCfg["rules"].([]object)
	if len(dnsRules) != 8 {
		t.Fatalf("expected 8 dns rules (process, corp suffixes, short hostname, direct domains, AAAA NOERROR, evaluate, nxdomain, respond), got %d: %+v", len(dnsRules), dnsRules)
	}
	if _, ok := dnsRules[0]["process_path_regex"]; !ok || dnsRules[0]["server"] != "direct-dns" {
		t.Fatalf("unexpected first dns rule: %+v", dnsRules[0])
	}
	if dnsRules[4]["query_type"] != "AAAA" || dnsRules[4]["rcode"] != "NOERROR" {
		t.Fatalf("expected default AAAA NOERROR suppression, got %+v", dnsRules[4])
	}
	if dnsRules[5]["action"] != "evaluate" || dnsRules[6]["response_rcode"] != "NXDOMAIN" || dnsRules[7]["action"] != "respond" {
		t.Fatalf("unexpected split-horizon NXDOMAIN fallback chain: %+v", dnsRules[5:])
	}
	outs := withApps["outbounds"].([]object)
	if outs[len(outs)-1]["tag"] != "direct" {
		t.Fatalf("missing direct outbound: %+v", outs)
	}
}

func TestDefaultIPv4SafeMTUAndQUICOnlyPolicy(t *testing.T) {
	vlessProf, _, err := parseNode("vless://" + fakeUUID + "@127.0.0.1:12345?encryption=none#Test")
	if err != nil {
		t.Fatal(err)
	}
	vCfg, err := configFor(context.Background(), vlessProf)
	if err != nil {
		t.Fatal(err)
	}
	if vCfg["inbounds"].([]object)[0]["mtu"] != 1400 {
		t.Fatalf("expected MTU 1400 on TCP outbound, got %v", vCfg["inbounds"].([]object)[0]["mtu"])
	}
	vRules := vCfg["route"].(object)["rules"].([]object)
	hasRejectV6, hasQuicOnly := false, false
	for _, r := range vRules {
		if r["action"] == "reject" && reflect.DeepEqual(r["ip_cidr"], []string{"2000::/3"}) && r["no_drop"] == true {
			hasRejectV6 = true
		}
		if r["action"] == "reject" && r["network"] == "udp" && r["port"] == 443 {
			if r["protocol"] != "quic" {
				t.Fatalf("UDP:443 reject must only target QUIC so non-QUIC games work, got %+v", r)
			}
			hasQuicOnly = true
		}
	}
	if !hasRejectV6 || !hasQuicOnly {
		t.Fatalf("expected default IPv6 fast-reject and QUIC-only UDP:443 reject: %+v", vRules)
	}

	ss := base64.RawURLEncoding.EncodeToString([]byte("2022-blake3-aes-256-gcm:" + base64.StdEncoding.EncodeToString(make([]byte, 32))))
	ssProf, _, err := parseNode("ss://" + ss + "@127.0.0.1:2083#SS2022")
	if err != nil {
		t.Fatal(err)
	}
	ssCfg, err := configFor(context.Background(), ssProf)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range ssCfg["route"].(object)["rules"].([]object) {
		if r["network"] == "udp" && r["port"] == 443 && r["action"] == "reject" {
			t.Fatalf("Shadowsocks supports native UDP datagrams and must not reject UDP:443: %+v", r)
		}
	}

	spki := base64.StdEncoding.EncodeToString(make([]byte, 32))
	hy2Prof, _, err := parseNode("hy2://pass@127.0.0.1:8443?sni=ya.ru&spki=" + spki)
	if err != nil {
		t.Fatal(err)
	}
	hy2Cfg, err := configFor(context.Background(), hy2Prof)
	if err != nil {
		t.Fatal(err)
	}
	if hy2Cfg["inbounds"].([]object)[0]["mtu"] != 1360 {
		t.Fatalf("expected MTU 1360 on Hysteria2 outbound, got %v", hy2Cfg["inbounds"].([]object)[0]["mtu"])
	}
}

func TestDirectDNSServerNoDetourAndSingBoxRun(t *testing.T) {
	sec, pin, _, _, err := mirage.GenerateCredentials("edge.example.org")
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := parseNode("mirage://" + sec + "@127.0.0.1:2096?sni=edge.example.org&pin=" + pin + "#MirageTest")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := configForOptions(context.Background(), p, Options{
		DirectDNSServer:   "192.168.0.1",
		DirectDomains:     []string{"gosuslugi.ru"},
		VerifyInboundPort: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := attachMirageBridge(context.Background(), p, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()

	servers := cfg["dns"].(object)["servers"].([]object)
	foundDirect := false
	for _, s := range servers {
		if s["tag"] == "direct-dns" {
			foundDirect = true
			if s["type"] != "udp" || s["server"] != "192.168.0.1" {
				t.Fatalf("unexpected direct-dns server: %+v", s)
			}
			if _, hasDetour := s["detour"]; hasDetour {
				t.Fatalf("direct-dns must omit detour (sing-box 1.12+ rejects detour to empty direct outbound): %+v", s)
			}
		}
	}
	if !foundDirect {
		t.Fatal("missing direct-dns server")
	}

	// If sing-box binary is available locally on macOS, validate both `check`
	// (full TUN config) and `run` (non-TUN clone with identical DNS/route/outbounds).
	if runtime.GOOS != "darwin" {
		return
	}
	candidates := []string{
		filepath.Join("..", "..", "..", "..", "macos", "runtime", "tunnel", "sing-box"),
		"/Applications/SorryRKN.app/Contents/Resources/sing-box",
	}
	singBoxPath := ""
	for _, c := range candidates {
		if st, serr := os.Stat(c); serr == nil && !st.IsDir() {
			singBoxPath = c
			break
		}
	}
	if singBoxPath == "" {
		return
	}

	fullJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	checkCmd := exec.Command(singBoxPath, "check", "-c", "stdin")
	checkCmd.Stdin = strings.NewReader(string(fullJSON))
	if out, cerr := checkCmd.CombinedOutput(); cerr != nil {
		t.Fatalf("sing-box check failed: %v\n%s", cerr, string(out))
	}

	// Run sing-box without TUN inbound so start service (including dns-transport)
	// executes without requiring root privileges.
	cfg["inbounds"] = []object{}
	runJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runCmd := exec.CommandContext(ctx, singBoxPath, "run", "-c", "stdin", "--disable-color")
	runCmd.Stdin = strings.NewReader(string(runJSON))
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	runCmd.Stdout = pw
	runCmd.Stderr = pw
	if err := runCmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		t.Fatalf("sing-box start failed: %v", err)
	}
	_ = pw.Close()

	started := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		var acc strings.Builder
		for {
			n, rerr := pr.Read(buf)
			if n > 0 {
				acc.Write(buf[:n])
				if strings.Contains(acc.String(), "sing-box started") {
					started <- ""
					return
				}
			}
			if rerr != nil {
				started <- acc.String()
				return
			}
		}
	}()

	select {
	case out := <-started:
		_ = runCmd.Process.Kill()
		_ = runCmd.Wait()
		_ = pr.Close()
		if out != "" {
			t.Fatalf("sing-box exited before starting:\n%s", out)
		}
	case <-ctx.Done():
		_ = runCmd.Process.Kill()
		_ = runCmd.Wait()
		_ = pr.Close()
		t.Fatal("timed out waiting for sing-box started")
	}
}
