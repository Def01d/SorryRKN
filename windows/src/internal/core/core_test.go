package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestProfilesBundled(t *testing.T) {
	root, e := filepath.Abs("../../runtime/zapret")
	if e != nil {
		t.Fatal(e)
	}
	c, e := LoadCatalog(root)
	if e != nil {
		t.Fatal(e)
	}
	if len(c.Profiles) != 24 {
		t.Fatal(len(c.Profiles))
	}
	binDir := filepath.Join(root, "bin")
	winws2 := filepath.Join(binDir, "winws2.exe")
	for _, p := range c.Profiles {
		resolved, err := ResolveArgs(p, root, binDir)
		if err != nil {
			t.Fatalf("%s: %v", p.ID, err)
		}
		joined := strings.Join(resolved, " ")
		if !strings.Contains(joined, "GooglevideoWS") || !strings.Contains(joined, "GoogleQuicDrop") {
			t.Fatalf("%s missing YouTube WS or Google QUIC drop profile", p.ID)
		}
		if runtime.GOOS == "windows" {
			if _, statErr := os.Stat(winws2); statErr == nil {
				dryArgs := append([]string{"--dry-run"}, resolved...)
				cmd := exec.Command(winws2, dryArgs...)
				cmd.Dir = binDir
				if out, runErr := cmd.CombinedOutput(); runErr != nil {
					t.Fatalf("winws2 --dry-run failed for %s: %v\n%s", p.ID, runErr, string(out))
				}
			}
		}
	}
	if c.Profiles[0].ID != "general" {
		t.Fatal("wrong initial candidate")
	}
	if runtime.GOOS == "windows" {
		if _, statErr := os.Stat(winws2); statErr == nil {
			base, err := ResolveArgs(c.Profiles[0], root, binDir)
			if err != nil {
				t.Fatal(err)
			}
			directPath := filepath.Join(t.TempDir(), "direct.txt")
			_ = os.WriteFile(directPath, []byte("bank.example.test\n"), 0600)
			igPath := filepath.Join(root, "lists", "instagram.txt")
			combined := append([]string{"--dry-run"}, WithDirect(WithInstagram(base, igPath), directPath)...)
			cmd := exec.Command(winws2, combined...)
			cmd.Dir = binDir
			if out, runErr := cmd.CombinedOutput(); runErr != nil {
				t.Fatalf("winws2 --dry-run failed with Instagram+Direct: %v\n%s", runErr, string(out))
			}
		}
	}
}

func TestProbeYouTubeRequiresGooglevideoAndRetriesFirstReset(t *testing.T) {
	origEdges := youtubeMediaEdgeHosts
	youtubeMediaEdgeHosts = nil
	defer func() { youtubeMediaEdgeHosts = origEdges }()

	// Strategy where www.youtube.com works (204) but googlevideo.com times out / fails MUST fail probeYouTube.
	brokenClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "www.youtube.com" {
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Header: make(http.Header)}, nil
		}
		return nil, errors.New("connection reset by TSPU")
	})}
	if err := probeYouTube(context.Background(), brokenClient); err == nil {
		t.Fatal("expected probeYouTube to fail when googlevideo.com fails")
	}

	// Simulate wssize_first_retry resetting the first googlevideo.com connection and succeeding on retry #2.
	var gvCalls atomic.Int32
	wsClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "www.youtube.com" {
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Header: make(http.Header)}, nil
		}
		if r.URL.Host == "redirector.googlevideo.com" {
			if gvCalls.Add(1) == 1 {
				return nil, errors.New("read: connection reset by peer (wssize_first_retry)")
			}
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Header: make(http.Header)}, nil
		}
		return nil, errors.New("unexpected host: " + r.URL.Host)
	})}
	if err := probeYouTube(context.Background(), wsClient); err != nil {
		t.Fatalf("expected probeYouTube to succeed after wssize_first_retry reset, got %v", err)
	}
	if gvCalls.Load() != 2 {
		t.Fatalf("expected 2 googlevideo attempts, got %d", gvCalls.Load())
	}
}
func TestProfileRejectsCodeAndTraversal(t *testing.T) {
	for _, s := range []string{`--lua-init=evil.lua`, `--hostlist=@LISTS@/../secret.txt`, `--dpi-desync=foo & calc.exe`, `--debug=@BIN@/evil.exe`, `--dpi-desync=fake %UNRESOLVED%`} {
		_, e := ParseBAT("general.bat", `start "x" "%BIN%winws.exe" --wf-tcp=443 --wf-udp=443 `+s)
		if e == nil {
			t.Fatal("accepted", s)
		}
	}
}
func TestBATQuotesAndContinued(t *testing.T) {
	p, e := ParseBAT("general.bat", "prefix\nstart \"x\" \"%BIN%winws.exe\" --wf-tcp=443,%GameFilterTCP% --wf-udp=443 ^\r\n--filter-tcp=443 --hostlist=\"%LISTS%list-general.txt\" --dpi-desync=fake\r\necho SHOULD_NOT_EXECUTE")
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(strings.Join(p.Args, " "), "echo") || p.Args[0] != "--wf-tcp=443,12" {
		t.Fatal(p)
	}
}
func query(name string, typ uint16) []byte {
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[:2], 0xbeef)
	q[2] = 1
	q[5] = 1
	for _, s := range strings.Split(name, ".") {
		q = append(q, byte(len(s)))
		q = append(q, s...)
	}
	q = append(q, 0, byte(typ>>8), byte(typ), 0, 1)
	return q
}
func TestSelectiveDNS(t *testing.T) {
	s := NewSmartDNS()
	for _, host := range []string{"chatgpt.com", "api.anthropic.com", "gemini.google.com"} {
		for _, qt := range []uint16{28, 64, 65} {
			q := query(host, qt)
			r := s.Resolve(context.Background(), q)
			if len(r) != len(q) || !bytes.Equal(r[:2], q[:2]) || r[2]&128 == 0 || r[3]&15 != 0 {
				t.Fatal(host, qt, r)
			}
		}
	}
	for _, host := range []string{"evilchatgpt.com", "chatgpt.com.evil.example", "google.com", "example.com"} {
		if s.Resolve(context.Background(), query(host, 1)) != nil {
			t.Fatal("ordinary DNS intercepted", host)
		}
	}
}
func TestDNSDohIntegrityAndCache(t *testing.T) {
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		q := make([]byte, r.ContentLength)
		r.Body.Read(q)
		w.Write(dnsAnswer(q, 60))
	}))
	defer server.Close()
	s := NewSmartDNS()
	s.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r.URL.Scheme = "http"
		r.URL.Host = strings.TrimPrefix(server.URL, "http://")
		return http.DefaultTransport.RoundTrip(r)
	})}
	q := query("chatgpt.com", 1)
	r := s.Resolve(context.Background(), q)
	if r[3]&15 != 0 {
		t.Fatal(r)
	}
	q[0] = 7
	r = s.Resolve(context.Background(), q)
	if r[0] != 7 || count.Load() != 1 {
		t.Fatal("cache ID/reuse mismatch")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestDNSPacketIPv4IPv6(t *testing.T) {
	for _, version := range []byte{4, 6} {
		q := query("claude.ai", 28)
		offset := 20
		if version == 6 {
			offset = 40
		}
		packet := make([]byte, offset+8+len(q))
		if version == 4 {
			packet[0] = 0x45
			packet[9] = 17
			copy(packet[12:20], []byte{1, 2, 3, 4, 8, 8, 8, 8})
		} else {
			packet[0] = 0x60
			packet[6] = 17
			packet[8] = 1
			packet[24] = 2
		}
		binary.BigEndian.PutUint16(packet[offset:], 51234)
		binary.BigEndian.PutUint16(packet[offset+2:], 53)
		binary.BigEndian.PutUint16(packet[offset+4:], uint16(len(q)+8))
		copy(packet[offset+8:], q)
		payload, _, ok := DNSPayload(packet)
		if !ok || !bytes.Equal(payload, q) {
			t.Fatal("parse failed")
		}
		r := ReplyPacket(packet, DNSReply(q, 0))
		if binary.BigEndian.Uint16(r[offset:]) != 53 || binary.BigEndian.Uint16(r[offset+2:]) != 51234 {
			t.Fatal("port reversal")
		}
		if version == 4 && !bytes.Equal(r[12:16], packet[16:20]) {
			t.Fatal("IPv4 reversal")
		}
		if version == 6 && !bytes.Equal(r[8:24], packet[24:40]) {
			t.Fatal("IPv6 reversal")
		}
	}
}
func TestMalformedDNS(t *testing.T) {
	for _, b := range [][]byte{nil, make([]byte, 12), query("x.example", 1)[:13], append(query("x.example", 1)[:12], 0xc0, 12)} {
		if _, _, _, e := Question(b); e == nil {
			t.Fatal("malformed accepted")
		}
	}
}
func TestWSFrameLimits(t *testing.T) {
	for _, b := range [][]byte{{0x81, 0x7f, 0, 0, 0, 1, 0, 0, 0, 0}, {0x81, 0x80}, {1, 0}} {
		if _, _, e := ReadWSFrame(bytes.NewReader(b)); e == nil {
			t.Fatal("invalid frame accepted")
		}
	}
	op, p, e := ReadWSFrame(bytes.NewReader([]byte{0x81, 2, 'o', 'k'}))
	if e != nil || op != 1 || string(p) != "ok" {
		t.Fatal(op, p, e)
	}
}
func TestHTTPProbeRejectsFalsePositive(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("provider block page")) }))
	defer s.Close()
	if probeHTTP(context.Background(), s.Client(), s.URL, []byte("gateway.discord.gg")) == nil {
		t.Fatal("block page accepted")
	}
}
func TestReleaseManifest(t *testing.T) {
	valid := Release{Platform: "windows-x64", Code: 10001, Name: "1.0.1", URL: "https://raw.githubusercontent.com/Def01d/SorryRKN/windows-v1.0.1/setup.exe", SHA: strings.Repeat("a", 64), Size: 100}
	if e := valid.Validate(); e != nil {
		t.Fatal(e)
	}
	for _, url := range []string{"http://raw.githubusercontent.com/Def01d/SorryRKN/windows-v1/x.exe", "https://evil.example/setup.exe", "https://raw.githubusercontent.com/evil/SorryRKN/windows-v1/x.exe", "https://user:secret@raw.githubusercontent.com/Def01d/SorryRKN/windows-v1/x.exe"} {
		r := valid
		r.URL = url
		if r.Validate() == nil {
			t.Fatal("accepted", url)
		}
	}
	valid.Size = 129 * 1024 * 1024
	if valid.Validate() == nil {
		t.Fatal("oversized update accepted")
	}
}
func TestConfigAndSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	c := DefaultConfig()
	c.Method = "manual"
	if e := SaveJSON(path, c); e != nil {
		t.Fatal(e)
	}
	if LoadConfig(path).Method != "manual" {
		t.Fatal("config not persisted")
	}
	s, e := NewSecret()
	if e != nil || !ValidSecret(s) {
		t.Fatal(s, e)
	}
	if _, e = ProxyLink("invalid"); e == nil {
		t.Fatal("bad secret accepted")
	}
}

type fakeProcess struct {
	alive   atomic.Bool
	stopped atomic.Bool
}

func (p *fakeProcess) Alive() bool { return p.alive.Load() }
func (p *fakeProcess) Stop()       { p.stopped.Store(true); p.alive.Store(false) }

type fakeRunner struct{ processes []*fakeProcess }

func (r *fakeRunner) Start(program string, args []string, dir string, input []byte, log string) (Process, error) {
	p := &fakeProcess{}
	p.alive.Store(true)
	r.processes = append(r.processes, p)
	return p, nil
}

type fakeExtra struct{}

func (fakeExtra) Start(context.Context, string, DomainRules) (func(), error) { return func() {}, nil }
func (fakeExtra) Alive() bool                                                { return true }
func (fakeExtra) Resolver() *SmartDNS                                        { return nil }
func TestEngineFailedSelectionDoesNotClaimWorking(t *testing.T) {
	r := &fakeRunner{}
	root := "../../runtime"
	engine := NewEngine(root, t.TempDir(), r, fakeExtra{}, nil)
	engine.probe = func(ctx context.Context, p string) Check {
		return Check{Profile: p, Targets: []Target{{Name: "YouTube"}, {Name: "Discord"}}}
	}
	c := DefaultConfig()
	c.Telegram = false
	c.Method = "auto"
	if e := engine.Start(c, "", false, func(string) {}); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(15 * time.Second)
	for engine.Snapshot().Status == "starting" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if engine.Snapshot().Status != "error" || engine.Snapshot().DPI {
		t.Fatal(engine.Snapshot())
	}
	engine.Stop()
	for _, p := range r.processes {
		if p.Alive() {
			t.Fatal("candidate process leaked")
		}
	}
}
func TestEngineCancellationReleasesCandidate(t *testing.T) {
	r := &fakeRunner{}
	engine := NewEngine("../../runtime", t.TempDir(), r, fakeExtra{}, nil)
	engine.probe = func(ctx context.Context, p string) Check { <-ctx.Done(); return Check{Profile: p} }
	c := DefaultConfig()
	c.Telegram = false
	engine.Start(c, "", false, func(string) {})
	time.Sleep(400 * time.Millisecond)
	engine.Stop()
	if engine.Snapshot().Status != "off" {
		t.Fatal(engine.Snapshot())
	}
	for _, p := range r.processes {
		if p.Alive() {
			t.Fatal("leaked process")
		}
	}
}
func TestSnapshotRejectsPathTraversal(t *testing.T) {
	dir := t.TempDir()
	SaveJSON(filepath.Join(dir, "current-data.json"), map[string]string{"revision": "../../evil"})
	if ActiveData(dir, "bundled") != "bundled" {
		t.Fatal("unsafe snapshot accepted")
	}
	legacyRev := strings.Repeat("a", 40)
	legacyDir := filepath.Join(dir, "snapshots", legacyRev)
	_ = os.MkdirAll(legacyDir, 0700)
	_ = SaveJSON(filepath.Join(legacyDir, "profiles.json"), Catalog{
		Revision: legacyRev,
		Profiles: []Profile{{ID: "general", Name: "Основной", Args: []string{"--wf-tcp=443", "--wf-udp=443", "--dpi-desync=fake"}}},
	})
	_ = SaveJSON(filepath.Join(dir, "current-data.json"), map[string]string{"revision": legacyRev})
	if ActiveData(dir, "bundled") != "bundled" {
		t.Fatal("outdated zapret1 snapshot was not skipped")
	}
}
func TestDNSSingleflightCoalescesConcurrentQueries(t *testing.T) {
	var upstreamCalls atomic.Int32
	gate := make(chan struct{})
	s := NewSmartDNS()
	defer s.Close()
	s.fallbacks = nil
	s.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		upstreamCalls.Add(1)
		<-gate
		q := make([]byte, r.ContentLength)
		r.Body.Read(q)
		return &http.Response{StatusCode: 200, Body: http.NoBody, Header: make(http.Header)}, nil
	})}
	s.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		upstreamCalls.Add(1)
		<-gate
		buf := new(bytes.Buffer)
		buf.ReadFrom(r.Body)
		ans := dnsAnswer(buf.Bytes(), 60)
		return &http.Response{StatusCode: 200, Body: ioCloser{bytes.NewReader(ans)}, Header: make(http.Header)}, nil
	})}
	s.chatGPTProbe = func(context.Context, string) error { return nil }
	const workers = 8
	done := make(chan []byte, workers)
	for i := 0; i < workers; i++ {
		id := uint16(100 + i)
		go func(txid uint16) {
			q := query("api.openai.com", 1)
			binary.BigEndian.PutUint16(q[:2], txid)
			done <- s.Resolve(context.Background(), q)
		}(id)
	}
	time.Sleep(40 * time.Millisecond)
	close(gate)
	for i := 0; i < workers; i++ {
		resp := <-done
		if len(resp) < 12 || resp[3]&15 != 0 {
			t.Fatalf("coalesced query failed: %x", resp)
		}
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("expected 1 coalesced upstream DoH call, got %d", upstreamCalls.Load())
	}
}

type ioCloser struct{ *bytes.Reader }

func (ioCloser) Close() error { return nil }

func TestDNSExcludeListsProtectAllCatalogBootstrapAndDoHHosts(t *testing.T) {
	domains := string(buildDNSExcludeDomains(""))
	ips := string(buildDNSExcludeIPs(""))
	for _, wantHost := range []string{"dns.comss.one", "dns.google", "cloudflare-dns.com", "geohide.ru", "dns.malw.link"} {
		if !strings.Contains(domains, wantHost+"\n") {
			t.Fatalf("missing DoH host exclusion %s in:\n%s", wantHost, domains)
		}
	}
	for _, wantIP := range []string{"195.133.25.16", "212.109.195.93", "83.220.169.155", "1.1.1.1", "8.8.8.8", "9.9.9.9"} {
		if !strings.Contains(ips, wantIP+"\n") {
			t.Fatalf("missing DoH IP exclusion %s in:\n%s", wantIP, ips)
		}
	}
}
