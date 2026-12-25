//go:build !clientonly

package mirage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestClientCancelReleasesIdleSOCKSConnection(t *testing.T) {
	client, err := NewClient(&ClientConfig{ServerHost: "127.0.0.1", ServerPort: 2096})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := client.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var response [2]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil || response != [2]byte{5, 0} {
		t.Fatalf("SOCKS greeting: %v, %v", response, err)
	}

	cancel()
	stopped := make(chan struct{})
	go func() {
		_ = client.Close()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("client shutdown waited for an inactive SOCKS connection")
	}
}

func TestClientServeReturnsOnParentCancellation(t *testing.T) {
	client, err := NewClient(&ClientConfig{ServerHost: "127.0.0.1", ServerPort: 2096})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- client.Serve(ctx) }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the cancellation watcher waited for itself during shutdown")
	}
}

func TestURIRoundTripAndValidation(t *testing.T) {
	secB64, pinHex, _, _, err := GenerateCredentials("edge.example.com")
	if err != nil {
		t.Fatalf("GenerateCredentials: %v", err)
	}
	raw := fmt.Sprintf("mirage://%s@203.0.113.10:443?sni=edge.example.com&pin=%s&cover=cdn.example.com&fp=chrome&chaff=1&mtu=1360#My+Mirage", secB64, pinHex)
	cfg, err := ParseURI(raw)
	if err != nil {
		t.Fatalf("ParseURI: %v", err)
	}
	if cfg.ServerHost != "203.0.113.10" || cfg.ServerPort != 443 || cfg.SNI != "edge.example.com" || cfg.CoverHost != "cdn.example.com" || !cfg.Chaff {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	roundTrip, err := ParseURI(cfg.URI())
	if err != nil {
		t.Fatalf("roundtrip ParseURI: %v", err)
	}
	if roundTrip.Secret != cfg.Secret || roundTrip.PinSHA256 != cfg.PinSHA256 {
		t.Fatal("roundtrip keys mismatch")
	}

	badURIs := []string{
		"vless://uuid@example.com:443",
		"mirage://example.com:443?pin=" + pinHex,
		"mirage://short@example.com:443?pin=" + pinHex,
		fmt.Sprintf("mirage://%s@example.com:443?pin=deadbeef", secB64),
	}
	for _, b := range badURIs {
		if _, err := ParseURI(b); err == nil {
			t.Fatalf("expected error for invalid URI %q", b)
		}
	}
}

func TestCovertKnockReplayAndSkew(t *testing.T) {
	var psk [SecretSize]byte
	_, _ = rand.Read(psk[:])
	var eph [32]byte
	_, _ = rand.Read(eph[:])

	now := time.Now()
	tok, _, err := buildKnockToken(psk, eph, now)
	if err != nil {
		t.Fatalf("buildKnockToken: %v", err)
	}
	if _, ok := verifyKnockToken(psk, tok, now.Add(45*time.Second)); !ok {
		t.Fatal("expected token within skew window to verify")
	}
	if _, ok := verifyKnockToken(psk, tok, now.Add(MaxClockSkew+10*time.Second)); ok {
		t.Fatal("expected expired token outside skew window to fail")
	}
	wrongKey := psk
	wrongKey[0] ^= 0xFF
	if _, ok := verifyKnockToken(wrongKey, tok, now); ok {
		t.Fatal("expected wrong PSK verification to fail")
	}
}

func startTestServer(t *testing.T, allowPrivate bool) (*Server, *ClientConfig, string) {
	t.Helper()
	secB64, pinHex, certPEM, keyPEM, err := GenerateCredentials("localhost")
	if err != nil {
		t.Fatalf("GenerateCredentials: %v", err)
	}
	sec, _ := DecodeSecret(secB64)
	pin, _, _ := DecodePin(pinHex)

	srv, err := NewServer(ServerConfig{
		ListenAddr:          "127.0.0.1:0",
		Secret:              sec,
		CertPEM:             certPEM,
		KeyPEM:              keyPEM,
		Chaff:               true,
		AllowPrivateTargets: allowPrivate,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addr, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("Server.Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	_, portStr, _ := net.SplitHostPort(addr)
	portNum, _ := strconv.Atoi(portStr)
	cfg := &ClientConfig{
		Name:        "Test",
		ServerHost:  "127.0.0.1",
		ServerPort:  uint16(portNum),
		SNI:         "localhost",
		CoverHost:   "localhost",
		PinSHA256:   pin,
		PinHex:      pinHex,
		Secret:      sec,
		Fingerprint: "chrome",
		Chaff:       true,
		MTU:         DefaultMTU,
		ListenAddr:  "127.0.0.1:0",
	}
	return srv, cfg, addr
}

func TestActiveProbeCoverHTMLAndReplayDefense(t *testing.T) {
	_, cfg, srvAddr := startTestServer(t, true)

	// 1. Plain HTTPS GET probe gets benign cover HTML with no X-Session-Token.
	hc := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := hc.Get("https://" + srvAddr + "/")
	if err != nil {
		t.Fatalf("probe GET: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Session-Token") != "" {
		t.Fatalf("unexpected probe response: status=%d hdr=%v", resp.StatusCode, resp.Header)
	}
	if !strings.Contains(string(bodyBytes), "API Telemetry Endpoint") {
		t.Fatalf("missing cover page HTML: %s", string(bodyBytes))
	}

	// 2. Capture and replay the exact same POST _sid cookie: 1st succeeds, 2nd gets cover HTML.
	var eph [32]byte
	_, _ = rand.Read(eph[:])
	tok, _, _ := buildKnockToken(cfg.Secret, eph, time.Now())

	sendRawKnock := func() (*http.Response, string) {
		conn, err := tls.Dial("tcp", srvAddr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer func() { _ = conn.Close() }()
		rawReq := fmt.Sprintf("POST /api/v1/telemetry/events HTTP/1.1\r\nHost: localhost\r\nCookie: _sid=%s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}", tok)
		_, _ = io.WriteString(conn, rawReq)
		r, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		return r, r.Header.Get("X-Session-Token")
	}

	r1, tok1 := sendRawKnock()
	if r1.StatusCode != http.StatusOK || tok1 == "" {
		t.Fatalf("expected 1st authentic knock to upgrade, got status=%d tok=%q", r1.StatusCode, tok1)
	}
	r2, tok2 := sendRawKnock()
	if tok2 != "" {
		t.Fatalf("expected replayed knock to be rejected with cover page, got X-Session-Token=%q", tok2)
	}
	replayedBody, _ := io.ReadAll(r2.Body)
	_ = r2.Body.Close()
	if !strings.Contains(string(replayedBody), "API Telemetry Endpoint") {
		t.Fatalf("expected replayed knock to receive cover page, got %q", string(replayedBody))
	}
}

func TestPinMismatchBlocksBeforeKnock(t *testing.T) {
	_, cfg, _ := startTestServer(t, true)
	cfg.PinSHA256[0] ^= 0xFF
	cli, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = cli.dialManagedCarrier(context.Background())
	if err == nil || !strings.Contains(err.Error(), "отпечаток TLS-сертификата") {
		t.Fatalf("expected MITM pin mismatch error, got: %v", err)
	}
}

func TestTCPConcurrentE2EAndAuth(t *testing.T) {
	_, cfg, _ := startTestServer(t, true)
	cfg.AuthUser = "mirage_user"
	cfg.AuthPass = "s3cr3t_pass"

	cli, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	socksAddr, err := cli.Start(context.Background())
	if err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer func() { _ = cli.Close() }()

	// Upstream HTTP server on loopback.
	payload := bytes.Repeat([]byte("SRKN-MIRAGE-DATA-BLOCK-0123456789!"), 4000) // ~136 KB
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer ts.Close()

	// Verify SOCKS5 rejects wrong credentials.
	if err := dialSOCKS5AndCheck(socksAddr, "wrong", "wrong", "127.0.0.1", 80); err == nil {
		t.Fatal("expected SOCKS5 auth rejection")
	}

	// Concurrent downloads over multiplexed Mirage carrier with SOCKS5 auth.
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	_, targetAddr, _ := strings.Cut(ts.URL, "http://")
	thost, tportStr, _ := net.SplitHostPort(targetAddr)
	tport, _ := strconv.Atoi(tportStr)

	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := dialSOCKS5Connect(socksAddr, cfg.AuthUser, cfg.AuthPass, thost, uint16(tport))
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = conn.Close() }()
			_, err = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetAddr)
			if err != nil {
				errs <- err
				return
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite() // Exercises half-close FrameFIN path!
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				errs <- err
				return
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errs <- fmt.Errorf("body mismatch: got %d bytes want %d", len(got), len(payload))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent stream failed: %v", e)
	}
}

func TestUDPEchoOverMirageSOCKS5(t *testing.T) {
	_, cfg, _ := startTestServer(t, true)
	cli, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	socksAddr, err := cli.Start(context.Background())
	if err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer func() { _ = cli.Close() }()

	// UDP echo upstream.
	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = echoConn.Close() }()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := echoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(append([]byte("ECHO:"), buf[:n]...), addr)
		}
	}()

	ctrl, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial SOCKS5: %v", err)
	}
	defer func() { _ = ctrl.Close() }()
	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	var authRep [2]byte
	if _, err := io.ReadFull(ctrl, authRep[:]); err != nil || authRep[1] != 0x00 {
		t.Fatalf("auth reply: %v %x", err, authRep)
	}
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := io.ReadFull(ctrl, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("udp associate reply: %v %x", err, rep)
	}
	relayPort := int(binary.BigEndian.Uint16(rep[8:10]))
	uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IP(rep[4:8]), Port: relayPort})
	if err != nil {
		t.Fatalf("DialUDP relay: %v", err)
	}
	defer func() { _ = uc.Close() }()

	echoAddr := echoConn.LocalAddr().(*net.UDPAddr)
	msg := []byte("hello-mirage-udp")
	pkt := make([]byte, 10+len(msg))
	pkt[3] = 0x01
	copy(pkt[4:8], echoAddr.IP.To4())
	binary.BigEndian.PutUint16(pkt[8:10], uint16(echoAddr.Port))
	copy(pkt[10:], msg)
	if _, err := uc.Write(pkt); err != nil {
		t.Fatalf("UDP write: %v", err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(5 * time.Second))
	rbuf := make([]byte, 2048)
	n, err := uc.Read(rbuf)
	if err != nil {
		t.Fatalf("UDP read: %v", err)
	}
	if n <= 10 || string(rbuf[10:n]) != "ECHO:hello-mirage-udp" {
		t.Fatalf("unexpected UDP echo payload: %q", string(rbuf[10:n]))
	}
}

func TestSSRFBlocksPrivateTargetsByDefault(t *testing.T) {
	_, cfg, _ := startTestServer(t, false) // AllowPrivateTargets = false
	cli, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	socksAddr, err := cli.Start(context.Background())
	if err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer func() { _ = cli.Close() }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	if _, err := dialSOCKS5Connect(socksAddr, "", "", "127.0.0.1", uint16(port)); err == nil {
		t.Fatal("expected SSRF guard to block loopback target")
	}
}

func TestCarrierRotationSeamless(t *testing.T) {
	_, cfg, _ := startTestServer(t, true)
	cli, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = cli.Close() }()

	// Acquire initial carrier and force its byte limit low to trigger rotation on next acquire.
	c1, err := cli.acquireCarrier(context.Background())
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	cli.poolMu.Lock()
	cli.active.byteLimit = 0
	cli.poolMu.Unlock()

	// Next acquire must retire c1 cleanly and dial a distinct c2 carrier.
	c2, err := cli.acquireCarrier(context.Background())
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}
	if c1 == c2 {
		t.Fatal("expected new carrier after rotation threshold")
	}
	if !c1.IsRetired() {
		t.Fatal("expected previous carrier to be marked retired")
	}
	// Open stream on c2 works cleanly while c1 reaps once idle.
	cli.scheduleReap()
	select {
	case <-c1.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("expected idle retired carrier c1 to be reaped")
	}
}

func dialSOCKS5AndCheck(socksAddr, user, pass, host string, port uint16) error {
	c, err := dialSOCKS5Connect(socksAddr, user, pass, host, port)
	if err == nil {
		_ = c.Close()
	}
	return err
}

func dialSOCKS5Connect(socksAddr, user, pass, host string, port uint16) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if user != "" {
		_, _ = c.Write([]byte{0x05, 0x01, 0x02})
	} else {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	}
	var m [2]byte
	if _, err := io.ReadFull(c, m[:]); err != nil {
		_ = c.Close()
		return nil, err
	}
	if m[1] == 0xFF {
		_ = c.Close()
		return nil, errors.New("SOCKS5 method rejected")
	}
	if m[1] == 0x02 {
		buf := make([]byte, 0, 3+len(user)+len(pass))
		buf = append(buf, 0x01, byte(len(user)))
		buf = append(buf, user...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, pass...)
		_, _ = c.Write(buf)
		var ar [2]byte
		if _, err := io.ReadFull(c, ar[:]); err != nil || ar[1] != 0x00 {
			_ = c.Close()
			return nil, errors.New("SOCKS5 auth failed")
		}
	}
	ip := net.ParseIP(host).To4()
	req := make([]byte, 0, 32)
	if ip != nil {
		req = append(req, 0x05, 0x01, 0x00, 0x01)
		req = append(req, ip...)
	} else {
		req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	req = append(req, pb[:]...)
	_, _ = c.Write(req)

	var rep [4]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("SOCKS5 connect failed: %v code=%d", err, rep[1])
	}
	switch rep[3] {
	case 0x01:
		var d [6]byte
		_, _ = io.ReadFull(c, d[:])
	case 0x04:
		var d [18]byte
		_, _ = io.ReadFull(c, d[:])
	}
	return c, nil
}

func TestEffectiveCarrierSNIReplacesLocalPlaceholder(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", defaultDecoySNI},
		{"edge-telemetry.local", defaultDecoySNI},
		{"EDGE-TELEMETRY.LOCAL", defaultDecoySNI},
		{"sorryrkn.invalid", defaultDecoySNI},
		{"149.33.55.230", defaultDecoySNI},
		{"vk.com", "vk.com"},
		{"edge.example.org", "edge.example.org"},
	}
	for _, tc := range cases {
		if got := effectiveCarrierSNI(tc.in); got != tc.want {
			t.Errorf("effectiveCarrierSNI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	_, baseCfg, _ := startTestServer(t, true)
	baseCfg.SNI = "edge-telemetry.local"
	baseCfg.CoverHost = "edge-telemetry.local"
	cli, err := NewClient(baseCfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if cli.cfg.SNI != defaultDecoySNI || cli.cfg.CoverHost != defaultDecoySNI {
		t.Fatalf("expected NewClient to upgrade placeholder SNI & CoverHost to %q, got sni=%q cover=%q",
			defaultDecoySNI, cli.cfg.SNI, cli.cfg.CoverHost)
	}
}

func TestServerCloseTerminatesActiveCarrierImmediately(t *testing.T) {
	srv, cfg, _ := startTestServer(t, true)
	cli, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	socksAddr, err := cli.Start(context.Background())
	if err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer func() { _ = cli.Close() }()

	// Hold an open TCP upstream stream across the Mirage carrier.
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = upstreamLn.Close() }()
	go func() {
		c, aerr := upstreamLn.Accept()
		if aerr == nil {
			defer func() { _ = c.Close() }()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	_, portStr, _ := net.SplitHostPort(upstreamLn.Addr().String())
	port, _ := strconv.Atoi(portStr)

	streamConn, err := dialSOCKS5Connect(socksAddr, "", "", "127.0.0.1", uint16(port))
	if err != nil {
		t.Fatalf("dialSOCKS5Connect: %v", err)
	}
	defer func() { _ = streamConn.Close() }()

	done := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("Server.Close() hung while active carrier connection was open")
	}
}

func TestConnectAndUDPRecoverFromDroppedCarrierAndOversizedDatagram(t *testing.T) {
	_, cfg, _ := startTestServer(t, true)
	cli, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	socksAddr, err := cli.Start(context.Background())
	if err != nil {
		t.Fatalf("Client.Start: %v", err)
	}
	defer func() { _ = cli.Close() }()

	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = echoConn.Close() }()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, rerr := echoConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(append([]byte("OK:"), buf[:n]...), addr)
		}
	}()

	ctrl, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial SOCKS5: %v", err)
	}
	defer func() { _ = ctrl.Close() }()
	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	var authRep [2]byte
	if _, err := io.ReadFull(ctrl, authRep[:]); err != nil || authRep[1] != 0x00 {
		t.Fatalf("auth reply: %v %x", err, authRep)
	}
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var rep [10]byte
	if _, err := io.ReadFull(ctrl, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("udp associate reply: %v %x", err, rep)
	}
	relayPort := int(binary.BigEndian.Uint16(rep[8:10]))
	uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IP(rep[4:8]), Port: relayPort})
	if err != nil {
		t.Fatalf("DialUDP relay: %v", err)
	}
	defer func() { _ = uc.Close() }()
	echoAddr := echoConn.LocalAddr().(*net.UDPAddr)

	buildUDPPkt := func(payload []byte) []byte {
		pkt := make([]byte, 10+len(payload))
		pkt[3] = 0x01
		copy(pkt[4:8], echoAddr.IP.To4())
		binary.BigEndian.PutUint16(pkt[8:10], uint16(echoAddr.Port))
		copy(pkt[10:], payload)
		return pkt
	}

	// 1. Send an oversized 16.2 KiB datagram (exceeds MaxUDPPayload on Linux/Windows; Darwin caps sendto at maxdgram=9216).
	if _, err := uc.Write(buildUDPPkt(bytes.Repeat([]byte("X"), MaxUDPPayload+64))); err != nil && !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("oversized write: %v", err)
	}

	// Verify codec-level ErrFrameTooLarge never corrupts AEAD sequence state on active carrier.
	activeCarrier, err := cli.acquireCarrier(context.Background())
	if err != nil {
		t.Fatalf("acquireCarrier: %v", err)
	}
	_, directSend, directClose := activeCarrier.OpenClientUDP(func(byte, string, uint16, []byte) {})
	if ferr := directSend(AddrIPv4, "127.0.0.1", uint16(echoAddr.Port), make([]byte, MaxFrameBody)); !errors.Is(ferr, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got: %v", ferr)
	}
	directClose()

	// 2. Forcibly kill the active muxCarrier underneath the client!
	cli.poolMu.Lock()
	if cli.active != nil {
		_ = cli.active.mux.Close()
	}
	cli.poolMu.Unlock()

	// 3. Subsequent normal UDP packet on the SAME UDP ASSOCIATE must rebind to a fresh carrier and succeed!
	if _, err := uc.Write(buildUDPPkt([]byte("after-drop"))); err != nil {
		t.Fatalf("UDP write after carrier drop: %v", err)
	}
	_ = uc.SetReadDeadline(time.Now().Add(5 * time.Second))
	rbuf := make([]byte, 2048)
	n, err := uc.Read(rbuf)
	if err != nil {
		t.Fatalf("UDP read after carrier drop: %v", err)
	}
	if n <= 10 || string(rbuf[10:n]) != "OK:after-drop" {
		t.Fatalf("unexpected UDP payload after recovery: %q", string(rbuf[10:n]))
	}
}

func TestServerWarpDomainDetour(t *testing.T) {
	// Start a minimal mock SOCKS5 server representing local WARP (127.0.0.1:40000).
	warpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen warp: %v", err)
	}
	defer func() { _ = warpLn.Close() }()

	var warpHits sync.WaitGroup
	warpHits.Add(1)
	var hitOnce sync.Once
	go func() {
		for {
			c, aerr := warpLn.Accept()
			if aerr != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				var g [3]byte
				if _, err := io.ReadFull(nc, g[:]); err != nil {
					return
				}
				_, _ = nc.Write([]byte{0x05, 0x00})
				var rh [4]byte
				if _, err := io.ReadFull(nc, rh[:]); err != nil {
					return
				}
				_, _, err := readSOCKSAddr(nc, rh[3])
				if err != nil {
					return
				}
				hitOnce.Do(func() { warpHits.Done() })
				_, _ = nc.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
				_, _ = io.WriteString(nc, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nVIA_WARP!")
			}(c)
		}
	}()

	secB64, pinHex, certPEM, keyPEM, err := GenerateCredentials("ya.ru")
	if err != nil {
		t.Fatal(err)
	}
	sec, _ := DecodeSecret(secB64)
	pin, _, _ := DecodePin(pinHex)
	srv, err := NewServer(ServerConfig{
		ListenAddr:          "127.0.0.1:0",
		Secret:              sec,
		CertPEM:             certPEM,
		KeyPEM:              keyPEM,
		AllowPrivateTargets: true,
		WarpSOCKSAddr:       warpLn.Addr().String(),
		WarpDomains:         []string{"localhost"},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	_, portStr, _ := net.SplitHostPort(addr)
	portNum, _ := strconv.Atoi(portStr)
	cli, err := NewClient(&ClientConfig{
		ServerHost: "127.0.0.1",
		ServerPort: uint16(portNum),
		SNI:        "ya.ru",
		PinSHA256:  pin,
		PinHex:     pinHex,
		Secret:     sec,
	})
	if err != nil {
		t.Fatal(err)
	}
	socksAddr, err := cli.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	c, err := dialSOCKS5Connect(socksAddr, "", "", "localhost", 443)
	if err != nil {
		t.Fatalf("dialSOCKS5Connect via WARP detour: %v", err)
	}
	defer func() { _ = c.Close() }()
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "VIA_WARP!" {
		t.Fatalf("expected response from WARP SOCKS detour, got %q", string(body))
	}
	warpHits.Wait()
}

func TestMirageSNIPeekRoutesIPToWarp(t *testing.T) {
	// Capture a real TLS ClientHello with SNI="www.reddit.com" to verify both
	// extractTLSSNI and Mirage server IP-to-WARP routing when TUN sends IPv4.
	var helloBuf bytes.Buffer
	clientPipe, serverPipe := net.Pipe()
	go func() {
		defer serverPipe.Close()
		tmp := make([]byte, 4096)
		n, _ := serverPipe.Read(tmp)
		helloBuf.Write(tmp[:n])
	}()
	tlsCli := tls.Client(clientPipe, &tls.Config{ServerName: "www.reddit.com", InsecureSkipVerify: true})
	_ = tlsCli.SetDeadline(time.Now().Add(500 * time.Millisecond))
	_ = tlsCli.Handshake()
	_ = clientPipe.Close()

	hello := helloBuf.Bytes()
	if got := extractTLSSNI(hello); got != "www.reddit.com" {
		t.Fatalf("extractTLSSNI = %q, want www.reddit.com", got)
	}

	warpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer warpLn.Close()

	gotTarget := make(chan string, 1)
	go func() {
		c, err := warpLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		m := make([]byte, int(hdr[1]))
		_, _ = io.ReadFull(c, m)
		_, _ = c.Write([]byte{0x05, 0x00})
		var rh [4]byte
		if _, err := io.ReadFull(c, rh[:]); err != nil {
			return
		}
		host, port, err := readSOCKSAddr(c, rh[3])
		if err != nil {
			return
		}
		gotTarget <- fmt.Sprintf("%s:%d", host, port)
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
		peek := make([]byte, len(hello))
		_, _ = io.ReadFull(c, peek)
		_, _ = c.Write([]byte("SNI_WARP_OK"))
	}()

	secB64, pinHex, certPEM, keyPEM, err := GenerateCredentials("ya.ru")
	if err != nil {
		t.Fatal(err)
	}
	sec, _ := DecodeSecret(secB64)
	pin, _, _ := DecodePin(pinHex)
	srv, err := NewServer(ServerConfig{
		ListenAddr:          "127.0.0.1:0",
		Secret:              sec,
		CertPEM:             certPEM,
		KeyPEM:              keyPEM,
		AllowPrivateTargets: true,
		WarpSOCKSAddr:       warpLn.Addr().String(),
		WarpDomains:         []string{"reddit.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	_, portStr, _ := net.SplitHostPort(addr)
	portNum, _ := strconv.Atoi(portStr)
	cli, err := NewClient(&ClientConfig{
		ServerHost: "127.0.0.1",
		ServerPort: uint16(portNum),
		SNI:        "ya.ru",
		PinSHA256:  pin,
		PinHex:     pinHex,
		Secret:     sec,
	})
	if err != nil {
		t.Fatal(err)
	}
	socksAddr, err := cli.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()

	// Connect using a raw IPv4 destination on port 443 (just like sing-box TUN does).
	conn, err := dialSOCKS5Connect(socksAddr, "", "", "127.0.0.1", 443)
	if err != nil {
		t.Fatalf("dialSOCKS5Connect IPv4:443: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(hello); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	reply := make([]byte, 11)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if string(reply) != "SNI_WARP_OK" {
		t.Fatalf("got %q, want SNI_WARP_OK", string(reply))
	}
	select {
	case target := <-gotTarget:
		if target != "www.reddit.com:443" {
			t.Fatalf("WARP target = %q, want www.reddit.com:443", target)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WARP detour was not invoked via SNI peek")
	}
}
