package selfhost

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A real SSH handshake and session, with no access to the host shell.
func TestPinnedSSHSession(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	var passwordUses atomic.Int32
	cfg := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, pwd []byte) (*ssh.Permissions, error) {
		passwordUses.Add(1)
		if string(pwd) != "test-only" || meta.User() != "user" {
			return nil, fmt.Errorf("bad test login")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	transcript := make(chan string, 1)
	type reply struct {
		text string
		code uint32
	}
	replies := make(chan reply, 1)
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(requests)
				for msg := range channels {
					ch, reqs, err := msg.Accept()
					if err != nil {
						return
					}
					for req := range reqs {
						if req.Type != "exec" {
							req.Reply(false, nil)
							continue
						}
						var exec struct{ Command string }
						ssh.Unmarshal(req.Payload, &exec)
						req.Reply(true, nil)
						program, err := io.ReadAll(ch)
						if err != nil {
							return
						}
						transcript <- exec.Command + "\n" + string(program)
						response := <-replies
						fmt.Fprint(ch, response.text)
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{response.code}))
						ch.Close()
						break
					}
				}
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	server := Server{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, User: "user", Password: "test-only"}
	pin, err := ProbeFingerprint(ctx, server)
	if err != nil || pin != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("probe: %s %v", pin, err)
	}
	server.Fingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	if _, err := Run(ctx, server, Status); err == nil {
		t.Fatal("accepted a changed host key")
	}
	if passwordUses.Load() != 0 {
		t.Fatal("sent credentials before authenticating the server")
	}
	server.Fingerprint = pin
	replies <- reply{"SRKN1\tSTATUS\tvpn:stopped\tsocks:missing\n", 0}
	got, err := Run(ctx, server, Status)
	if err != nil || got.Status != "VPN: остановлен · SOCKS5: не установлен" {
		t.Fatalf("status: %v %v", got, err)
	}
	entry := <-transcript
	expected := "exec sudo -n sh -s -- status " + strings.Repeat("0", 32) + " 127.0.0.1\n"
	if entry != expected+strings.ReplaceAll(script, "\r\n", "\n") || strings.Contains(entry, server.Password) {
		t.Fatal("unexpected command or script")
	}
	if passwordUses.Load() != 1 {
		t.Fatal("expected one password authentication")
	}
	client, err := verifiedSSH(ctx, server)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	f := Forward{client: client, done: ctx.Done()}
	for _, tc := range []struct {
		reply
		only bool
	}{
		{reply{"ipv4-only", 0}, true},
		{reply{"", 0}, false},
		{reply{"ipv4-only", 1}, false},
		{reply{"unexpected", 0}, false},
	} {
		replies <- tc.reply
		if f.IPv4Only(ctx) != tc.only {
			t.Fatalf("unexpected IPv4-only detection for %+v", tc)
		}
		select {
		case command := <-transcript:
			if !strings.Contains(command, "ip -6 route show default") || !strings.Contains(command, "ip -6 -o addr show scope global") || strings.Contains(command, "sudo") {
				t.Fatal("unexpected VPS capability check")
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func TestOnlyValidHTTPSProfiles(t *testing.T) {
	u := "naive+https://u" + strings.Repeat("1", 32) + ":" + strings.Repeat("a", 48) + "@sorryrkn.invalid:443/?sni=example.org"
	record := "SRKN1\tHTTPS\t" + u + "\n"
	r, err := parseResult("2001:db8::1", InstallHTTPS, record)
	if err != nil || !strings.Contains(r.NodeURL, "@[2001:db8::1]:443/") {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(record, "?sni=", "?ca=AAAA&sni=", 1), strings.Replace(record, "sorryrkn.invalid", "injected.invalid", 1), record + "extra record"} {
		if _, err := parseResult("example.org", InstallHTTPS, bad); err == nil {
			t.Fatal("accepted malformed HTTPS profile")
		}
	}
}

func TestExtendedProtocolsAndFleetParsing(t *testing.T) {
	mir := "SRKN1\tMIRAGE\tmirage://" + strings.Repeat("Q", 43) + "@sorryrkn.invalid:2096?sni=edge-telemetry.local&pin=" + strings.Repeat("a", 64) + "#Mirage"
	r, err := parseResult("203.0.113.5", InstallMirage, mir)
	if err != nil || !strings.Contains(r.NodeURL, "@203.0.113.5:2096?") {
		t.Fatalf("mirage parse: %+v %v", r, err)
	}

	hy := "SRKN1\tHY2\thy2://pass@sorryrkn.invalid:8443?sni=edge.cloudflare.com&spki=AAAA#Hy2"
	r, err = parseResult("203.0.113.5", InstallHy2, hy)
	if err != nil || !strings.Contains(r.NodeURL, "@203.0.113.5:8443?") {
		t.Fatalf("hy2 parse: %+v %v", r, err)
	}

	gr := "SRKN1\tGRPC\tvless://137001ca-1c37-4f48-a2d3-3d72253b051c@sorryrkn.invalid:2053?type=grpc&security=reality&pbk=pub&sni=www.microsoft.com#gRPC"
	r, err = parseResult("203.0.113.5", InstallGRPC, gr)
	if err != nil || !strings.Contains(r.NodeURL, "@203.0.113.5:2053?") {
		t.Fatalf("grpc parse: %+v %v", r, err)
	}

	sp := "SRKN1\tSOCKS-PUB\t10808\tsrkn_abcd\tsecret-pw-123"
	r, err = parseResult("203.0.113.5", InstallPublicSOCKS, sp)
	if err != nil || r.SOCKSPort != 10808 || !strings.Contains(r.TelegramURL, "tg://socks?") || !strings.Contains(r.PublicSOCKSURL, "@203.0.113.5:10808") {
		t.Fatalf("socks-pub parse: %+v %v", r, err)
	}

	fl := "SRKN1\tFLEET\thttps:running\tmirage:running\treality:stopped\thy2:missing\tgrpc:missing\tss2022:missing\tsocks_ssh:missing\tsocks_pub:running"
	r, err = parseResult("203.0.113.5", FleetStatus, fl)
	if err != nil || r.Fleet["mirage"] != "running" || r.Fleet["socks_pub"] != "running" {
		t.Fatalf("fleet parse: %+v %v", r, err)
	}

	pr, err := parseResult("203.0.113.5", PurgeAll, "SRKN1\tPURGED\tall")
	if err != nil || pr.Status == "" {
		t.Fatalf("purge parse: %+v %v", pr, err)
	}

	if _, err := parseResult("203.0.113.5", InstallMirage, strings.Replace(mir, "sorryrkn.invalid", "evil.example", 1)); err == nil {
		t.Fatal("accepted injected host in mirage profile")
	}
}
func TestCancellationInterruptsHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := ProbeFingerprint(ctx, Server{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port})
		done <- err
	}()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled probe succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handshake did not cancel")
	}
}

// The VPS shell must leave the variable intact for systemd to expand.
// systemd 249 supports LoadCredential but rejects the newer %d specifier.
func TestCredentialPathsOnSystemd249(t *testing.T) {
	for name, script := range map[string]string{
		"https": script, "reality": realityScript, "mirage": mirageScript, "fleet": protocolsScript,
	} {
		for _, line := range strings.Split(script, "\n") {
			if !strings.HasPrefix(line, "LoadCredential=") {
				continue
			}
			credential, _, ok := strings.Cut(strings.TrimPrefix(line, "LoadCredential="), ":")
			if !ok {
				t.Fatalf("%s: malformed LoadCredential", name)
			}
			if credential == "password" {
				continue
			} // Python reads os.environ directly.
			if !strings.Contains(script, `\${CREDENTIALS_DIRECTORY}/`+credential) || strings.Contains(script, "%d/") {
				t.Errorf("%s: invalid credential path for %s", name, credential)
			}
		}
	}
}

func TestSSHForwardPoolOvercomesPerConnectionMaxSessions(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}

	// Upstream target echo server (simulates 127.0.0.1:11082 VLESS relay).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				_, _ = io.Copy(nc, nc)
			}(c)
		}
	}()

	var totalSSHConns atomic.Int32
	sshCfg := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, pwd []byte) (*ssh.Permissions, error) {
			if meta.User() == "user" && string(pwd) == "pw" {
				return nil, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	sshCfg.AddHostKey(signer)

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()

	// Enforce OpenSSH default MaxSessions=10 strictly per SSH connection!
	go func() {
		for {
			raw, aerr := sshLn.Accept()
			if aerr != nil {
				return
			}
			totalSSHConns.Add(1)
			go func(nc net.Conn) {
				defer nc.Close()
				sconn, chans, reqs, serr := ssh.NewServerConn(nc, sshCfg)
				if serr != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				var activeChans atomic.Int32
				for newCh := range chans {
					if newCh.ChannelType() != "direct-tcpip" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					if activeChans.Add(1) > 10 {
						activeChans.Add(-1)
						_ = newCh.Reject(ssh.ResourceShortage, "MaxSessions 10 exceeded")
						continue
					}
					ch, chReqs, cerr := newCh.Accept()
					if cerr != nil {
						activeChans.Add(-1)
						continue
					}
					go ssh.DiscardRequests(chReqs)
					go func(c ssh.Channel) {
						defer activeChans.Add(-1)
						defer c.Close()
						up, uerr := net.Dial("tcp", echoLn.Addr().String())
						if uerr != nil {
							return
						}
						defer up.Close()
						go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
						_, _ = io.Copy(c, up)
					}(ch)
				}
			}(raw)
		}
	}()

	srv := Server{
		Host:        "127.0.0.1",
		Port:        sshLn.Addr().(*net.TCPAddr).Port,
		User:        "user",
		Password:    "pw",
		Fingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fwd, err := openLoopback(ctx, srv, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("openLoopback: %v", err)
	}
	defer fwd.Close()

	// Hold 24 simultaneous open channels across the forward (3x above a single connection's cap!).
	const concurrency = 24
	readyBarrier := make(chan struct{})
	errs := make(chan error, concurrency)
	var opened sync.WaitGroup
	opened.Add(concurrency)
	var finished sync.WaitGroup
	finished.Add(concurrency)

	for i := 0; i < concurrency; i++ {
		go func(idx int) {
			defer finished.Done()
			c, derr := net.DialTimeout("tcp", fwd.Address(), 5*time.Second)
			if derr != nil {
				opened.Done()
				errs <- derr
				return
			}
			defer c.Close()
			msg := fmt.Sprintf("stream-%02d-ok", idx)
			if _, werr := c.Write([]byte(msg)); werr != nil {
				opened.Done()
				errs <- werr
				return
			}
			buf := make([]byte, len(msg))
			if _, rerr := io.ReadFull(c, buf); rerr != nil {
				opened.Done()
				errs <- rerr
				return
			}
			if string(buf) != msg {
				opened.Done()
				errs <- fmt.Errorf("got %q want %q", string(buf), msg)
				return
			}
			opened.Done()
			<-readyBarrier // Hold channel open while all 24 are live simultaneously!
		}(i)
	}

	opened.Wait()
	close(readyBarrier)
	finished.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent SSH forward stream failed: %v", e)
	}
	if totalSSHConns.Load() < 3 {
		t.Fatalf("expected SSH pool to open >= 3 SSH connections for 24 simultaneous channels, opened %d", totalSSHConns.Load())
	}
}

func TestKeyboardInteractiveAuthFallback(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	var kbdUses atomic.Int32
	cfg := &ssh.ServerConfig{
		KeyboardInteractiveCallback: func(conn ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			kbdUses.Add(1)
			answers, err := client(conn.User(), "", []string{"Password: "}, []bool{false})
			if err != nil || len(answers) != 1 || answers[0] != "kbd-secret" {
				return nil, fmt.Errorf("bad kbd password")
			}
			return nil, nil
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				sc, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for range chans {
				}
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv := Server{
		Host:        "127.0.0.1",
		Port:        ln.Addr().(*net.TCPAddr).Port,
		User:        "root",
		Password:    "kbd-secret",
		Fingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
	}
	cli, err := verifiedSSH(ctx, srv)
	if err != nil {
		t.Fatalf("verifiedSSH keyboard-interactive failed: %v", err)
	}
	_ = cli.Close()
	if kbdUses.Load() != 1 {
		t.Fatalf("expected 1 keyboard-interactive auth, got %d", kbdUses.Load())
	}
}
