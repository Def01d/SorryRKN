//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sorryrkn/internal/mirage"
)

func TestUserServerLifecycleAndAPIs(t *testing.T) {
	dir := t.TempDir()
	tok := "0123456789abcdef0123456789abcdef"
	sock := filepath.Join(dir, "user.sock")

	app, err := newUserServerApp(dir, filepath.Join(dir, "missing-daemon.sock"), filepath.Join(dir, "missing-daemon.token"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sock)
	}()

	srv := &http.Server{Handler: authMiddleware(tok, app.handler())}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	// Unauthorized request must fail
	code, err := callUnixJSON(context.Background(), sock, "wrong-token", http.MethodGet, "/api/state", nil, nil)
	if err != nil || code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong token, got code=%d err=%v", code, err)
	}

	// State GET
	var stateResp map[string]any
	code, err = callUnixJSON(context.Background(), sock, tok, http.MethodGet, "/api/state", nil, &stateResp)
	if err != nil || code != http.StatusOK || stateResp["version"] != macOSAppVersion {
		t.Fatalf("state failed: code=%d err=%v resp=%+v", code, err, stateResp)
	}

	// Apps discovery GET
	var appsResp struct {
		Apps []map[string]any `json:"apps"`
	}
	code, err = callUnixJSON(context.Background(), sock, tok, http.MethodGet, "/api/apps", nil, &appsResp)
	if err != nil || code != http.StatusOK || len(appsResp.Apps) == 0 {
		t.Fatalf("apps failed: code=%d err=%v len=%d", code, err, len(appsResp.Apps))
	}

	// Config POST updating Kill Switch apps
	ksOn := true
	verifyOn := true
	code, err = callUnixJSON(context.Background(), sock, tok, http.MethodPost, "/api/config", map[string]any{
		"kill_switch_enabled":   ksOn,
		"kill_switch_verify_ip": verifyOn,
		"kill_switch_apps":      []string{"/Applications/Telegram.app", "curl"},
		"direct_domains":        []string{"example.ru"},
	}, &stateResp)
	if err != nil || code != http.StatusOK {
		t.Fatalf("config update failed: code=%d err=%v", code, err)
	}

	// Import Mirage subscription node
	sec, pin, _, _, _ := mirage.GenerateCredentials("edge.example.org")
	mirageURI := "mirage://" + sec + "@198.51.100.2:2096?sni=edge.example.org&pin=" + pin + "#TestMacMirage"
	code, err = callUnixJSON(context.Background(), sock, tok, http.MethodPost, "/api/subscriptions/import", map[string]any{
		"input": mirageURI,
	}, &stateResp)
	if err != nil || code != http.StatusOK {
		t.Fatalf("import failed: code=%d err=%v", code, err)
	}

	// Connect without privileged daemon running should report needs_elevation
	var elevResp map[string]any
	code, err = callUnixJSON(context.Background(), sock, tok, http.MethodPost, "/api/vpn/connect", map[string]any{}, &elevResp)
	if err != nil || code != http.StatusPreconditionRequired || elevResp["needs_elevation"] != true {
		t.Fatalf("expected needs_elevation=true without daemon, got code=%d err=%v resp=%+v", code, err, elevResp)
	}
}

func TestLaunchDaemonPlistAndInstallHelperFiles(t *testing.T) {
	tmpDir := t.TempDir()
	srcEngine := filepath.Join(tmpDir, "sorryrkn-engine")
	srcSB := filepath.Join(tmpDir, "sing-box")
	if err := os.WriteFile(srcEngine, []byte("#!/bin/sh\necho engine\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcSB, []byte("#!/bin/sh\necho sb\n"), 0755); err != nil {
		t.Fatal(err)
	}

	dstDir := filepath.Join(tmpDir, "helper")
	dstEng, dstSB, err := installHelperBinaries(srcEngine, srcSB, dstDir)
	if err != nil {
		t.Fatalf("installHelperBinaries failed: %v", err)
	}
	if info, err := os.Stat(dstEng); err != nil || info.Mode()&0111 == 0 {
		t.Fatalf("expected executable dstEngine, got err=%v", err)
	}
	if info, err := os.Stat(dstSB); err != nil || info.Mode()&0111 == 0 {
		t.Fatalf("expected executable dstSingBox, got err=%v", err)
	}

	plistBytes, err := renderLaunchDaemonPlist(dstEng, dstSB, "/var/run/sorryrkn-tunnel.sock", "/var/run/sorryrkn-tunnel.token", 501, helperLogPath)
	if err != nil {
		t.Fatalf("renderLaunchDaemonPlist failed: %v", err)
	}
	plistStr := string(plistBytes)
	for _, want := range []string{helperLabel, dstEng, dstSB, "--owner-uid", "<string>501</string>", "<true/>", "<key>KeepAlive</key>", "<key>NumberOfFiles</key>", "<integer>16384</integer>"} {
		if !strings.Contains(plistStr, want) {
			t.Fatalf("plist missing %q:\n%s", want, plistStr)
		}
	}
	plistPath := filepath.Join(tmpDir, "test.plist")
	if err := os.WriteFile(plistPath, plistBytes, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/usr/bin/plutil"); err == nil {
		if out, err := exec.Command("/usr/bin/plutil", "-lint", plistPath).CombinedOutput(); err != nil {
			t.Fatalf("plutil -lint failed: %v (%s)", err, string(out))
		}
	}
}

func TestCallTunnelNoFalseElevationWhenDaemonHealthy(t *testing.T) {
	dir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "srkn-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	userTok := "0123456789abcdef0123456789abcdef"
	userSock := filepath.Join(sockDir, "user.sock")
	tunTok := "fedcba9876543210fedcba9876543210"
	tunTokFile := filepath.Join(dir, "tun.token")
	if err := os.WriteFile(tunTokFile, []byte(tunTok+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tunSock := filepath.Join(sockDir, "tun.sock")

	// Start a fake privileged daemon whose /tunnel/status succeeds with matching version
	// while /tunnel/connect exceeds request deadline / returns error.
	tunMux := http.NewServeMux()
	tunMux.HandleFunc("/tunnel/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"daemon_version": macOSAppVersion,
			"status":         map[string]any{"state": "off"},
		})
	})
	tunMux.HandleFunc("/tunnel/connect", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(2 * time.Second):
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "simulated failure"})
		}
	})
	tunLn, err := net.Listen("unix", tunSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tunLn.Close() }()
	tunSrv := &http.Server{Handler: authMiddleware(tunTok, tunMux)}
	go func() { _ = tunSrv.Serve(tunLn) }()
	defer func() { _ = tunSrv.Close() }()

	app, err := newUserServerApp(dir, tunSock, tunTokFile)
	if err != nil {
		t.Fatal(err)
	}
	userLn, err := net.Listen("unix", userSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = userLn.Close() }()
	userSrv := &http.Server{Handler: authMiddleware(userTok, app.handler())}
	go func() { _ = userSrv.Serve(userLn) }()
	defer func() { _ = userSrv.Close() }()

	sec, pin, _, _, _ := mirage.GenerateCredentials("edge.example.org")
	mirageURI := "mirage://" + sec + "@198.51.100.2:2096?sni=edge.example.org&pin=" + pin + "#Test"
	code, err := callUnixJSON(context.Background(), userSock, userTok, http.MethodPost, "/api/subscriptions/import", map[string]any{"input": mirageURI}, nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("import failed: code=%d err=%v", code, err)
	}

	shortCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	code, out, err := app.callTunnel(shortCtx, "/tunnel/connect", map[string]any{"profile": map[string]any{"Link": mirageURI}})
	if err != nil {
		t.Fatalf("callTunnel returned unexpected error: %v", err)
	}
	if code == http.StatusPreconditionRequired || out["needs_elevation"] == true {
		t.Fatalf("callTunnel falsely demanded elevation on transient POST error: code=%d out=%+v", code, out)
	}
	if code != http.StatusBadGateway {
		t.Fatalf("expected 502 BadGateway when daemon stays healthy, got code=%d out=%s", code, func() string {
			b, _ := json.Marshal(out)
			return string(b)
		}())
	}
}
