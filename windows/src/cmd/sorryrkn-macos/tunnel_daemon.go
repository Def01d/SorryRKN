//go:build darwin

package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"sorryrkn/internal/tunnel"
)

type tunnelConnectReq struct {
	Profile           tunnel.Profile `json:"profile"`
	ExcludedApps      []string       `json:"excluded_apps"`
	KillSwitchEnabled bool           `json:"kill_switch_enabled"`
	KillSwitchApps    []string       `json:"kill_switch_apps"`
	StrictGlobal      bool           `json:"strict_global"`
	TerminateOnDrop   bool           `json:"terminate_on_drop"`
	VerifyIP          bool           `json:"verify_ip"`
	DirectDomains     []string       `json:"direct_domains"`
}

type tunnelDisconnectReq struct {
	KeepKillSwitch bool `json:"keep_kill_switch"`
}

func runTunnelDaemon(args []string) error {
	fs := flag.NewFlagSet("tunnel-daemon", flag.ContinueOnError)
	sockPath := fs.String("socket", "/var/run/sorryrkn-tunnel.sock", "unix socket path")
	tokenFile := fs.String("token-file", "/var/run/sorryrkn-tunnel.token", "auth token path")
	singBoxPath := fs.String("singbox", "", "path to sing-box binary")
	ownerUID := fs.Int("owner-uid", -1, "uid allowed to access socket")
	noPF := fs.Bool("no-pf", false, "disable pfctl kernel rules (testing)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	signal.Ignore(syscall.SIGHUP)
	fmt.Fprintf(os.Stderr, "[%s] tunnel-daemon %s starting (pid=%d, owner-uid=%d, sock=%s)\n",
		time.Now().Format(time.RFC3339), macOSAppVersion, os.Getpid(), *ownerUID, *sockPath)

	token, err := ensureTokenFile(*tokenFile)
	if err != nil {
		return err
	}
	if *ownerUID >= 0 {
		_ = os.Chown(*tokenFile, *ownerUID, -1)
	}
	_ = os.Chmod(*tokenFile, 0600)

	_ = os.MkdirAll(filepath.Dir(*sockPath), 0755)
	_ = os.Remove(*sockPath)

	ln, err := net.Listen("unix", *sockPath)
	if err != nil {
		return err
	}
	if *ownerUID >= 0 {
		_ = os.Chown(*sockPath, *ownerUID, -1)
	}
	_ = os.Chmod(*sockPath, 0600)

	ctrl := tunnel.NewDarwinController(*singBoxPath, !*noPF)

	mux := http.NewServeMux()
	mux.HandleFunc("/tunnel/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"daemon_version": macOSAppVersion,
			"status":         ctrl.Status(),
		})
	})
	mux.HandleFunc("/tunnel/connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req tunnelConnectReq
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		connCtx, connCancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer connCancel()
		err := ctrl.ConnectVPN(connCtx, tunnel.DarwinOptions{
			Profile:           req.Profile,
			ExcludedApps:      req.ExcludedApps,
			KillSwitchEnabled: req.KillSwitchEnabled,
			KillSwitchApps:    req.KillSwitchApps,
			StrictGlobal:      req.StrictGlobal,
			TerminateOnDrop:   req.TerminateOnDrop,
			VerifyIP:          req.VerifyIP,
			DirectDomains:     req.DirectDomains,
		})
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "daemon_version": macOSAppVersion, "error": err.Error(), "status": ctrl.Status()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "daemon_version": macOSAppVersion, "status": ctrl.Status()})
	})
	mux.HandleFunc("/tunnel/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req tunnelDisconnectReq
		_ = decodeJSON(r, &req)
		if err := ctrl.DisconnectVPN(req.KeepKillSwitch); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "daemon_version": macOSAppVersion, "error": err.Error(), "status": ctrl.Status()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "daemon_version": macOSAppVersion, "status": ctrl.Status()})
	})
	mux.HandleFunc("/tunnel/guard", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req tunnelConnectReq
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		guardCtx, guardCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer guardCancel()
		err := ctrl.ArmGuard(guardCtx, tunnel.DarwinOptions{
			Profile:           req.Profile,
			ExcludedApps:      req.ExcludedApps,
			KillSwitchEnabled: true,
			KillSwitchApps:    req.KillSwitchApps,
			StrictGlobal:      req.StrictGlobal,
			TerminateOnDrop:   req.TerminateOnDrop,
			VerifyIP:          req.VerifyIP,
			DirectDomains:     req.DirectDomains,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "daemon_version": macOSAppVersion, "error": err.Error(), "status": ctrl.Status()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "daemon_version": macOSAppVersion, "status": ctrl.Status()})
	})
	mux.HandleFunc("/tunnel/disarm", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		ctrl.Disarm()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "daemon_version": macOSAppVersion, "status": ctrl.Status()})
	})

	srv := &http.Server{Handler: authMiddleware(token, mux)}
	mux.HandleFunc("/tunnel/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		ctrl.Disarm()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "daemon_version": macOSAppVersion})
		go func() {
			time.Sleep(50 * time.Millisecond)
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = srv.Shutdown(shutCtx)
			cancel()
			_ = os.Remove(*sockPath)
		}()
	})
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-sigCh
		fmt.Fprintf(os.Stderr, "[%s] tunnel-daemon %s received signal %v, disarming...\n",
			time.Now().Format(time.RFC3339), macOSAppVersion, sig)
		ctrl.Disarm()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		_ = os.Remove(*sockPath)
	}()

	err = srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
