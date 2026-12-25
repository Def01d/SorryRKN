//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"sorryrkn/internal/core"
	"sorryrkn/internal/platform"
	"sorryrkn/internal/selfhost"
	"sorryrkn/internal/tunnel"
)

type protocolSpec struct {
	Key        string `json:"key"`
	Title      string `json:"title"`
	Summary    string `json:"summary"`
	InstallAct selfhost.Action
	ExportAct  selfhost.Action
	StopAct    selfhost.Action
	PurgeAct   selfhost.Action
}

var vpnProtocolsList = []protocolSpec{
	{
		Key:        "mirage",
		Title:      "SRKN-Mirage v1 («Мираж»)",
		Summary:    "TCP 2096 · Анти-DPI, uTLS Chrome + обфускация",
		InstallAct: selfhost.InstallMirage,
		ExportAct:  selfhost.ExportMirage,
		StopAct:    selfhost.StopMirage,
		PurgeAct:   selfhost.PurgeMirage,
	},
	{
		Key:        "reality",
		Title:      "VLESS + REALITY Vision",
		Summary:    "TCP 8443 · Vision, маскировка под TLS 1.3",
		InstallAct: selfhost.InstallTCP,
		ExportAct:  selfhost.ExportTCP,
		StopAct:    selfhost.StopTCP,
		PurgeAct:   selfhost.PurgeTCP,
	},
	{
		Key:        "https",
		Title:      "HTTPS / NaïveProxy",
		Summary:    "TCP 443 · трафик Chrome HTTP/2 + UDP",
		InstallAct: selfhost.InstallHTTPS,
		ExportAct:  selfhost.ExportHTTPS,
		StopAct:    selfhost.StopHTTPS,
		PurgeAct:   selfhost.PurgeHTTPS,
	},
	{
		Key:        "hy2",
		Title:      "Hysteria2 + Salamander",
		Summary:    "UDP 8443 · быстрый QUIC с обфускацией",
		InstallAct: selfhost.InstallHy2,
		ExportAct:  selfhost.ExportHy2,
		StopAct:    selfhost.StopHy2,
		PurgeAct:   selfhost.PurgeHy2,
	},
	{
		Key:        "grpc",
		Title:      "VLESS + REALITY gRPC",
		Summary:    "TCP 2053 · мультиплексированный HTTP/2",
		InstallAct: selfhost.InstallGRPC,
		ExportAct:  selfhost.ExportGRPC,
		StopAct:    selfhost.StopGRPC,
		PurgeAct:   selfhost.PurgeGRPC,
	},
	{
		Key:        "ss2022",
		Title:      "Shadowsocks 2022",
		Summary:    "TCP+UDP 2083 · AEAD 2022-blake3-aes-256-gcm",
		InstallAct: selfhost.InstallSS2022,
		ExportAct:  selfhost.ExportSS2022,
		StopAct:    selfhost.StopSS2022,
		PurgeAct:   selfhost.PurgeSS2022,
	},
}

type userServerApp struct {
	mu             sync.Mutex
	dataDir        string
	configPath     string
	vaultPath      string
	serversPath    string
	tunnelSock     string
	tunnelToken    string
	config         core.Config
	vault          tunnel.Library
	servers        serverPrefs
	logs           []string
}

func defaultMacDataDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), "SorryRKN")
	}
	return filepath.Join(home, "Library", "Application Support", "SorryRKN")
}

func newUserServerApp(dataDir, tunnelSock, tunnelTokenFile string) (*userServerApp, error) {
	if dataDir == "" {
		dataDir = defaultMacDataDir()
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(dataDir, "config.json")
	vaultPath := filepath.Join(dataDir, "vault.dat")
	serversPath := filepath.Join(dataDir, "servers.dat")

	cfg := core.LoadConfig(cfgPath)
	vault, err := tunnel.Load(vaultPath)
	if err != nil {
		return nil, err
	}
	srvs, err := loadServerPrefs(serversPath)
	if err != nil {
		return nil, err
	}
	// Normalize any legacy human-readable fleet status strings into canonical states.
	for i := range srvs.Servers {
		for k, v := range srvs.Servers[i].Fleet {
			if v != "running" && v != "stopped" && v != "missing" {
				if srvs.Servers[i].Nodes[k] != "" {
					srvs.Servers[i].Fleet[k] = "running"
				} else {
					delete(srvs.Servers[i].Fleet, k)
				}
			}
		}
	}

	app := &userServerApp{
		dataDir:     dataDir,
		configPath:  cfgPath,
		vaultPath:   vaultPath,
		serversPath: serversPath,
		tunnelSock:  tunnelSock,
		tunnelToken: tunnelTokenFile,
		config:      cfg,
		vault:       vault,
		servers:     srvs,
	}
	app.appendLog("Движок SorryRKN macOS готов.")
	return app, nil
}

func (a *userServerApp) appendLog(msg string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), msg)
	a.logs = append(a.logs, line)
	if len(a.logs) > 200 {
		a.logs = append([]string(nil), a.logs[len(a.logs)-200:]...)
	}
}

func (a *userServerApp) queryTunnelStatus(ctx context.Context) (tunnel.DarwinStatus, bool, bool) {
	tok, err := readTokenFile(a.tunnelToken)
	if err != nil {
		return tunnel.DarwinStatus{State: tunnel.KSStateOff}, false, false
	}
	var resp struct {
		OK            bool                `json:"ok"`
		DaemonVersion string              `json:"daemon_version"`
		Status        tunnel.DarwinStatus `json:"status"`
	}
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return tunnel.DarwinStatus{State: tunnel.KSStateOff}, false, false
		}
		sctx, scancel := context.WithTimeout(ctx, 4*time.Second)
		code, err := callUnixJSONWithTimeout(sctx, a.tunnelSock, tok, http.MethodGet, "/tunnel/status", nil, &resp, 4*time.Second)
		scancel()
		if err == nil && code == http.StatusOK {
			return resp.Status, true, resp.DaemonVersion == macOSAppVersion
		}
		// Only retry transiently if the socket file itself is present (daemon restarting or momentarily busy).
		if _, serr := os.Stat(a.tunnelSock); serr != nil {
			break
		}
		if attempt == 0 {
			select {
			case <-ctx.Done():
				return tunnel.DarwinStatus{State: tunnel.KSStateOff}, false, false
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	return tunnel.DarwinStatus{State: tunnel.KSStateOff}, false, false
}

func (a *userServerApp) callTunnel(ctx context.Context, path string, body any) (int, map[string]any, error) {
	_, running, versionOK := a.queryTunnelStatus(ctx)
	if !running || !versionOK {
		return http.StatusPreconditionRequired, map[string]any{
			"needs_elevation": true,
			"error":           "требуется установка или обновление системного помощника SorryRKN",
		}, nil
	}
	tok, err := readTokenFile(a.tunnelToken)
	if err != nil {
		return http.StatusPreconditionRequired, map[string]any{"needs_elevation": true, "error": "требуется запуск системного помощника"}, nil
	}
	var out map[string]any
	code, err := callUnixJSON(ctx, a.tunnelSock, tok, http.MethodPost, path, body, &out)
	if err != nil {
		// Re-check with a fresh short context so a timed-out POST ctx does not look like a dead daemon.
		recheckCtx, recheckCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, stillRunning, stillVersionOK := a.queryTunnelStatus(recheckCtx)
		recheckCancel()
		if !stillRunning || !stillVersionOK {
			return http.StatusPreconditionRequired, map[string]any{"needs_elevation": true, "error": "системный помощник не запущен"}, nil
		}
		return http.StatusBadGateway, map[string]any{
			"error": fmt.Sprintf("системный помощник не успел выполнить %s: %v", path, err),
		}, nil
	}
	return code, out, nil
}

func (a *userServerApp) stateSnapshot(ctx context.Context) map[string]any {
	tunStatus, daemonRunning, _ := a.queryTunnelStatus(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	logsCopy := make([]string, len(a.logs))
	copy(logsCopy, a.logs)
	return map[string]any{
		"version":          macOSAppVersion,
		"core_version":     core.Version,
		"daemon_running":   daemonRunning,
		"config":           a.config,
		"tunnel":           tunStatus,
		"vault":            a.vault,
		"active_server_id": a.servers.ActiveID,
		"servers":          sanitizeServersForClient(a.servers.Servers),
		"protocols":        vpnProtocolsList,
		"logs":             logsCopy,
	}
}

func (a *userServerApp) selectedProfileLocked() (tunnel.Profile, error) {
	if a.vault.SelectedSource < 0 || a.vault.SelectedSource >= len(a.vault.Sources) {
		return tunnel.Profile{}, errors.New("сначала добавьте сервер или подписку")
	}
	src := a.vault.Sources[a.vault.SelectedSource]
	if a.vault.SelectedNode < 0 || a.vault.SelectedNode >= len(src.Profiles) {
		return tunnel.Profile{}, errors.New("выберите узел VPN")
	}
	return src.Profiles[a.vault.SelectedNode], nil
}

func (a *userServerApp) rebuildManagedServerSourceLocked() {
	var profiles []tunnel.Profile
	for _, srv := range a.servers.Servers {
		for _, spec := range vpnProtocolsList {
			link := strings.TrimSpace(srv.Nodes[spec.Key])
			if link == "" {
				continue
			}
			profiles = append(profiles, tunnel.Profile{
				Name:     fmt.Sprintf("%s · %s", srv.Name, spec.Title),
				Protocol: spec.Key,
				Link:     link,
			})
		}
	}
	managedIdx := -1
	for i, src := range a.vault.Sources {
		if src.ManagedID == "selfhost-vps" {
			managedIdx = i
			break
		}
	}
	if len(profiles) == 0 {
		if managedIdx >= 0 {
			a.vault.Sources = append(a.vault.Sources[:managedIdx], a.vault.Sources[managedIdx+1:]...)
			if a.vault.SelectedSource >= len(a.vault.Sources) {
				a.vault.SelectedSource = max(0, len(a.vault.Sources)-1)
				a.vault.SelectedNode = 0
			}
		}
		return
	}
	src := tunnel.Source{
		ManagedID: "selfhost-vps",
		Name:      "Мои серверы (VPS)",
		Profiles:  profiles,
	}
	if managedIdx >= 0 {
		a.vault.Sources[managedIdx] = src
		if a.vault.SelectedSource == managedIdx && a.vault.SelectedNode >= len(profiles) {
			a.vault.SelectedNode = 0
		}
	} else {
		a.vault.Sources = append([]tunnel.Source{src}, a.vault.Sources...)
		a.vault.SelectedSource = 0
		a.vault.SelectedNode = 0
	}
}

func (a *userServerApp) handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/apps", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		apps, err := platform.DiscoverMacApps()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"apps": apps})
	})

	mux.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			ExcludedApps              *[]string `json:"excluded_apps"`
			KillSwitchEnabled         *bool     `json:"kill_switch_enabled"`
			KillSwitchApps            *[]string `json:"kill_switch_apps"`
			KillSwitchStrictGlobal    *bool     `json:"kill_switch_strict_global"`
			KillSwitchTerminateOnDrop *bool     `json:"kill_switch_terminate_on_drop"`
			KillSwitchVerifyIP        *bool     `json:"kill_switch_verify_ip"`
			DirectDomains             *[]string `json:"direct_domains"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}

		a.mu.Lock()
		next := a.config
		if req.ExcludedApps != nil {
			norm, err := core.NormalizeMacAppList(*req.ExcludedApps)
			if err != nil {
				a.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			next.ExcludedApps = norm
		}
		if req.KillSwitchApps != nil {
			norm, err := core.NormalizeMacAppList(*req.KillSwitchApps)
			if err != nil {
				a.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			next.KillSwitchApps = norm
		}
		if req.DirectDomains != nil {
			doms, err := core.ParseDomains(strings.Join(*req.DirectDomains, "\n"))
			if err != nil {
				a.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			next.DirectDomains = doms
		}
		if req.KillSwitchEnabled != nil {
			next.KillSwitchEnabled = *req.KillSwitchEnabled
		}
		if req.KillSwitchStrictGlobal != nil {
			next.KillSwitchStrictGlobal = *req.KillSwitchStrictGlobal
		}
		if req.KillSwitchTerminateOnDrop != nil {
			next.KillSwitchTerminateOnDrop = *req.KillSwitchTerminateOnDrop
		}
		if req.KillSwitchVerifyIP != nil {
			v := *req.KillSwitchVerifyIP
			next.KillSwitchVerifyIP = &v
		}
		if err := core.SaveJSON(a.configPath, next); err != nil {
			a.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		a.config = next
		prof, profErr := a.selectedProfileLocked()
		a.mu.Unlock()

		// Sync live daemon state if running
		tunStatus, daemonRunning, versionOK := a.queryTunnelStatus(r.Context())
		if daemonRunning && versionOK {
			if next.KillSwitchEnabled && tunStatus.State == tunnel.KSStateGuard {
				_, _, _ = a.callTunnel(r.Context(), "/tunnel/guard", tunnelConnectReq{
					Profile:           prof,
					ExcludedApps:      next.ExcludedApps,
					KillSwitchEnabled: true,
					KillSwitchApps:    next.KillSwitchApps,
					StrictGlobal:      next.KillSwitchStrictGlobal,
					TerminateOnDrop:   next.KillSwitchTerminateOnDrop,
					VerifyIP:          next.KillSwitchVerifyIPEnabled(),
					DirectDomains:     next.DirectDomains,
				})
			} else if !next.KillSwitchEnabled && tunStatus.State == tunnel.KSStateGuard {
				_, _, _ = a.callTunnel(r.Context(), "/tunnel/disarm", map[string]any{})
			} else if tunStatus.VPNConnected && profErr == nil {
				_, _, _ = a.callTunnel(r.Context(), "/tunnel/connect", tunnelConnectReq{
					Profile:           prof,
					ExcludedApps:      next.ExcludedApps,
					KillSwitchEnabled: next.KillSwitchEnabled,
					KillSwitchApps:    next.KillSwitchApps,
					StrictGlobal:      next.KillSwitchStrictGlobal,
					TerminateOnDrop:   next.KillSwitchTerminateOnDrop,
					VerifyIP:          next.KillSwitchVerifyIPEnabled(),
					DirectDomains:     next.DirectDomains,
				})
			}
		}

		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/subscriptions/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Name  string `json:"name"`
			Input string `json:"input"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		res, err := tunnel.ImportWithReport(r.Context(), req.Input)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		name := strings.TrimSpace(req.Name)
		sourceURL := ""
		if strings.HasPrefix(strings.TrimSpace(req.Input), "https://") && !strings.ContainsAny(strings.TrimSpace(req.Input), "\r\n") {
			sourceURL = strings.TrimSpace(req.Input)
			if name == "" {
				if u, perr := url.Parse(sourceURL); perr == nil {
					name = u.Hostname()
				}
			}
		}
		if name == "" {
			if len(res.Profiles) == 1 {
				name = res.Profiles[0].Name
			} else {
				name = fmt.Sprintf("Подписка (%d узлов)", len(res.Profiles))
			}
		}

		a.mu.Lock()
		a.vault.Sources = append(a.vault.Sources, tunnel.Source{
			Name:     name,
			URL:      sourceURL,
			Profiles: res.Profiles,
		})
		a.vault.SelectedSource = len(a.vault.Sources) - 1
		a.vault.SelectedNode = 0
		err = tunnel.Save(a.vaultPath, a.vault)
		a.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		a.appendLog(fmt.Sprintf("Импортировано узлов: %d (пропущено: %d) -> %s", len(res.Profiles), res.Skipped, name))
		snap := a.stateSnapshot(r.Context())
		snap["skipped"] = res.Skipped
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("/api/subscriptions/select", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Source int `json:"source"`
			Node   int `json:"node"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		if req.Source < 0 || req.Source >= len(a.vault.Sources) {
			a.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "некорректный источник"})
			return
		}
		if req.Node < 0 || req.Node >= len(a.vault.Sources[req.Source].Profiles) {
			a.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "некорректный узел"})
			return
		}
		a.vault.SelectedSource = req.Source
		a.vault.SelectedNode = req.Node
		err := tunnel.Save(a.vaultPath, a.vault)
		a.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/subscriptions/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Source int `json:"source"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		if req.Source < 0 || req.Source >= len(a.vault.Sources) {
			a.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "некорректный источник"})
			return
		}
		a.vault.Sources = append(a.vault.Sources[:req.Source], a.vault.Sources[req.Source+1:]...)
		if a.vault.SelectedSource >= len(a.vault.Sources) {
			a.vault.SelectedSource = max(0, len(a.vault.Sources)-1)
		}
		a.vault.SelectedNode = 0
		err := tunnel.Save(a.vaultPath, a.vault)
		a.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/subscriptions/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Source int `json:"source"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		if req.Source < 0 || req.Source >= len(a.vault.Sources) {
			a.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "некорректный источник"})
			return
		}
		srcURL := a.vault.Sources[req.Source].URL
		a.mu.Unlock()
		if srcURL == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "локальный источник не имеет URL для обновления"})
			return
		}
		res, err := tunnel.ImportWithReport(r.Context(), srcURL)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		if req.Source < len(a.vault.Sources) {
			a.vault.Sources[req.Source].Profiles = res.Profiles
			if a.vault.SelectedSource == req.Source && a.vault.SelectedNode >= len(res.Profiles) {
				a.vault.SelectedNode = 0
			}
			_ = tunnel.Save(a.vaultPath, a.vault)
		}
		a.mu.Unlock()
		a.appendLog(fmt.Sprintf("Подписка обновлена: %d узлов", len(res.Profiles)))
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/servers/save", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			User     string `json:"user"`
			KeyPath  string `json:"key_path"`
			Password string `json:"password"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if strings.TrimSpace(req.Host) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "укажите IP или домен VPS"})
			return
		}
		if req.Port <= 0 {
			req.Port = 22
		}
		if strings.TrimSpace(req.User) == "" {
			req.User = "root"
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = strings.TrimSpace(req.Host)
		}

		encPass := ""
		if req.Password != "" {
			key, err := loadOrCreateServerKey(a.serversPath)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			encPass, err = encryptString(key, req.Password)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
		}

		a.mu.Lock()
		id := strings.TrimSpace(req.ID)
		if id == "" {
			cid, _ := selfhost.NewClientID()
			id = cid[:12]
			srv := savedServer{
				ID:          id,
				Name:        name,
				Host:        strings.TrimSpace(req.Host),
				Port:        req.Port,
				User:        strings.TrimSpace(req.User),
				KeyPath:     strings.TrimSpace(req.KeyPath),
				EncPassword: encPass,
				Fleet:       map[string]string{},
				Nodes:       map[string]string{},
			}
			a.servers.Servers = append(a.servers.Servers, srv)
		} else {
			found := false
			for i := range a.servers.Servers {
				if a.servers.Servers[i].ID == id {
					a.servers.Servers[i].Name = name
					a.servers.Servers[i].Host = strings.TrimSpace(req.Host)
					a.servers.Servers[i].Port = req.Port
					a.servers.Servers[i].User = strings.TrimSpace(req.User)
					a.servers.Servers[i].KeyPath = strings.TrimSpace(req.KeyPath)
					if encPass != "" {
						a.servers.Servers[i].EncPassword = encPass
					}
					found = true
					break
				}
			}
			if !found {
				a.mu.Unlock()
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "сервер не найден"})
				return
			}
		}
		a.servers.ActiveID = id
		a.rebuildManagedServerSourceLocked()
		_ = tunnel.Save(a.vaultPath, a.vault)
		err := saveServerPrefs(a.serversPath, a.servers)
		a.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/servers/select", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		a.servers.ActiveID = req.ID
		err := saveServerPrefs(a.serversPath, a.servers)
		a.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/servers/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		kept := make([]savedServer, 0, len(a.servers.Servers))
		for _, s := range a.servers.Servers {
			if s.ID != req.ID {
				kept = append(kept, s)
			}
		}
		a.servers.Servers = kept
		if a.servers.ActiveID == req.ID {
			if len(kept) > 0 {
				a.servers.ActiveID = kept[0].ID
			} else {
				a.servers.ActiveID = ""
			}
		}
		a.rebuildManagedServerSourceLocked()
		_ = tunnel.Save(a.vaultPath, a.vault)
		err := saveServerPrefs(a.serversPath, a.servers)
		a.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/servers/forget-pin", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		for _, s := range a.servers.Servers {
			if s.ID == req.ID {
				delete(a.servers.Pins, fmt.Sprintf("%s:%d", s.Host, s.Port))
				_ = saveServerPrefs(a.serversPath, a.servers)
				break
			}
		}
		a.mu.Unlock()
		a.appendLog("Отпечаток SSH сброшен")
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/servers/probe-fingerprint", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		srv, err := a.lookupSelfhostServer(req.ID, false)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		fp, err := selfhost.ProbeFingerprint(r.Context(), srv)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		pinned := a.servers.Pins[fmt.Sprintf("%s:%d", srv.Host, srv.Port)]
		a.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"fingerprint": fp, "pinned": pinned})
	})

	mux.HandleFunc("/api/servers/action", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			ID               string `json:"id"`
			Action           string `json:"action"`
			TrustFingerprint string `json:"trust_fingerprint"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		if req.TrustFingerprint != "" {
			for _, s := range a.servers.Servers {
				if s.ID == req.ID {
					a.servers.Pins[fmt.Sprintf("%s:%d", s.Host, s.Port)] = req.TrustFingerprint
					_ = saveServerPrefs(a.serversPath, a.servers)
					break
				}
			}
		}
		a.mu.Unlock()

		srv, err := a.lookupSelfhostServer(req.ID, true)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		res, err := selfhost.Run(r.Context(), srv, selfhost.Action(req.Action))
		if err != nil {
			a.appendLog(fmt.Sprintf("VPS (%s): %s -> ошибка: %v", srv.Host, req.Action, err))
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}

		a.mu.Lock()
		for i := range a.servers.Servers {
			if a.servers.Servers[i].ID == req.ID {
				s := &a.servers.Servers[i]
				if s.Fleet == nil {
					s.Fleet = map[string]string{}
				}
				if s.Nodes == nil {
					s.Nodes = map[string]string{}
				}
				for k, v := range res.Fleet {
					s.Fleet[k] = v
				}
				if res.PublicSOCKSURL != "" {
					s.PublicSOCKS = res.PublicSOCKSURL
					s.PublicTelegram = res.TelegramURL
				}
				switch selfhost.Action(req.Action) {
				case selfhost.PurgeAll:
					s.Fleet = map[string]string{}
					s.Nodes = map[string]string{}
					s.PublicSOCKS = ""
					s.PublicTelegram = ""
				case selfhost.PurgePublicSOCKS:
					s.PublicSOCKS = ""
					s.PublicTelegram = ""
				default:
					for _, spec := range vpnProtocolsList {
						if spec.InstallAct == selfhost.Action(req.Action) || spec.ExportAct == selfhost.Action(req.Action) {
							if res.NodeURL != "" {
								s.Nodes[spec.Key] = res.NodeURL
							}
							s.Fleet[spec.Key] = "running"
						}
						if spec.PurgeAct == selfhost.Action(req.Action) {
							delete(s.Nodes, spec.Key)
							s.Fleet[spec.Key] = "missing"
						}
						if spec.StopAct == selfhost.Action(req.Action) {
							s.Fleet[spec.Key] = "stopped"
						}
					}
				}
				break
			}
		}
		a.rebuildManagedServerSourceLocked()
		_ = tunnel.Save(a.vaultPath, a.vault)
		_ = saveServerPrefs(a.serversPath, a.servers)
		a.mu.Unlock()

		a.appendLog(fmt.Sprintf("VPS %s (%s): %s", srv.Host, req.Action, res.Status))
		snap := a.stateSnapshot(r.Context())
		snap["result"] = res
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("/api/vpn/connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Link string `json:"link"`
		}
		_ = decodeJSON(r, &req)

		a.mu.Lock()
		cfg := a.config
		var prof tunnel.Profile
		var err error
		if strings.TrimSpace(req.Link) != "" {
			res, ierr := tunnel.ImportWithReport(r.Context(), req.Link)
			if ierr != nil {
				err = ierr
			} else {
				prof = res.Profiles[0]
			}
		} else {
			prof, err = a.selectedProfileLocked()
		}
		a.mu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}

		code, out, err := a.callTunnel(r.Context(), "/tunnel/connect", tunnelConnectReq{
			Profile:           prof,
			ExcludedApps:      cfg.ExcludedApps,
			KillSwitchEnabled: cfg.KillSwitchEnabled,
			KillSwitchApps:    cfg.KillSwitchApps,
			StrictGlobal:      cfg.KillSwitchStrictGlobal,
			TerminateOnDrop:   cfg.KillSwitchTerminateOnDrop,
			VerifyIP:          cfg.KillSwitchVerifyIPEnabled(),
			DirectDomains:     cfg.DirectDomains,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if need, _ := out["needs_elevation"].(bool); need {
			writeJSON(w, code, out)
			return
		}
		snap := a.stateSnapshot(r.Context())
		if errMsg, _ := out["error"].(string); errMsg != "" {
			snap["error"] = errMsg
			writeJSON(w, http.StatusBadGateway, snap)
			return
		}
		a.appendLog("VPN подключён: " + prof.Name)
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("/api/vpn/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		a.mu.Lock()
		keepKS := a.config.KillSwitchEnabled
		a.mu.Unlock()
		code, out, err := a.callTunnel(r.Context(), "/tunnel/disconnect", tunnelDisconnectReq{
			KeepKillSwitch: keepKS,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if need, _ := out["needs_elevation"].(bool); need {
			writeJSON(w, code, out)
			return
		}
		a.appendLog("VPN отключён.")
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/killswitch/arm", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		a.mu.Lock()
		a.config.KillSwitchEnabled = true
		_ = core.SaveJSON(a.configPath, a.config)
		cfg := a.config
		prof, _ := a.selectedProfileLocked()
		a.mu.Unlock()

		tunStatus, _, _ := a.queryTunnelStatus(r.Context())
		targetPath := "/tunnel/guard"
		if tunStatus.VPNConnected && prof.Link != "" {
			targetPath = "/tunnel/connect"
		}
		code, out, err := a.callTunnel(r.Context(), targetPath, tunnelConnectReq{
			Profile:           prof,
			ExcludedApps:      cfg.ExcludedApps,
			KillSwitchEnabled: true,
			KillSwitchApps:    cfg.KillSwitchApps,
			StrictGlobal:      cfg.KillSwitchStrictGlobal,
			TerminateOnDrop:   cfg.KillSwitchTerminateOnDrop,
			VerifyIP:          cfg.KillSwitchVerifyIPEnabled(),
			DirectDomains:     cfg.DirectDomains,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if need, _ := out["needs_elevation"].(bool); need {
			writeJSON(w, code, out)
			return
		}
		if errMsg, _ := out["error"].(string); errMsg != "" {
			snap := a.stateSnapshot(r.Context())
			snap["error"] = errMsg
			writeJSON(w, http.StatusBadGateway, snap)
			return
		}
		a.appendLog("Kill Switch активирован.")
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/killswitch/disarm", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		a.mu.Lock()
		a.config.KillSwitchEnabled = false
		_ = core.SaveJSON(a.configPath, a.config)
		a.mu.Unlock()

		_, _, _ = a.callTunnel(r.Context(), "/tunnel/disarm", map[string]any{})
		a.appendLog("Kill Switch полностью выключен.")
		writeJSON(w, http.StatusOK, a.stateSnapshot(r.Context()))
	})

	mux.HandleFunc("/api/diagnostics/export", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		snap := a.stateSnapshot(r.Context())
		// Remove sensitive node URIs before exporting diagnostics.
		delete(snap, "vault")
		delete(snap, "servers")
		raw, _ := json.MarshalIndent(snap, "", "  ")
		home, _ := os.UserHomeDir()
		outDir := filepath.Join(home, "Desktop")
		if _, err := os.Stat(outDir); err != nil {
			outDir = a.dataDir
		}
		outPath := filepath.Join(outDir, fmt.Sprintf("SorryRKN-macOS-Diag-%s.json", time.Now().Format("20060102-150405")))
		if err := os.WriteFile(outPath, raw, 0600); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": outPath})
	})

	return mux
}

func (a *userServerApp) lookupSelfhostServer(id string, requirePin bool) (selfhost.Server, error) {
	a.mu.Lock()
	var found *savedServer
	for i := range a.servers.Servers {
		if a.servers.Servers[i].ID == id {
			cp := a.servers.Servers[i]
			found = &cp
			break
		}
	}
	clientID := a.servers.ClientID
	pins := a.servers.Pins
	a.mu.Unlock()
	if found == nil {
		return selfhost.Server{}, errors.New("сервер не найден")
	}
	pass := ""
	if found.EncPassword != "" {
		key, err := loadOrCreateServerKey(a.serversPath)
		if err != nil {
			return selfhost.Server{}, err
		}
		pass, err = decryptString(key, found.EncPassword)
		if err != nil {
			return selfhost.Server{}, errors.New("не удалось расшифровать пароль SSH")
		}
	}
	fp := pins[fmt.Sprintf("%s:%d", found.Host, found.Port)]
	if requirePin && fp == "" {
		return selfhost.Server{}, errors.New("сначала подтвердите SSH-отпечаток сервера")
	}
	return selfhost.Server{
		Host:        found.Host,
		Port:        found.Port,
		User:        found.User,
		Password:    pass,
		KeyPath:     found.KeyPath,
		Fingerprint: fp,
		ClientID:    clientID,
	}, nil
}

func runUserServer(args []string) error {
	fs := flag.NewFlagSet("user-server", flag.ContinueOnError)
	sockPath := fs.String("socket", filepath.Join(defaultMacDataDir(), "sorryrkn-user.sock"), "unix socket path")
	tokenFile := fs.String("token-file", filepath.Join(defaultMacDataDir(), "sorryrkn-user.token"), "auth token path")
	dataDir := fs.String("data-dir", defaultMacDataDir(), "data directory")
	_ = fs.String("resources-dir", "", "resources directory")
	tunnelSock := fs.String("tunnel-socket", "/var/run/sorryrkn-tunnel.sock", "privileged tunnel daemon socket")
	tunnelToken := fs.String("tunnel-token-file", "/var/run/sorryrkn-tunnel.token", "privileged tunnel daemon token file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	token, err := ensureTokenFile(*tokenFile)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dataDir, 0700); err != nil {
		return err
	}
	pidPath := filepath.Join(*dataDir, "user-server.pid")
	if oldRaw, err := os.ReadFile(pidPath); err == nil {
		if oldPID, perr := strconv.Atoi(strings.TrimSpace(string(oldRaw))); perr == nil && oldPID > 1 && oldPID != os.Getpid() {
			_ = syscall.Kill(oldPID, syscall.SIGTERM)
			time.Sleep(150 * time.Millisecond)
		}
	}
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0600)
	defer os.Remove(pidPath)

	app, err := newUserServerApp(*dataDir, *tunnelSock, *tunnelToken)
	if err != nil {
		return err
	}

	_ = os.MkdirAll(filepath.Dir(*sockPath), 0700)
	_ = os.Remove(*sockPath)
	ln, err := net.Listen("unix", *sockPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(*sockPath, 0600)

	srv := &http.Server{Handler: authMiddleware(token, app.handler())}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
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
