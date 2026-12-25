//go:build darwin

package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/proxy"
	"sorryrkn/internal/core"
	"sorryrkn/internal/mirage"
	"sorryrkn/internal/platform"
)

const (
	KSStateOff        = "off"
	KSStateGuard      = "guard"
	KSStateSwitching  = "switching"
	KSStateConnecting = "connecting"
	KSStateVerified   = "verified"
	KSStateError      = "error"
)

var utunLogRegex = regexp.MustCompile(`\butun[0-9]+\b`)

type DarwinOptions struct {
	Profile           Profile
	ExcludedApps      []string
	KillSwitchEnabled bool
	KillSwitchApps    []string
	StrictGlobal      bool
	TerminateOnDrop   bool
	VerifyIP          bool
	DirectDomains     []string
}

type DarwinStatus struct {
	State          string    `json:"state"`
	VPNConnected   bool      `json:"vpn_connected"`
	GuardActive    bool      `json:"guard_active"`
	PFActive       bool      `json:"pf_active"`
	ActiveProfile  string    `json:"active_profile,omitempty"`
	RealIP         string    `json:"real_ip,omitempty"`
	VPNExitIP      string    `json:"vpn_exit_ip,omitempty"`
	InterfaceName  string    `json:"interface_name,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
	LastVerifiedAt time.Time `json:"last_verified_at,omitempty"`
	Logs           []string  `json:"logs,omitempty"`
}

type darwinChild struct {
	cmd       *exec.Cmd
	done      chan struct{}
	exitErr   error
	utunName  atomic.Value
	ready     chan struct{}
	readyOnce sync.Once
	mu        sync.Mutex
	tail      string
	lastFatal string
	onLine    func(string)
}

func (l *darwinChild) Write(b []byte) (int, error) {
	l.mu.Lock()
	text := l.tail + string(b)
	if strings.Contains(text, "sing-box started") {
		l.readyOnce.Do(func() { close(l.ready) })
	}
	if m := utunLogRegex.FindString(text); m != "" {
		l.utunName.Store(m)
	}
	for _, rawLine := range strings.Split(string(b), "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed != "" {
			if strings.Contains(trimmed, "FATAL") {
				l.lastFatal = trimmed
			}
			if l.onLine != nil {
				l.onLine(trimmed)
			}
		}
	}
	if len(text) > 128 {
		text = text[len(text)-128:]
	}
	l.tail = text
	l.mu.Unlock()
	return len(b), nil
}

// DarwinController manages sing-box, Mirage, PF firewall anchors, and real-IP Kill Switch verification.
type DarwinController struct {
	singBoxPath string
	enablePF    bool

	mu            sync.Mutex
	state         string
	activeOpts    DarwinOptions
	child         *darwinChild
	mirageCli     *mirage.Client
	bridgeCancel  context.CancelFunc
	pf            platform.PFShield
	dns           *platform.DarwinDNS
	watchCancel   context.CancelFunc
	sessionGen    uint64
	sessionCtx    context.Context
	sessionCancel context.CancelFunc

	realIP         string
	vpnExitIP      string
	lastError      string
	lastVerifiedAt time.Time
	logs           []string

	// Testability hooks (default to live network & sing-box execution).
	DetectRealIPFn        func(ctx context.Context) (string, error)
	VerifyExitIPFn        func(ctx context.Context, socksAddr, user, pass string) (string, error)
	DetectConflictingVPNFn func(ignoreIface string) (string, string)
	WatchdogTick          time.Duration
	WatchdogFailThreshold int
	ReconnectDelays       []time.Duration
}

type realIPLeakError struct {
	ip string
}

func (e realIPLeakError) Error() string {
	return fmt.Sprintf("Утечка реального IP: туннель показал исходный адрес %s", e.ip)
}

func NewDarwinController(singBoxPath string, enablePF bool) *DarwinController {
	dnsMgr := platform.NewDarwinDNS(enablePF)
	dnsMgr.RecoverIfNeeded()
	return &DarwinController{
		singBoxPath:            singBoxPath,
		enablePF:               enablePF,
		dns:                    dnsMgr,
		state:                  KSStateOff,
		DetectRealIPFn:         DetectDirectPublicIP,
		DetectConflictingVPNFn: platform.DetectConflictingMacVPN,
		WatchdogTick:           45 * time.Second,
		WatchdogFailThreshold:  3,
		ReconnectDelays:        []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second},
	}
}

func (d *DarwinController) bumpSessionLocked() (uint64, context.Context) {
	if d.sessionCancel != nil {
		d.sessionCancel()
	}
	d.sessionGen++
	sctx, scancel := context.WithCancel(context.Background())
	d.sessionCtx = sctx
	d.sessionCancel = scancel
	return d.sessionGen, sctx
}

func (d *DarwinController) watchdogFailThreshold() int {
	if d.WatchdogFailThreshold <= 0 {
		return 3
	}
	return d.WatchdogFailThreshold
}

func (d *DarwinController) reconnectDelays() []time.Duration {
	if len(d.ReconnectDelays) == 0 {
		return []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second}
	}
	return d.ReconnectDelays
}

func (d *DarwinController) verifyInitialExitIP(ctx context.Context, socksAddr, user, pass string) (string, error) {
	if d.VerifyExitIPFn != nil {
		return d.VerifyExitIPFn(ctx, socksAddr, user, pass)
	}
	return VerifySOCKSExitIP(ctx, socksAddr, user, pass)
}

func (d *DarwinController) verifyWatchdogExitIP(ctx context.Context, socksAddr, user, pass string) (string, error) {
	if d.VerifyExitIPFn != nil {
		return d.VerifyExitIPFn(ctx, socksAddr, user, pass)
	}
	return VerifySOCKSExitIPSequential(ctx, socksAddr, user, pass)
}

func (d *DarwinController) appendLogLocked(msg string) {
	ts := time.Now().Format("15:04:05")
	line := fmt.Sprintf("[%s] %s", ts, msg)
	d.logs = append(d.logs, line)
	if len(d.logs) > 200 {
		d.logs = append([]string(nil), d.logs[len(d.logs)-200:]...)
	}
}

func (d *DarwinController) Status() DarwinStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	utun := ""
	if d.child != nil {
		if v, ok := d.child.utunName.Load().(string); ok {
			utun = v
		}
	}
	logsCopy := make([]string, len(d.logs))
	copy(logsCopy, d.logs)
	return DarwinStatus{
		State:          d.state,
		VPNConnected:   d.state == KSStateVerified || d.state == KSStateConnecting,
		GuardActive:    d.state == KSStateGuard,
		PFActive:       d.pf.Active(),
		ActiveProfile:  d.activeOpts.Profile.Name,
		RealIP:         d.realIP,
		VPNExitIP:      d.vpnExitIP,
		InterfaceName:  utun,
		LastError:      d.lastError,
		LastVerifiedAt: d.lastVerifiedAt,
		Logs:           logsCopy,
	}
}

func DetectDirectPublicIP(ctx context.Context) (string, error) {
	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	return probePublicIP(ctx, client)
}

func newSOCKSHttpClient(socksAddr, user, pass string, timeout time.Duration) (*http.Client, *http.Transport, error) {
	var auth *proxy.Auth
	if user != "" || pass != "" {
		auth = &proxy.Auth{User: user, Password: pass}
	}
	dialer, err := proxy.SOCKS5("tcp", socksAddr, auth, proxy.Direct)
	if err != nil {
		return nil, nil, err
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			type result struct {
				c net.Conn
				e error
			}
			ch := make(chan result, 1)
			go func() {
				c, err := dialer.Dial(network, addr)
				ch <- result{c, err}
			}()
			select {
			case <-dctx.Done():
				return nil, dctx.Err()
			case r := <-ch:
				return r.c, r.e
			}
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}, tr, nil
}

func VerifySOCKSExitIP(ctx context.Context, socksAddr, user, pass string) (string, error) {
	client, tr, err := newSOCKSHttpClient(socksAddr, user, pass, 10*time.Second)
	if err != nil {
		return "", err
	}
	defer tr.CloseIdleConnections()
	return probePublicIP(ctx, client)
}

func VerifySOCKSExitIPSequential(ctx context.Context, socksAddr, user, pass string) (string, error) {
	client, tr, err := newSOCKSHttpClient(socksAddr, user, pass, 6*time.Second)
	if err != nil {
		return "", err
	}
	defer tr.CloseIdleConnections()
	return probePublicIPSequential(ctx, client)
}

type ipProbeEndpoint struct {
	url   string
	trace bool
}

var publicIPEndpoints = []ipProbeEndpoint{
	{"https://api.ipify.org", false},
	{"https://ifconfig.me/ip", false},
	{"https://1.1.1.1/cdn-cgi/trace", true},
}

func querySingleIPEndpoint(ctx context.Context, client *http.Client, ep ipProbeEndpoint) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "SorryRKN/macOS")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if readErr != nil || resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s HTTP %d", ep.url, resp.StatusCode)
	}
	text := strings.TrimSpace(string(body))
	if ep.trace {
		text = parseCloudflareTraceIP(text)
	}
	if ip := net.ParseIP(text); ip != nil {
		return ip.String(), nil
	}
	return "", fmt.Errorf("некорректный ответ IP от %s", ep.url)
}

func probePublicIPSequential(ctx context.Context, client *http.Client) (string, error) {
	var lastErr error
	for _, ep := range publicIPEndpoints {
		if ctx.Err() != nil {
			if lastErr != nil {
				return "", lastErr
			}
			return "", ctx.Err()
		}
		epCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ip, err := querySingleIPEndpoint(epCtx, client, ep)
		cancel()
		if err == nil && ip != "" {
			return ip, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("не удалось определить публичный IP")
	}
	return "", lastErr
}

func probePublicIP(ctx context.Context, client *http.Client) (string, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type probeRes struct {
		ip  string
		err error
	}
	ch := make(chan probeRes, len(publicIPEndpoints))

	for _, ep := range publicIPEndpoints {
		go func(endpoint ipProbeEndpoint) {
			ip, err := querySingleIPEndpoint(raceCtx, client, endpoint)
			ch <- probeRes{ip: ip, err: err}
		}(ep)
	}

	var lastErr error
	for i := 0; i < len(publicIPEndpoints); i++ {
		select {
		case res := <-ch:
			if res.ip != "" {
				cancel()
				return res.ip, nil
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return "", lastErr
		}
	}
	if lastErr == nil {
		lastErr = errors.New("не удалось определить публичный IP")
	}
	return "", lastErr
}

func parseCloudflareTraceIP(body string) string {
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "ip=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "ip="))
		}
	}
	return ""
}

func reserveLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func randomCreds() (string, string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	return "v_" + hex.EncodeToString(b[:6]), hex.EncodeToString(b[6:]), nil
}

func (d *DarwinController) startSingBox(ctx context.Context, cfg object) (*darwinChild, error) {
	if d.singBoxPath == "" {
		return nil, errors.New("не найден движок sing-box")
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	defer clear(data)

	cmd := exec.Command(d.singBoxPath, "run", "-c", "stdin", "--disable-color")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	child := &darwinChild{
		cmd:   cmd,
		done:  make(chan struct{}),
		ready: make(chan struct{}),
		onLine: func(line string) {
			d.mu.Lock()
			d.appendLogLocked("sing-box: " + line)
			d.mu.Unlock()
		},
	}
	cmd.Stdout = child
	cmd.Stderr = child
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("не удалось запустить sing-box: %w", err)
	}
	go func() {
		child.exitErr = cmd.Wait()
		close(child.done)
	}()
	if _, err := stdin.Write(data); err != nil {
		_ = stdin.Close()
		d.terminateChild(child)
		return nil, errors.New("sing-box не принял конфигурацию")
	}
	_ = stdin.Close()

	select {
	case <-child.ready:
		return child, nil
	case <-child.done:
		child.mu.Lock()
		fatal := child.lastFatal
		child.mu.Unlock()
		if fatal != "" {
			return nil, fmt.Errorf("sing-box завершился до запуска интерфейса: %s", fatal)
		}
		return nil, errors.New("sing-box завершился до запуска интерфейса")
	case <-time.After(12 * time.Second):
		d.terminateChild(child)
		return nil, errors.New("sing-box не создал utun-интерфейс за 12 секунд")
	case <-ctx.Done():
		d.terminateChild(child)
		return nil, ctx.Err()
	}
}

func (d *DarwinController) terminateChild(c *darwinChild) {
	if c == nil || c.cmd == nil || c.cmd.Process == nil {
		return
	}
	select {
	case <-c.done:
		return
	default:
	}
	pid := c.cmd.Process.Pid
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	select {
	case <-c.done:
		return
	case <-time.After(1500 * time.Millisecond):
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		_ = c.cmd.Process.Kill()
		<-c.done
	}
}

func (d *DarwinController) stopWatchdogLocked() {
	if d.watchCancel != nil {
		d.watchCancel()
		d.watchCancel = nil
	}
}

func (d *DarwinController) stopEngineLocked() {
	d.stopWatchdogLocked()
	c := d.child
	d.child = nil
	bridge := d.mirageCli
	d.mirageCli = nil
	bCancel := d.bridgeCancel
	d.bridgeCancel = nil
	dnsMgr := d.dns
	d.mu.Unlock()
	if dnsMgr != nil {
		dnsMgr.Restore()
	}
	if c != nil {
		d.terminateChild(c)
	}
	if bCancel != nil {
		bCancel()
	}
	if bridge != nil {
		_ = bridge.Close()
	}
	d.mu.Lock()
}

// ArmGuard starts the Kill Switch blocking shield (Guard-TUN and optional StrictGlobal PF) without VPN.
func (d *DarwinController) ArmGuard(ctx context.Context, opts DarwinOptions) error {
	d.mu.Lock()
	d.bumpSessionLocked()
	opts.KillSwitchEnabled = true
	d.activeOpts = opts
	d.state = KSStateSwitching
	d.vpnExitIP = ""
	d.lastError = ""
	d.appendLogLocked("Включаем Kill Switch в режиме блокировки (без VPN)…")
	d.stopEngineLocked()
	d.mu.Unlock()

	return d.enterGuardMode(ctx, opts, "")
}

func (d *DarwinController) enterGuardMode(ctx context.Context, opts DarwinOptions, reason string) error {
	normApps, err := core.NormalizeMacAppList(opts.KillSwitchApps)
	if err != nil {
		return err
	}
	opts.KillSwitchApps = normApps

	if d.enablePF && opts.StrictGlobal {
		rules, rerr := platform.BuildGlobalKillSwitchRules("", "", 0, true)
		if rerr != nil {
			return rerr
		}
		if perr := d.pf.Enable(rules); perr != nil {
			return perr
		}
	}

	var child *darwinChild
	if len(normApps) > 0 {
		guardCfg, err := GuardConfigForOptions(Options{KillSwitchApps: normApps})
		if err != nil {
			return err
		}
		child, err = d.startSingBox(ctx, guardCfg)
		if err != nil {
			return err
		}
	}

	if d.enablePF && !opts.StrictGlobal {
		_ = d.pf.Disable()
	}

	d.mu.Lock()
	d.child = child
	d.activeOpts = opts
	d.vpnExitIP = ""
	d.lastError = reason
	d.state = KSStateGuard
	if reason != "" {
		d.appendLogLocked("Kill Switch активировал защиту: " + reason)
	} else {
		d.appendLogLocked(fmt.Sprintf("Kill Switch: блокировка без VPN активна (%d приложений).", len(normApps)))
	}
	d.startGuardWatchdogLocked(child, opts)
	d.mu.Unlock()
	return nil
}

// ConnectVPN connects the VPN through an atomic PF transition shield and verifies exit IP != real IP.
func (d *DarwinController) ConnectVPN(ctx context.Context, opts DarwinOptions) error {
	if strings.TrimSpace(opts.Profile.Link) == "" {
		return errors.New("выберите сервер или узел VPN")
	}

	normKS, err := core.NormalizeMacAppList(opts.KillSwitchApps)
	if err != nil {
		return err
	}
	opts.KillSwitchApps = normKS

	d.mu.Lock()
	gen, sctx := d.bumpSessionLocked()
	d.activeOpts = opts
	d.state = KSStateSwitching
	d.lastError = ""
	d.vpnExitIP = ""
	d.appendLogLocked("Подготовка к запуску VPN: " + opts.Profile.Name)
	d.stopEngineLocked()
	d.mu.Unlock()

	err = d.connectVPNInternal(ctx, opts, gen, sctx, false)
	if err != nil {
		d.mu.Lock()
		sameGen := d.sessionGen == gen
		d.mu.Unlock()
		if !sameGen {
			return context.Canceled
		}
		var leak realIPLeakError
		if errors.As(err, &leak) {
			return d.failConnectIntoGuard(gen, opts, err.Error())
		}
		return d.failConnectIntoGuard(gen, opts, err.Error())
	}
	return nil
}

func (d *DarwinController) connectVPNInternal(ctx context.Context, opts DarwinOptions, gen uint64, sctx context.Context, isReconnect bool) error {
	d.mu.Lock()
	if d.sessionGen != gen {
		d.mu.Unlock()
		return context.Canceled
	}
	ignoreIface := ""
	if d.child != nil {
		if v, ok := d.child.utunName.Load().(string); ok {
			ignoreIface = v
		}
	}
	cachedRealIP := d.realIP
	pfAlreadyActive := d.pf.Active()
	conflictFn := d.DetectConflictingVPNFn
	d.mu.Unlock()

	if !isReconnect && conflictFn != nil {
		if conflictIface, appHint := conflictFn(ignoreIface); conflictIface != "" {
			if appHint != "" {
				return fmt.Errorf("Обнаружен другой активный VPN (%s, интерфейс %s). Отключите его и повторите подключение", appHint, conflictIface)
			}
			return fmt.Errorf("Обнаружен другой активный VPN (интерфейс %s). Отключите сторонний VPN и повторите подключение", conflictIface)
		}
	}

	realIP := ""
	if opts.VerifyIP || opts.KillSwitchEnabled {
		if (pfAlreadyActive || isReconnect) && cachedRealIP != "" {
			realIP = cachedRealIP
		} else {
			ipCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			if detected, derr := d.DetectRealIPFn(ipCtx); derr == nil {
				realIP = detected
			}
			cancel()
		}
		d.mu.Lock()
		if realIP != "" {
			d.realIP = realIP
			if !isReconnect {
				d.appendLogLocked("Определён базовый внешний IP: " + realIP)
			}
		} else if !isReconnect {
			d.appendLogLocked("Базовый IP до VPN не определён (строгая проверка всё равно включена).")
		}
		d.mu.Unlock()
	}

	vpnAddr, vpnPort, err := ResolveProfileEndpoint(ctx, opts.Profile.Link)
	if err != nil {
		return err
	}

	if d.enablePF && opts.KillSwitchEnabled {
		shieldRules, serr := platform.BuildTransitionShieldRules(vpnAddr.String(), vpnPort)
		if serr != nil {
			return serr
		}
		if perr := d.pf.Enable(shieldRules); perr != nil {
			return perr
		}
		if !isReconnect {
			d.mu.Lock()
			d.appendLogLocked("Поднят переходный PF-щит на время запуска туннеля.")
			d.mu.Unlock()
		}
	}

	verifyPort := 0
	verifyUser, verifyPass := "", ""
	if opts.VerifyIP || opts.KillSwitchEnabled {
		p, perr := reserveLoopbackPort()
		if perr != nil {
			return errors.New("не удалось выделить порт проверки IP: " + perr.Error())
		}
		u, pw, cerr := randomCreds()
		if cerr != nil {
			return cerr
		}
		verifyPort, verifyUser, verifyPass = p, u, pw
	}

	origPhysicalDNS := ""
	if d.dns != nil {
		origPhysicalDNS = d.dns.DetectPhysicalIPv4DNS()
	}
	tunnelOpts := Options{
		ExcludedApps:      opts.ExcludedApps,
		DirectDomains:     opts.DirectDomains,
		VerifyInboundPort: verifyPort,
		VerifyInboundUser: verifyUser,
		VerifyInboundPass: verifyPass,
		DirectDNSServer:   origPhysicalDNS,
	}
	if opts.KillSwitchEnabled {
		tunnelOpts.KillSwitchApps = opts.KillSwitchApps
	}

	cfg, err := configForOptions(ctx, opts.Profile, tunnelOpts)
	if err != nil {
		return err
	}
	// Detach bridge lifetime from the HTTP request context so closing /tunnel/connect
	// does not terminate the long-lived Mirage client listener.
	bridgeCtx, bridgeCancel := context.WithCancel(context.Background())
	bridge, err := attachMirageBridge(bridgeCtx, opts.Profile, cfg)
	if err != nil {
		bridgeCancel()
		return errors.New("ошибка моста Мираж: " + err.Error())
	}

	d.mu.Lock()
	if d.sessionGen != gen {
		d.mu.Unlock()
		bridgeCancel()
		if bridge != nil {
			_ = bridge.Close()
		}
		return context.Canceled
	}
	d.state = KSStateConnecting
	d.mu.Unlock()

	child, err := d.startSingBox(ctx, cfg)
	if err != nil {
		bridgeCancel()
		if bridge != nil {
			_ = bridge.Close()
		}
		return err
	}

	exitIP := ""
	if opts.VerifyIP && verifyPort > 0 {
		vCtx, vCancel := context.WithTimeout(ctx, 12*time.Second)
		verified, verr := d.verifyInitialExitIP(vCtx, fmt.Sprintf("127.0.0.1:%d", verifyPort), verifyUser, verifyPass)
		vCancel()
		if verr != nil {
			d.terminateChild(child)
			bridgeCancel()
			if bridge != nil {
				_ = bridge.Close()
			}
			return errors.New("VPN не прошёл проверку выходного IP: " + verr.Error())
		}
		if realIP != "" && verified == realIP {
			d.terminateChild(child)
			bridgeCancel()
			if bridge != nil {
				_ = bridge.Close()
			}
			return realIPLeakError{ip: verified}
		}
		exitIP = verified
	}

	utun := ""
	if v, ok := child.utunName.Load().(string); ok {
		utun = v
	}

	if d.enablePF {
		if opts.KillSwitchEnabled && opts.StrictGlobal {
			rules, rerr := platform.BuildGlobalKillSwitchRules(utun, vpnAddr.String(), vpnPort, true)
			if rerr != nil {
				d.terminateChild(child)
				bridgeCancel()
				if bridge != nil {
					_ = bridge.Close()
				}
				return rerr
			}
			if perr := d.pf.Enable(rules); perr != nil {
				d.terminateChild(child)
				bridgeCancel()
				if bridge != nil {
					_ = bridge.Close()
				}
				return perr
			}
		} else {
			_ = d.pf.Disable()
		}
	}

	if d.dns != nil {
		d.dns.Activate("198.19.254.2")
	}

	d.mu.Lock()
	if d.sessionGen != gen {
		d.mu.Unlock()
		if d.dns != nil {
			d.dns.Restore()
		}
		d.terminateChild(child)
		bridgeCancel()
		if bridge != nil {
			_ = bridge.Close()
		}
		return context.Canceled
	}
	d.child = child
	d.mirageCli = bridge
	d.bridgeCancel = bridgeCancel
	d.activeOpts = opts
	d.vpnExitIP = exitIP
	d.lastVerifiedAt = time.Now()
	d.lastError = ""
	d.state = KSStateVerified
	if exitIP != "" {
		if isReconnect {
			d.appendLogLocked("VPN автоматически восстановлен. Внешний IP: " + exitIP)
		} else {
			d.appendLogLocked("VPN подключён и подтверждён. Внешний IP: " + exitIP)
		}
	} else {
		d.appendLogLocked("VPN подключён: " + opts.Profile.Name)
	}
	d.startVPNWatchdogLocked(gen, sctx, child, opts, verifyPort, verifyUser, verifyPass, vpnAddr.String(), vpnPort)
	d.mu.Unlock()
	return nil
}

func (d *DarwinController) failConnectIntoGuard(gen uint64, opts DarwinOptions, reason string) error {
	d.mu.Lock()
	sameGen := d.sessionGen == gen
	d.mu.Unlock()
	if !sameGen {
		return errors.New(reason)
	}
	if opts.KillSwitchEnabled {
		if opts.TerminateOnDrop && len(opts.KillSwitchApps) > 0 {
			platform.TerminateMatchingProcesses(opts.KillSwitchApps)
		}
		_ = d.enterGuardMode(context.Background(), opts, reason)
	} else {
		if d.enablePF {
			_ = d.pf.Disable()
		}
		d.setError(reason)
	}
	return errors.New(reason)
}

func (d *DarwinController) setError(reason string) {
	d.mu.Lock()
	d.state = KSStateError
	d.lastError = reason
	d.vpnExitIP = ""
	d.appendLogLocked("Ошибка: " + reason)
	d.mu.Unlock()
}

func (d *DarwinController) startVPNWatchdogLocked(gen uint64, sctx context.Context, child *darwinChild, opts DarwinOptions, verifyPort int, verifyUser, verifyPass, vpnIP string, vpnPort uint16) {
	d.stopWatchdogLocked()
	wctx, cancel := context.WithCancel(sctx)
	d.watchCancel = cancel
	tick := d.WatchdogTick
	if tick <= 0 {
		tick = 45 * time.Second
	}
	failThreshold := d.watchdogFailThreshold()

	go func() {
		ticker := time.NewTicker(tick)
		defer ticker.Stop()
		consecutiveFailures := 0
		lastTick := time.Now()
		for {
			select {
			case <-wctx.Done():
				return
			case <-child.done:
				if wctx.Err() != nil {
					return
				}
				d.attemptAutoReconnect(gen, sctx, opts, "VPN-движок неожиданно остановился")
				return
			case <-ticker.C:
				now := time.Now()
				wokeFromSleep := now.Sub(lastTick) > tick*2+5*time.Second
				lastTick = now

				if !opts.VerifyIP || verifyPort <= 0 {
					continue
				}
				if wokeFromSleep {
					d.mu.Lock()
					d.appendLogLocked("Обнаружено пробуждение macOS, проверяем туннель…")
					d.mu.Unlock()
				}
				vCtx, vCancel := context.WithTimeout(wctx, 10*time.Second)
				verified, err := d.verifyWatchdogExitIP(vCtx, fmt.Sprintf("127.0.0.1:%d", verifyPort), verifyUser, verifyPass)
				vCancel()
				if wctx.Err() != nil {
					return
				}
				d.mu.Lock()
				realIP := d.realIP
				d.mu.Unlock()
				if err != nil {
					if wokeFromSleep {
						d.attemptAutoReconnect(gen, sctx, opts, "восстановление VPN после сна macOS ("+err.Error()+")")
						return
					}
					consecutiveFailures++
					d.mu.Lock()
					d.appendLogLocked(fmt.Sprintf("Предупреждение проверки IP (%d/%d): %v", consecutiveFailures, failThreshold, err))
					d.mu.Unlock()
					if consecutiveFailures >= failThreshold {
						d.attemptAutoReconnect(gen, sctx, opts, "потеряна связь через VPN ("+err.Error()+")")
						return
					}
					continue
				}
				consecutiveFailures = 0
				if realIP != "" && verified == realIP {
					d.handleUnexpectedVPNDrop(gen, "обнаружена утечка реального IP "+verified)
					return
				}
				d.mu.Lock()
				if d.state == KSStateVerified && d.sessionGen == gen {
					d.vpnExitIP = verified
					d.lastVerifiedAt = time.Now()
				}
				d.mu.Unlock()
				_ = vpnIP
				_ = vpnPort
			}
		}
	}()
}

func (d *DarwinController) startGuardWatchdogLocked(child *darwinChild, opts DarwinOptions) {
	if child == nil {
		return
	}
	d.stopWatchdogLocked()
	wctx, cancel := context.WithCancel(context.Background())
	d.watchCancel = cancel
	go func() {
		select {
		case <-wctx.Done():
			return
		case <-child.done:
			if wctx.Err() != nil {
				return
			}
			_ = d.enterGuardMode(context.Background(), opts, "Guard-TUN перезапущен после сбоя")
		}
	}()
}

func (d *DarwinController) attemptAutoReconnect(gen uint64, sctx context.Context, opts DarwinOptions, reason string) {
	d.mu.Lock()
	if d.sessionGen != gen || sctx.Err() != nil {
		d.mu.Unlock()
		return
	}
	d.state = KSStateConnecting
	d.vpnExitIP = ""
	d.lastError = ""
	d.stopWatchdogLocked()
	if d.enablePF && opts.KillSwitchEnabled {
		if rules, err := platform.BuildTransitionShieldRules("", 0); err == nil {
			_ = d.pf.Enable(rules)
		}
	}
	d.appendLogLocked("Потеряна связь VPN (" + reason + "), запускаем автопереподключение…")
	d.stopEngineLocked()
	d.mu.Unlock()

	delays := d.reconnectDelays()
	lastErrStr := reason
	for idx, delay := range delays {
		timer := time.NewTimer(delay)
		select {
		case <-sctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		d.mu.Lock()
		if d.sessionGen != gen || sctx.Err() != nil {
			d.mu.Unlock()
			return
		}
		d.appendLogLocked(fmt.Sprintf("Автопереподключение VPN (попытка %d/%d)…", idx+1, len(delays)))
		d.mu.Unlock()

		attemptCtx, cancel := context.WithTimeout(sctx, 30*time.Second)
		err := d.connectVPNInternal(attemptCtx, opts, gen, sctx, true)
		cancel()
		if err == nil {
			return
		}
		if sctx.Err() != nil {
			return
		}
		var leak realIPLeakError
		if errors.As(err, &leak) {
			d.handleUnexpectedVPNDrop(gen, err.Error())
			return
		}
		lastErrStr = err.Error()
		d.mu.Lock()
		d.appendLogLocked(fmt.Sprintf("Попытка %d/%d не удалась: %v", idx+1, len(delays), err))
		d.mu.Unlock()
	}

	d.handleUnexpectedVPNDrop(gen, lastErrStr)
}

func (d *DarwinController) handleUnexpectedVPNDrop(gen uint64, reason string) {
	d.mu.Lock()
	if d.sessionGen != gen {
		d.mu.Unlock()
		return
	}
	opts := d.activeOpts
	d.state = KSStateSwitching
	d.vpnExitIP = ""
	d.lastError = reason
	d.stopWatchdogLocked()
	if d.enablePF && opts.KillSwitchEnabled {
		if rules, err := platform.BuildTransitionShieldRules("", 0); err == nil {
			_ = d.pf.Enable(rules)
		}
	}
	d.appendLogLocked("Аварийное срабатывание Kill Switch: " + reason)
	d.stopEngineLocked()
	d.mu.Unlock()

	d.mu.Lock()
	if d.sessionGen != gen {
		d.mu.Unlock()
		return
	}
	d.mu.Unlock()

	if opts.KillSwitchEnabled {
		if opts.TerminateOnDrop && len(opts.KillSwitchApps) > 0 {
			n := platform.TerminateMatchingProcesses(opts.KillSwitchApps)
			if n > 0 {
				d.mu.Lock()
				d.appendLogLocked(fmt.Sprintf("Завершены защищённые процессы: %d", n))
				d.mu.Unlock()
			}
		}
		_ = d.enterGuardMode(context.Background(), opts, reason)
		return
	}

	if d.enablePF {
		_ = d.pf.Disable()
	}
	d.setError(reason)
}

// DisconnectVPN stops VPN and either switches seamlessly into Guard mode or turns everything off.
func (d *DarwinController) DisconnectVPN(keepKillSwitch bool) error {
	d.mu.Lock()
	d.bumpSessionLocked()
	opts := d.activeOpts
	if keepKillSwitch && opts.KillSwitchEnabled {
		d.state = KSStateSwitching
		if d.enablePF {
			if rules, err := platform.BuildTransitionShieldRules("", 0); err == nil {
				_ = d.pf.Enable(rules)
			}
		}
		d.stopEngineLocked()
		d.mu.Unlock()
		return d.enterGuardMode(context.Background(), opts, "")
	}
	d.stopEngineLocked()
	d.state = KSStateOff
	d.vpnExitIP = ""
	d.lastError = ""
	d.appendLogLocked("VPN отключён.")
	d.mu.Unlock()
	if d.enablePF {
		_ = d.pf.Disable()
	}
	return nil
}

// Disarm stops all tunnels, disables PF rules, and sets Kill Switch state to OFF.
func (d *DarwinController) Disarm() {
	d.mu.Lock()
	d.bumpSessionLocked()
	d.stopEngineLocked()
	d.activeOpts.KillSwitchEnabled = false
	d.state = KSStateOff
	d.vpnExitIP = ""
	d.lastError = ""
	d.appendLogLocked("Kill Switch и VPN полностью выключены.")
	d.mu.Unlock()
	if d.enablePF {
		_ = d.pf.Disable()
	}
}
