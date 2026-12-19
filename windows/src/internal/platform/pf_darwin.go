//go:build darwin

package platform

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

const pfAnchorName = "com.sorryrkn/killswitch"

var validUtunName = regexp.MustCompile(`^utun[0-9]+$`)
var pfTokenRegex = regexp.MustCompile(`Token\s*:\s*([0-9]+)`)

func validatePFHostPort(vpnIP string, vpnPort uint16) (string, error) {
	if vpnIP == "" {
		return "", nil
	}
	parsed := net.ParseIP(strings.TrimSpace(vpnIP))
	if parsed == nil {
		return "", fmt.Errorf("некорректный IP для PF: %q", vpnIP)
	}
	if vpnPort == 0 {
		return "", errors.New("некорректный порт для PF")
	}
	return parsed.String(), nil
}

// BuildMainPFConfig injects `set skip on lo0` before scrub/nat/anchor rules and ensures
// `anchor "com.sorryrkn/*"` is attached without touching /etc/pf.conf on disk.
func BuildMainPFConfig(baseConf string) string {
	trimmed := strings.TrimLeft(baseConf, "\r\n")
	var b strings.Builder
	if !strings.Contains(trimmed, "set skip on lo0") {
		b.WriteString("set skip on lo0\n")
	}
	b.WriteString(trimmed)
	if !strings.HasSuffix(trimmed, "\n") {
		b.WriteString("\n")
	}
	if !strings.Contains(trimmed, `anchor "com.sorryrkn/*"`) {
		b.WriteString("anchor \"com.sorryrkn/*\"\n")
	}
	return b.String()
}

// BuildTransitionShieldRules constructs kernel PF rules that allow only loopback and
// the VPN server IP:port while dropping all other outbound traffic during atomic switchovers.
func BuildTransitionShieldRules(vpnIP string, vpnPort uint16) (string, error) {
	cleanIP, err := validatePFHostPort(vpnIP, vpnPort)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("# SorryRKN Kill Switch Transition Shield\n")
	b.WriteString("pass quick on lo0 all no state\n")
	b.WriteString("pass out quick proto icmp all\n")
	b.WriteString("pass out quick inet6 proto icmp6 all\n")
	if cleanIP != "" {
		fmt.Fprintf(&b, "pass out quick proto tcp from any to %s port %d keep state\n", cleanIP, vpnPort)
		fmt.Fprintf(&b, "pass out quick proto udp from any to %s port %d keep state\n", cleanIP, vpnPort)
	}
	b.WriteString("pass out quick proto udp from any to any port { 67, 68 } keep state\n")
	b.WriteString("block drop out quick all\n")
	return b.String(), nil
}

// BuildGlobalKillSwitchRules constructs kernel PF rules for strict global VPN-only mode.
func BuildGlobalKillSwitchRules(utunIf, vpnIP string, vpnPort uint16, allowLAN bool) (string, error) {
	if utunIf != "" && !validUtunName.MatchString(utunIf) {
		return "", fmt.Errorf("некорректный интерфейс utun: %q", utunIf)
	}
	cleanIP, err := validatePFHostPort(vpnIP, vpnPort)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("# SorryRKN Global Kill Switch\n")
	b.WriteString("pass quick on lo0 all no state\n")
	b.WriteString("pass out quick proto icmp all\n")
	b.WriteString("pass out quick inet6 proto icmp6 all\n")
	if utunIf != "" {
		fmt.Fprintf(&b, "pass quick on %s all\n", utunIf)
	}
	if cleanIP != "" {
		fmt.Fprintf(&b, "pass out quick proto tcp from any to %s port %d keep state\n", cleanIP, vpnPort)
		fmt.Fprintf(&b, "pass out quick proto udp from any to %s port %d keep state\n", cleanIP, vpnPort)
	}
	if allowLAN {
		b.WriteString("pass out quick inet from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }\n")
		b.WriteString("pass out quick inet6 from any to fe80::/10\n")
	}
	b.WriteString("pass out quick proto udp from any to any port { 67, 68 } keep state\n")
	b.WriteString("block drop out quick all\n")
	return b.String(), nil
}

// ValidatePFRules syntax-checks PF rules without modifying kernel firewall state.
func ValidatePFRules(rules string) error {
	cmd := exec.Command("/sbin/pfctl", "-n", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("ошибка синтаксиса PF: %s", msg)
	}
	return nil
}

// PFShield safely manages the com.sorryrkn/killswitch anchor without modifying /etc/pf.conf.
type PFShield struct {
	mu      sync.Mutex
	enabled bool
	token   string
}

func (p *PFShield) Active() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.enabled
}

func (p *PFShield) Enable(rules string) error {
	if err := ValidatePFRules(rules); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	baseConf, err := os.ReadFile("/etc/pf.conf")
	if err != nil {
		return fmt.Errorf("не удалось прочитать /etc/pf.conf: %w", err)
	}
	combined := BuildMainPFConfig(string(baseConf))

	tmpMain, err := os.CreateTemp("", "sorryrkn-pf-main-*.conf")
	if err != nil {
		return err
	}
	tmpPath := tmpMain.Name()
	defer os.Remove(tmpPath)
	if _, err := tmpMain.WriteString(combined); err != nil {
		_ = tmpMain.Close()
		return err
	}
	if err := tmpMain.Close(); err != nil {
		return err
	}

	if out, err := exec.Command("/sbin/pfctl", "-f", tmpPath).CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl main load failed: %s", strings.TrimSpace(string(out)))
	}

	cmdAnchor := exec.Command("/sbin/pfctl", "-a", pfAnchorName, "-f", "-")
	cmdAnchor.Stdin = strings.NewReader(rules)
	if out, err := cmdAnchor.CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl anchor load failed: %s", strings.TrimSpace(string(out)))
	}

	if p.token == "" {
		out, err := exec.Command("/sbin/pfctl", "-E").CombinedOutput()
		if err != nil && !bytes.Contains(out, []byte("pf already enabled")) && !bytes.Contains(out, []byte("Token")) {
			return fmt.Errorf("pfctl -E failed: %s", strings.TrimSpace(string(out)))
		}
		if m := pfTokenRegex.FindSubmatch(out); len(m) == 2 {
			p.token = string(m[1])
		}
	}
	p.enabled = true
	return nil
}

func (p *PFShield) Disable() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	var firstErr error
	if out, err := exec.Command("/sbin/pfctl", "-a", pfAnchorName, "-F", "all").CombinedOutput(); err != nil {
		firstErr = fmt.Errorf("pfctl anchor flush failed: %s", strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("/sbin/pfctl", "-f", "/etc/pf.conf").CombinedOutput(); err != nil && firstErr == nil {
		firstErr = fmt.Errorf("pfctl reload /etc/pf.conf failed: %s", strings.TrimSpace(string(out)))
	}
	if p.token != "" {
		_ = exec.Command("/sbin/pfctl", "-X", p.token).Run()
		p.token = ""
	}
	p.enabled = false
	return firstErr
}
