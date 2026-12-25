//go:build darwin

package platform

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

const darwinDNSBackupPath = "/Library/Application Support/SorryRKN/helper/dns-backup.json"

type darwinDNSBackup struct {
	Services map[string][]string `json:"services"`
}

// DarwinDNS manages macOS system DNS switching into the sing-box TUN gateway
// so DNS queries never leak to the ISP router (which often returns NXDOMAIN for
// blocked sites). Original per-service DNS settings are backed up on disk so
// crashes or unexpected daemon restarts always restore clean user DNS.
type DarwinDNS struct {
	mu      sync.Mutex
	enabled bool
	active  bool
	saved   map[string][]string
}

func NewDarwinDNS(enabled bool) *DarwinDNS {
	return &DarwinDNS{enabled: enabled}
}

// RecoverIfNeeded restores any system DNS backup left behind after a crash or reboot.
func (d *DarwinDNS) RecoverIfNeeded() {
	if !d.enabled {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	raw, err := os.ReadFile(darwinDNSBackupPath)
	if err != nil {
		return
	}
	var b darwinDNSBackup
	if json.Unmarshal(raw, &b) == nil && len(b.Services) > 0 {
		for svc, servers := range b.Services {
			applyServiceDNS(svc, servers)
		}
		flushDarwinDNS()
	}
	_ = os.Remove(darwinDNSBackupPath)
}

// DetectPhysicalIPv4DNS returns the active physical interface's IPv4 DNS server
// (e.g. LAN router 192.168.0.1) so sing-box direct-dns can resolve direct/local
// domains without looping back into the TUN DNS address.
func (d *DarwinDNS) DetectPhysicalIPv4DNS() string {
	iface := defaultDarwinInterface()
	out, err := exec.Command("/usr/sbin/scutil", "--dns").Output()
	if err != nil {
		return ""
	}
	return parseScutilPhysicalIPv4DNS(string(out), iface)
}

func parseScutilPhysicalIPv4DNS(scutilOut, preferredIface string) string {
	var firstAny string
	var blockIface string
	var blockServers []string
	var matched string

	flushBlock := func() {
		if len(blockServers) == 0 {
			blockIface = ""
			return
		}
		if matched == "" && preferredIface != "" && blockIface == preferredIface {
			matched = blockServers[0]
		}
		if firstAny == "" && !strings.HasPrefix(blockIface, "utun") {
			firstAny = blockServers[0]
		}
		blockIface = ""
		blockServers = nil
	}

	for _, raw := range strings.Split(scutilOut, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "resolver #") {
			flushBlock()
			continue
		}
		if strings.HasPrefix(line, "if_index") {
			if start := strings.Index(line, "("); start >= 0 {
				if end := strings.Index(line[start:], ")"); end > 1 {
					blockIface = line[start+1 : start+end]
				}
			}
			continue
		}
		if strings.HasPrefix(line, "nameserver[") {
			_, val, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			ip := net.ParseIP(strings.TrimSpace(val))
			if ip == nil || ip.To4() == nil || ip.IsLoopback() {
				continue
			}
			ipStr := ip.To4().String()
			if strings.HasPrefix(ipStr, "198.19.254.") || strings.HasPrefix(ipStr, "198.18.") {
				continue
			}
			blockServers = append(blockServers, ipStr)
		}
	}
	flushBlock()
	if matched != "" {
		return matched
	}
	return firstAny
}

// Activate routes the active macOS network service's DNS to tunDNS (e.g. 198.19.254.2).
func (d *DarwinDNS) Activate(tunDNS string) {
	if !d.enabled || strings.TrimSpace(tunDNS) == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.active && len(d.saved) > 0 {
		for svc := range d.saved {
			applyServiceDNS(svc, []string{tunDNS})
		}
		flushDarwinDNS()
		return
	}

	services := activeDarwinNetworkServices()
	if len(services) == 0 {
		return
	}
	saved := make(map[string][]string, len(services))
	for _, svc := range services {
		cur := readServiceDNS(svc)
		// Avoid persisting our own TUN DNS as the backup if a previous run crashed.
		if len(cur) == 1 && cur[0] == tunDNS {
			cur = nil
		}
		saved[svc] = cur
	}

	if err := os.MkdirAll(filepath.Dir(darwinDNSBackupPath), 0700); err == nil {
		if raw, merr := json.Marshal(darwinDNSBackup{Services: saved}); merr == nil {
			_ = os.WriteFile(darwinDNSBackupPath, raw, 0600)
		}
	}

	for _, svc := range services {
		applyServiceDNS(svc, []string{tunDNS})
	}
	d.saved = saved
	d.active = true
	flushDarwinDNS()
}

// Restore reverts macOS system DNS back to the original DHCP/manual settings.
func (d *DarwinDNS) Restore() {
	if !d.enabled {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	saved := d.saved
	if len(saved) == 0 {
		if raw, err := os.ReadFile(darwinDNSBackupPath); err == nil {
			var b darwinDNSBackup
			if json.Unmarshal(raw, &b) == nil {
				saved = b.Services
			}
		}
	}
	for svc, servers := range saved {
		applyServiceDNS(svc, servers)
	}
	d.saved = nil
	d.active = false
	_ = os.Remove(darwinDNSBackupPath)
	if len(saved) > 0 {
		flushDarwinDNS()
	}
}

func defaultDarwinInterface() string {
	out, err := exec.Command("/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if iface, ok := strings.CutPrefix(trimmed, "interface:"); ok {
			iface = strings.TrimSpace(iface)
			if !strings.HasPrefix(iface, "utun") {
				return iface
			}
		}
	}
	return ""
}

func activeDarwinNetworkServices() []string {
	primaryIface := defaultDarwinInterface()
	out, err := exec.Command("/usr/sbin/networksetup", "-listnetworkserviceorder").Output()
	if err != nil {
		return nil
	}
	var currentService string
	var matchedPrimary string
	var fallback []string
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "(") {
			if idx := strings.Index(line, ") "); idx > 0 {
				name := strings.TrimSpace(line[idx+2:])
				if strings.HasPrefix(name, "*") {
					currentService = ""
				} else {
					currentService = name
				}
			}
			continue
		}
		if currentService != "" && strings.Contains(line, "Device:") {
			_, devPart, ok := strings.Cut(line, "Device:")
			if ok {
				dev := strings.TrimSpace(strings.TrimSuffix(devPart, ")"))
				if primaryIface != "" && dev == primaryIface {
					matchedPrimary = currentService
				}
				if strings.HasPrefix(dev, "en") {
					fallback = append(fallback, currentService)
				}
			}
			currentService = ""
		}
	}
	if matchedPrimary != "" {
		return []string{matchedPrimary}
	}
	if len(fallback) > 0 {
		return fallback
	}
	return nil
}

func readServiceDNS(service string) []string {
	out, err := exec.Command("/usr/sbin/networksetup", "-getdnsservers", service).Output()
	if err != nil {
		return nil
	}
	text := strings.TrimSpace(string(out))
	if text == "" || strings.Contains(text, "There aren't any DNS Servers") {
		return nil
	}
	var servers []string
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if net.ParseIP(s) != nil {
			servers = append(servers, s)
		}
	}
	return servers
}

func applyServiceDNS(service string, servers []string) {
	args := []string{"-setdnsservers", service}
	if len(servers) == 0 {
		args = append(args, "empty")
	} else {
		args = append(args, servers...)
	}
	_ = exec.Command("/usr/sbin/networksetup", args...).Run()
}

func flushDarwinDNS() {
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}
