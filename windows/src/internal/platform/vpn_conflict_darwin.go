//go:build darwin

package platform

import (
	"os/exec"
	"strings"
)

// ParseConflictingVPNRoutes returns the first active utun interface (excluding ignoreIface)
// that owns a primary default or split-tunnel VPN route (default without 'I' flag, 0/1, 128.0/1).
func ParseConflictingVPNRoutes(netstatOut string, ignoreIface string) string {
	ignore := strings.TrimSpace(ignoreIface)
	for _, rawLine := range strings.Split(netstatOut, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 4 {
			continue
		}
		dest := fields[0]
		flags := fields[2]
		netif := fields[3]
		if !strings.HasPrefix(netif, "utun") {
			continue
		}
		if ignore != "" && netif == ignore {
			continue
		}
		switch dest {
		case "default":
			if !strings.Contains(flags, "I") {
				return netif
			}
		case "0/1", "0.0.0.0/1", "128.0/1", "128.0.0.0/1":
			return netif
		}
	}
	return ""
}

type vpnAppSignature struct {
	needle string
	label  string
}

var knownVPNApps = []vpnAppSignature{
	{needle: "/happ.app/", label: "Happ"},
	{needle: "happd", label: "Happ"},
	{needle: "amneziavpn", label: "AmneziaVPN"},
	{needle: "wireguard", label: "WireGuard"},
	{needle: "hiddify", label: "Hiddify"},
	{needle: "outline", label: "Outline"},
	{needle: "v2box", label: "V2Box"},
	{needle: "flclash", label: "FlClash"},
	{needle: "clash", label: "Clash"},
	{needle: "nekoray", label: "Nekoray"},
	{needle: "shadowrocket", label: "Shadowrocket"},
	{needle: "tailscale", label: "Tailscale"},
	{needle: "mullvad", label: "Mullvad VPN"},
	{needle: "protonvpn", label: "Proton VPN"},
	{needle: "nordvpn", label: "NordVPN"},
	{needle: "openvpn", label: "OpenVPN"},
	{needle: "xray", label: "Xray VPN"},
	{needle: "v2ray", label: "V2Ray VPN"},
}

// DetectConflictingVPNAppHint identifies a likely third-party VPN client from ps output,
// ignoring SorryRKN's own helper and engine processes.
func DetectConflictingVPNAppHint(psOut string) string {
	for _, rawLine := range strings.Split(psOut, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "sorryrkn") {
			continue
		}
		for _, sig := range knownVPNApps {
			if strings.Contains(lower, sig.needle) {
				return sig.label
			}
		}
	}
	return ""
}

// DetectConflictingMacVPN checks active macOS IPv4 routes for a competing VPN tunnel interface
// and returns the conflicting utun interface name plus an optional app hint.
func DetectConflictingMacVPN(ignoreIface string) (iface string, appHint string) {
	out, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return "", ""
	}
	iface = ParseConflictingVPNRoutes(string(out), ignoreIface)
	if iface == "" {
		return "", ""
	}
	if psOut, err := exec.Command("/bin/ps", "-axo", "args=").Output(); err == nil {
		appHint = DetectConflictingVPNAppHint(string(psOut))
	}
	return iface, appHint
}
