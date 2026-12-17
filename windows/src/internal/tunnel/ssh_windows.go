package tunnel

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"sorryrkn/internal/selfhost"
)

// Only factory profiles received from the same pinned SSH server are eligible.
// The returned profile is transient. Never store or export a local forward.
func forwardTarget(p Profile, host string) (*url.URL, error) {
	u, err := url.Parse(p.Link)
	if err != nil || !strings.EqualFold(host, u.Hostname()) {
		return nil, errors.New("адрес узла не соответствует серверу SSH")
	}
	parsed, _, err := parseNode(p.Link)
	if err != nil || parsed.Protocol != p.Protocol {
		return nil, errors.New("неверный профиль VPN для SSH")
	}
	switch {
	case p.Protocol == "mirage" && u.Port() == "2096" && u.Query().Get("sni") != "":
		// Preserve the original SNI, server pin, and Mirage authentication.
		u.Host = ""
	case p.Protocol == "naive" && u.Port() == "443" && uuid.MatchString(u.Query().Get("relay")):
		// SSH replaces the HTTPS outer transport. The relay still verifies
		// this device's own UUID and enforces the same egress policy.
		u = &url.URL{Scheme: "vless", User: url.User(u.Query().Get("relay")), RawQuery: "encryption=none"}
	default:
		return nil, errors.New("обновите узел через «Установить и выбрать узел» для работы по SSH")
	}
	return u, nil
}

func openSSHRoute(ctx context.Context, p Profile, s selfhost.Server) (Profile, *selfhost.Forward, error) {
	u, err := forwardTarget(p, s.Host)
	if err != nil {
		return Profile{}, nil, err
	}
	f, err := selfhost.OpenVPNForward(ctx, s, p.Protocol)
	if err != nil {
		return Profile{}, nil, err
	}
	u.Host = f.Address()
	tmp, _, err := parseNode(u.String())
	if err != nil {
		f.Close()
		return Profile{}, nil, errors.New("не удалось подготовить локальный профиль SSH")
	}
	tmp.Name = p.Name
	return tmp, f, nil
}

func excludeSSHPeer(cfg object, peer net.IP) error {
	ip, ok := netip.AddrFromSlice(peer)
	if !ok {
		return errors.New("не удалось определить адрес SSH")
	}
	ip = ip.Unmap()
	tun := cfg["inbounds"].([]object)[0]
	// configForOptions excluded the temporary loopback endpoint. Replace that
	// entry with the actual address used by the already connected SSH socket.
	exclusions := tun["route_exclude_address"].([]string)
	for i, cidr := range exclusions {
		if cidr == "127.0.0.1/32" {
			exclusions[i] = netip.PrefixFrom(ip, ip.BitLen()).String()
			return nil
		}
	}
	return errors.New("не удалось исключить SSH-сервер из маршрута VPN")
}

func DiagnoseSSH(ctx context.Context, appDir string, p Profile, s selfhost.Server) ([]string, error) {
	tmp, f, err := openSSHRoute(ctx, p, s)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	v4 := f.IPv4Only(ctx)
	lines, err := Diagnose(ctx, appDir, tmp)
	if v4 && len(lines) > 0 {
		lines[0] += " · VPS только с IPv4"
	}
	return lines, err
}
