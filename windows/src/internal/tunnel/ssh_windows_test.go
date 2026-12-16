package tunnel

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sorryrkn/internal/mirage"
	"testing"
)

func TestSSHRouteTargets(t *testing.T) {
	secret, pin, _, _, err := mirage.GenerateCredentials("edge.test")
	if err != nil {
		t.Fatal(err)
	}
	const host = "192.0.2.7"
	const local = "127.0.0.1:32123"
	m := fmt.Sprintf("mirage://%s@%s:2096?sni=edge.test&pin=%s&fp=chrome", secret, host, pin)
	h := "naive+https://user:test@" + host + ":443/?sni=" + host
	for _, tt := range []struct{ link, protocol string }{
		{m, "mirage"}, {h + "&relay=" + fakeUUID, "vless"},
	} {
		p, _, err := parseNode(tt.link)
		if err != nil {
			t.Fatal(err)
		}
		u, err := forwardTarget(p, host)
		if err != nil {
			t.Fatal(err)
		}
		u.Host = local
		tmp, _, err := parseNode(u.String())
		if err != nil || tmp.Protocol != tt.protocol || p.Link != tt.link {
			t.Fatal("temporary route changed original profile or protocol")
		}
		if tmp.Protocol == "mirage" && (u.Query().Get("pin") != pin || u.Query().Get("sni") != "edge.test" || u.User.Username() != secret) {
			t.Fatal("Mirage identity changed")
		}
		if tmp.Protocol == "vless" && (u.User.Username() != fakeUUID || u.RawQuery != "encryption=none") {
			t.Fatal("relay credential mismatch")
		}
		if _, err = forwardTarget(p, "another.example"); err == nil {
			t.Fatal("accepted another SSH host")
		}
		for _, address := range []string{"192.0.2.45", "2001:db8::23"} {
			cfg, err := configFor(context.Background(), tmp)
			if err != nil {
				t.Fatal(err)
			}
			if err = excludeSSHPeer(cfg, net.ParseIP(address)); err != nil {
				t.Fatal(err)
			}
			cidr := cfg["inbounds"].([]object)[0]["route_exclude_address"].([]string)[0]
			expected := address + "/32"
			if address != "192.0.2.45" {
				expected = address + "/128"
			}
			if cidr != expected {
				t.Errorf("excluded %s instead of %s", cidr, expected)
			}
		}
	}
	legacy, _, err := parseNode(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = forwardTarget(legacy, host); err == nil {
		t.Fatal("accepted missing relay")
	}
	u, _ := url.Parse(m)
	u.Host = host + ":22"
	if _, err = forwardTarget(Profile{Protocol: "mirage", Link: u.String()}, host); err == nil {
		t.Fatal("accepted wrong port")
	}
}
