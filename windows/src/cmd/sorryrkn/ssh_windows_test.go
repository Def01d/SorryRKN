package main

import (
	"sorryrkn/internal/platform"
	"sorryrkn/internal/tunnel"
	"testing"
)

func TestOnlyMatchingManagedNodeUsesSSH(t *testing.T) {
	p := tunnel.Profile{Protocol: "mirage", Link: "fixture"}
	src := tunnel.Source{ManagedID: "vps/one/mirage", Profiles: []tunnel.Profile{p}}
	prefs := serverPrefs{Pins: map[string]string{"vpn.example:22": "pinned"}, Servers: []savedServer{{ID: "one", Port: 22, Host: "vpn.example", ViaSSH: true, Nodes: map[string]string{"mirage": p.Link}}}}
	if server, err := matchServerRoute(prefs, src, p); server == nil || err != nil || server.Fingerprint != "pinned" {
		t.Fatal("matching node rejected")
	}
	for _, other := range []tunnel.Source{{ManagedID: "vps/two/mirage"}, {ManagedID: "vps/one/https"}, {ManagedID: src.ManagedID, URL: "https://example.com", Profiles: src.Profiles}, {Profiles: src.Profiles}} {
		if server, _ := matchServerRoute(prefs, other, p); server != nil {
			t.Fatal("unrelated source was granted SSH")
		}
	}
	prefs.Servers[0].ViaSSH = false
	if server, err := matchServerRoute(prefs, src, p); server != nil || err != nil {
		t.Fatal("direct mode changed")
	}
	prefs.Servers[0].ViaSSH = true
	change := p
	change.Link = "different"
	if server, err := matchServerRoute(prefs, src, change); server != nil || err == nil {
		t.Fatal("profile mismatch did not fail closed")
	}
	prefs.Pins = nil
	if server, err := matchServerRoute(prefs, src, p); server != nil || err == nil {
		t.Fatal("unconfirmed key accepted")
	}
}

func TestProtectedServerLink(t *testing.T) {
	const link = "mirage://test-only"
	enc, err := platform.ProtectText(link)
	if err != nil {
		t.Fatal(err)
	}
	srv := savedServer{Nodes: map[string]string{"new": "dpapi:" + enc, "old": link, "broken": "dpapi:n/a"}}
	for _, key := range []string{"new", "old"} {
		got, err := srv.nodeLink(key)
		if err != nil || got != link {
			t.Fatal("device link did not round trip")
		}
	}
	if _, err := srv.nodeLink("broken"); err == nil {
		t.Fatal("accepted a damaged encrypted profile")
	}
}
