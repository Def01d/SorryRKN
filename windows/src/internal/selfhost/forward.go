package selfhost

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type SOCKSForward struct {
	URL string
	*Forward
}

// Forward connects only to a fixed, authenticated service on this SSH host.
type Forward struct {
	done     <-chan struct{}
	listener net.Listener
	client   *ssh.Client
	stop     context.CancelFunc
	once     sync.Once
}

func (f *Forward) Done() <-chan struct{} { return f.done }
func (f *Forward) Address() string       { return f.listener.Addr().String() }
func (f *Forward) Peer() net.IP          { return f.client.RemoteAddr().(*net.TCPAddr).IP }

// IPv4Only checks the same pinned host without sending traffic to a test site.
// An SSH account limited to forwarding, missing iproute2, or a slow probe must
// leave the dual-stack configuration intact. Never use sudo for this check.
func (f *Forward) IPv4Only(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	result := make(chan bool, 1)
	go func() {
		s, err := f.client.NewSession()
		if err != nil {
			result <- false
			return
		}
		defer s.Close()
		stop := context.AfterFunc(ctx, func() { s.Close() })
		defer stop()
		if ctx.Err() != nil {
			return
		}
		var output limitedBuffer
		s.Stdout = &output
		err = s.Run(`set -e
v4=$(ip -4 route show default)
v6=$(ip -6 route show default)
global=$(ip -6 -o addr show scope global)
if [ -n "$v4" ] && [ -z "$v6" ] && [ -z "$global" ]; then printf 'ipv4-only'; fi`)
		result <- err == nil && output.String() == "ipv4-only"
	}()
	select {
	case ok := <-result:
		return ok
	case <-ctx.Done():
		return false
	case <-f.Done():
		return false
	}
}

func (f *Forward) Close() error {
	f.once.Do(func() {
		f.stop()
		f.listener.Close()
		f.client.Close()
	})
	return nil
}

func OpenSOCKS(ctx context.Context, s Server, remoteURL string) (*SOCKSForward, error) {
	u, err := url.Parse(remoteURL)
	if err != nil || u.Scheme != "socks5" || u.Host != "127.0.0.1:11080" || u.User == nil || u.User.Username() != "sorryrkn" {
		return nil, errors.New("неверный адрес серверного SOCKS5")
	}
	if pw, ok := u.User.Password(); !ok || !passwordToken.MatchString(pw) {
		return nil, errors.New("неверные учётные данные SOCKS5")
	}
	f, err := openLoopback(ctx, s, "127.0.0.1:11080")
	if err != nil {
		return nil, err
	}
	u.Host = f.Address()
	return &SOCKSForward{URL: u.String(), Forward: f}, nil
}

func OpenVPNForward(ctx context.Context, s Server, protocol string) (*Forward, error) {
	switch protocol {
	case "mirage":
		return openLoopback(ctx, s, "127.0.0.1:2096")
	case "naive":
		// The provisioned HTTPS gateway's authenticated VLESS relay.
		return openLoopback(ctx, s, "127.0.0.1:11082")
	default:
		return nil, errors.New("для этого протокола нет маршрута через SSH")
	}
}

func openLoopback(ctx context.Context, s Server, target string) (*Forward, error) {
	life, stop := context.WithCancel(ctx)
	client, err := verifiedSSH(life, s)
	if err != nil {
		stop()
		return nil, err
	}
	// Probe an actual SSH direct-tcpip channel before advertising the proxy.
	probeCtx, cancel := context.WithTimeout(life, 8*time.Second)
	defer cancel()
	probe, err := client.DialContext(probeCtx, "tcp", target)
	if err != nil {
		stop()
		client.Close()
		return nil, errors.New("SSH forwarding недоступен. Проверьте службу и AllowTcpForwarding на VPS")
	}
	probe.Close()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		stop()
		client.Close()
		return nil, err
	}
	f := &Forward{listener: listener, client: client, stop: stop, done: life.Done()}
	context.AfterFunc(life, func() { f.Close() })
	go func() { client.Wait(); f.Close() }()
	go func() {
		limit := make(chan struct{}, 64)
		for {
			local, err := listener.Accept()
			if err != nil {
				return
			}
			select {
			case limit <- struct{}{}:
				go func() {
					defer func() { <-limit }()
					defer local.Close()
					dialCtx, cancel := context.WithTimeout(life, 12*time.Second)
					remote, err := client.DialContext(dialCtx, "tcp", target)
					cancel()
					if err != nil {
						return
					}
					defer remote.Close()
					go func() {
						io.Copy(remote, local)
						if cw, ok := remote.(interface{ CloseWrite() error }); ok {
							cw.CloseWrite()
						}
					}()
					io.Copy(local, remote)
				}()
			default:
				local.Close()
			}
		}
	}()
	return f, nil
}
