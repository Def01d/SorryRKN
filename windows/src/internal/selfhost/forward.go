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
