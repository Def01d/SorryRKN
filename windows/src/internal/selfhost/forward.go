package selfhost

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// OpenSSH sshd defaults to MaxSessions 10 per connection. Cap each pooled
	// SSH connection at 8 concurrent channels and scale up lazily on demand.
	channelsPerSSHClient = 8
	maxSSHPoolClients    = 6
	sshKeepaliveInterval = 25 * time.Second
)

type pooledSSHClient struct {
	client *ssh.Client
	active atomic.Int32
	dead   atomic.Bool
}

type SOCKSForward struct {
	URL string
	*Forward
}

// Forward connects only to a fixed, authenticated service on this SSH host.
type Forward struct {
	done     <-chan struct{}
	listener net.Listener
	client   *ssh.Client
	server   Server
	life     context.Context
	stop     context.CancelFunc
	once     sync.Once

	poolMu sync.Mutex
	pool   []*pooledSSHClient
	dialMu sync.Mutex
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
		if f.stop != nil {
			f.stop()
		}
		if f.listener != nil {
			_ = f.listener.Close()
		}
		f.poolMu.Lock()
		clients := append([]*pooledSSHClient(nil), f.pool...)
		f.pool = nil
		f.poolMu.Unlock()
		closedPrimary := false
		for _, pc := range clients {
			pc.dead.Store(true)
			if pc.client == f.client {
				closedPrimary = true
			}
			_ = pc.client.Close()
		}
		if !closedPrimary && f.client != nil {
			_ = f.client.Close()
		}
	})
	return nil
}

func (f *Forward) registerPooledClient(cli *ssh.Client) *pooledSSHClient {
	pc := &pooledSSHClient{client: cli}
	f.poolMu.Lock()
	f.pool = append(f.pool, pc)
	f.poolMu.Unlock()

	go func() {
		_ = cli.Wait()
		pc.dead.Store(true)
		f.poolMu.Lock()
		aliveAny := false
		kept := f.pool[:0]
		for _, item := range f.pool {
			if !item.dead.Load() {
				kept = append(kept, item)
				aliveAny = true
			}
		}
		f.pool = kept
		f.poolMu.Unlock()
		if !aliveAny {
			_ = f.Close()
		}
	}()

	if f.life != nil {
		go f.keepaliveLoop(pc)
	}
	return pc
}

func (f *Forward) keepaliveLoop(pc *pooledSSHClient) {
	ticker := time.NewTicker(sshKeepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-f.life.Done():
			return
		case <-ticker.C:
			if pc.dead.Load() {
				return
			}
			ack := make(chan error, 1)
			go func() {
				_, _, err := pc.client.SendRequest("keepalive@openssh.com", true, nil)
				ack <- err
			}()
			select {
			case err := <-ack:
				if err != nil {
					pc.dead.Store(true)
					_ = pc.client.Close()
					return
				}
			case <-time.After(10 * time.Second):
				pc.dead.Store(true)
				_ = pc.client.Close()
				return
			case <-f.life.Done():
				return
			}
		}
	}
}

func (f *Forward) selectUnderCapLocked() (*pooledSSHClient, int) {
	var best *pooledSSHClient
	var bestActive int32
	liveCount := 0
	for _, pc := range f.pool {
		if pc.dead.Load() {
			continue
		}
		liveCount++
		act := pc.active.Load()
		if act < channelsPerSSHClient && (best == nil || act < bestActive) {
			best = pc
			bestActive = act
		}
	}
	return best, liveCount
}

func (f *Forward) selectLeastLoadedLocked() *pooledSSHClient {
	var best *pooledSSHClient
	var bestActive int32
	for _, pc := range f.pool {
		if pc.dead.Load() {
			continue
		}
		act := pc.active.Load()
		if best == nil || act < bestActive {
			best = pc
			bestActive = act
		}
	}
	return best
}

func (f *Forward) acquireSSHClient(ctx context.Context) (*pooledSSHClient, error) {
	f.poolMu.Lock()
	pc, liveCount := f.selectUnderCapLocked()
	if pc != nil {
		pc.active.Add(1)
		f.poolMu.Unlock()
		return pc, nil
	}
	if liveCount >= maxSSHPoolClients {
		least := f.selectLeastLoadedLocked()
		if least != nil {
			least.active.Add(1)
			f.poolMu.Unlock()
			return least, nil
		}
	}
	f.poolMu.Unlock()

	f.dialMu.Lock()
	defer f.dialMu.Unlock()

	// Re-check after acquiring dialMu in case another goroutine just expanded the pool.
	f.poolMu.Lock()
	pc, liveCount = f.selectUnderCapLocked()
	if pc != nil {
		pc.active.Add(1)
		f.poolMu.Unlock()
		return pc, nil
	}
	if liveCount >= maxSSHPoolClients {
		if least := f.selectLeastLoadedLocked(); least != nil {
			least.active.Add(1)
			f.poolMu.Unlock()
			return least, nil
		}
	}
	f.poolMu.Unlock()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if f.life.Err() != nil {
		return nil, f.life.Err()
	}
	// verifiedSSH binds the underlying TCP socket lifetime to the passed context
	// via context.AfterFunc (dial enforces its own 12s TCP + 20s handshake timeouts).
	cli, err := verifiedSSH(f.life, f.server)
	if err != nil {
		f.poolMu.Lock()
		fallback := f.selectLeastLoadedLocked()
		if fallback != nil {
			fallback.active.Add(1)
		}
		f.poolMu.Unlock()
		if fallback != nil {
			return fallback, nil
		}
		return nil, err
	}
	if f.life.Err() != nil {
		_ = cli.Close()
		return nil, f.life.Err()
	}
	fresh := f.registerPooledClient(cli)
	fresh.active.Add(1)
	return fresh, nil
}

func (f *Forward) dialTarget(ctx context.Context, target string) (net.Conn, func(), error) {
	pc, err := f.acquireSSHClient(ctx)
	if err != nil {
		return nil, nil, err
	}
	remote, err := pc.client.DialContext(ctx, "tcp", target)
	if err == nil {
		var relOnce sync.Once
		return remote, func() { relOnce.Do(func() { pc.active.Add(-1) }) }, nil
	}
	pc.active.Add(-1)
	// Retry once on another / fresh SSH connection if this connection hit MaxSessions or dropped.
	f.dialMu.Lock()
	if f.life.Err() != nil || ctx.Err() != nil {
		f.dialMu.Unlock()
		return nil, nil, err
	}
	cli, derr := verifiedSSH(f.life, f.server)
	f.dialMu.Unlock()
	if derr != nil {
		return nil, nil, err
	}
	fresh := f.registerPooledClient(cli)
	fresh.active.Add(1)
	remote, rerr := fresh.client.DialContext(ctx, "tcp", target)
	if rerr != nil {
		fresh.active.Add(-1)
		return nil, nil, rerr
	}
	var relOnce sync.Once
	return remote, func() { relOnce.Do(func() { fresh.active.Add(-1) }) }, nil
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
	f := &Forward{
		listener: listener,
		client:   client,
		server:   s,
		life:     life,
		stop:     stop,
		done:     life.Done(),
	}
	f.registerPooledClient(client)
	context.AfterFunc(life, func() { _ = f.Close() })
	go func() {
		limit := make(chan struct{}, 128)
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
					remote, release, err := f.dialTarget(dialCtx, target)
					cancel()
					if err != nil {
						return
					}
					defer release()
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
