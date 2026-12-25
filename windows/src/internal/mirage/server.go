//go:build !clientonly

package mirage

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// ServerConfig configures the SRKN-Mirage server daemon.
type ServerConfig struct {
	ListenAddr          string
	Secret              [SecretSize]byte
	CertFile            string
	KeyFile             string
	CertPEM             []byte
	KeyPEM              []byte
	Chaff               bool
	AllowPrivateTargets bool
	WarpSOCKSAddr       string
	WarpDomains         []string
	WarpForIPv6         bool
}

// Server accepts TLS 1.3 connections, serves benign HTML to unauthenticated probes,
// and upgrades covertly authenticated clients to multiplexed Mirage carriers.
type Server struct {
	cfg         ServerConfig
	warpDomains []string
	tlsCfg      *tls.Config
	replay      *replayGuard

	ctx    context.Context
	cancel context.CancelFunc

	lnMu    sync.Mutex
	ln      net.Listener
	connsMu sync.Mutex
	conns   map[net.Conn]struct{}

	wg sync.WaitGroup
}

// NewServer validates cfg and loads TLS certificates.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":443"
	}
	var cert tls.Certificate
	var err error
	switch {
	case len(cfg.CertPEM) > 0 && len(cfg.KeyPEM) > 0:
		cert, err = tls.X509KeyPair(cfg.CertPEM, cfg.KeyPEM)
	case cfg.CertFile != "" && cfg.KeyFile != "":
		cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	default:
		return nil, errors.New("не указан TLS-сертификат и приватный ключ для сервера mirage")
	}
	if err != nil {
		return nil, fmt.Errorf("ошибка загрузки TLS-сертификата mirage: %w", err)
	}
	var normWarp []string
	for _, d := range cfg.WarpDomains {
		trimmed := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "."))
		if trimmed != "" {
			normWarp = append(normWarp, trimmed)
		}
	}
	cfg.WarpSOCKSAddr = strings.TrimSpace(cfg.WarpSOCKSAddr)
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		cfg:         cfg,
		warpDomains: normWarp,
		tlsCfg: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"http/1.1"},
		},
		replay: newReplayGuard(),
		ctx:    ctx,
		cancel: cancel,
		conns:  make(map[net.Conn]struct{}),
	}, nil
}

// Start opens the TLS listener and accepts incoming clients asynchronously.
func (s *Server) Start(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return "", err
	}
	s.lnMu.Lock()
	s.ln = ln
	s.lnMu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.ctx.Done():
		}
	}()

	s.wg.Add(1)
	go s.acceptLoop(ln)
	return ln.Addr().String(), nil
}

// Serve runs the Mirage server until ctx is canceled.
func (s *Server) Serve(ctx context.Context) error {
	if _, err := s.Start(ctx); err != nil {
		return err
	}
	s.wg.Wait()
	return nil
}

// Close shuts down the listener and active server carriers immediately.
func (s *Server) Close() error {
	s.cancel()
	s.lnMu.Lock()
	ln := s.ln
	s.ln = nil
	s.lnMu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	s.connsMu.Lock()
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.connsMu.Unlock()
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
	return nil
}

func (s *Server) trackConn(c net.Conn) bool {
	s.connsMu.Lock()
	if s.ctx.Err() != nil {
		s.connsMu.Unlock()
		_ = c.Close()
		return false
	}
	s.conns[c] = struct{}{}
	s.connsMu.Unlock()
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.connsMu.Lock()
	delete(s.conns, c)
	s.connsMu.Unlock()
	_ = c.Close()
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		if !s.trackConn(raw) {
			continue
		}
		s.wg.Add(1)
		go func(nc net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(nc)
			s.handleConn(nc)
		}(raw)
	}
}

func (s *Server) handleConn(raw net.Conn) {
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(20 * time.Second)
	}
	tlsConn := tls.Server(raw, s.tlsCfg)
	hsCtx, hsCancel := context.WithTimeout(s.ctx, 10*time.Second)
	err := tlsConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	_ = tlsConn.SetDeadline(time.Now().Add(12 * time.Second))
	br := bufio.NewReaderSize(tlsConn, 4096)
	req, err := http.ReadRequest(br)
	if err != nil {
		_ = tlsConn.Close()
		return
	}
	if req.ContentLength > 0 && req.ContentLength <= 16*1024 {
		_, _ = io.CopyN(io.Discard, req.Body, req.ContentLength)
	}
	_ = req.Body.Close()

	kd, authorized := s.authorizeKnock(req)
	if !authorized {
		s.serveCoverPage(tlsConn)
		return
	}

	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		s.serveCoverPage(tlsConn)
		return
	}
	peerPub, err := ecdh.X25519().NewPublicKey(kd.ClientEphPub[:])
	if err != nil {
		s.serveCoverPage(tlsConn)
		return
	}
	shared, err := srvPriv.ECDH(peerPub)
	if err != nil {
		s.serveCoverPage(tlsConn)
		return
	}
	var srvPub [32]byte
	copy(srvPub[:], srvPriv.PublicKey().Bytes())

	ackTok, srvNonce, err := buildServerAck(s.cfg.Secret, kd.ClientEphPub, kd.ClientNonce, srvPub)
	if err != nil {
		_ = tlsConn.Close()
		return
	}
	keys := deriveSessionKeys(shared, s.cfg.Secret, kd.ClientNonce, srvNonce)

	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\n"+
			"Server: nginx\r\n"+
			"Content-Type: application/octet-stream\r\n"+
			"Cache-Control: no-store\r\n"+
			"Connection: keep-alive\r\n"+
			"X-Session-Token: %s\r\n\r\n",
		ackTok,
	)
	if _, err := io.WriteString(tlsConn, resp); err != nil {
		_ = tlsConn.Close()
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	bc := &bufferedConn{Conn: tlsConn, br: br}
	codec, err := newWireCodec(bc, false, keys, s.cfg.Chaff)
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	hooks := carrierHooks{
		DialTCP:        s.dialGuardedTCP,
		ValidateTCP:    s.validateGuardedTCP,
		PeekSNIForWARP: s.shouldPeekSNIForWarp,
		DialTCPWithSNI: s.dialGuardedTCPWithSNI,
		OpenUDP:        s.openGuardedUDP,
	}
	mux := newMuxCarrier(s.ctx, codec, false, hooks, s.cfg.Chaff, nil)
	mux.Wait()
}

func (s *Server) shouldPeekSNIForWarp(host string, port uint16) bool {
	return port == 443 && s.cfg.WarpSOCKSAddr != "" && len(s.warpDomains) > 0 && net.ParseIP(strings.TrimSpace(host)) != nil
}

func (s *Server) validateGuardedTCP(ctx context.Context, _ byte, host string, port uint16) error {
	if port == 0 {
		return errors.New("неверный целевой порт")
	}
	_, err := s.resolveSafeTarget(ctx, host)
	return err
}

func (s *Server) dialGuardedTCPWithSNI(ctx context.Context, atyp byte, host string, port uint16, sni string) (net.Conn, error) {
	if sni != "" && s.shouldUseWarpDomain(sni) {
		portStr := strconv.Itoa(int(port))
		if c, werr := dialViaWarpSOCKS(ctx, s.cfg.WarpSOCKSAddr, net.JoinHostPort(sni, portStr)); werr == nil {
			return c, nil
		}
	}
	return s.dialGuardedTCP(ctx, atyp, host, port)
}

// extractTLSSNI inspects a TLS ClientHello record and returns the SNI hostname if present.
func extractTLSSNI(data []byte) string {
	// TLS record header: type(1)=0x16 (Handshake), version(2), length(2)
	if len(data) < 5 || data[0] != 0x16 {
		return ""
	}
	recLen := int(data[3])<<8 | int(data[4])
	if recLen <= 0 {
		return ""
	}
	end := 5 + recLen
	if end > len(data) {
		end = len(data)
	}
	hs := data[5:end]
	// Handshake header: type(1)=0x01 (ClientHello), length(3)
	if len(hs) < 4 || hs[0] != 0x01 {
		return ""
	}
	pos := 4
	// client_version(2) + random(32)
	if pos+34 > len(hs) {
		return ""
	}
	pos += 34
	// session_id
	if pos+1 > len(hs) {
		return ""
	}
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	// cipher_suites
	if pos+2 > len(hs) {
		return ""
	}
	csLen := int(hs[pos])<<8 | int(hs[pos+1])
	pos += 2 + csLen
	// compression_methods
	if pos+1 > len(hs) {
		return ""
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	// extensions
	if pos+2 > len(hs) {
		return ""
	}
	extTotal := int(hs[pos])<<8 | int(hs[pos+1])
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(hs) {
		extEnd = len(hs)
	}
	for pos+4 <= extEnd {
		extType := int(hs[pos])<<8 | int(hs[pos+1])
		extLen := int(hs[pos+2])<<8 | int(hs[pos+3])
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 { // server_name
			ext := hs[pos : pos+extLen]
			if len(ext) < 2 {
				return ""
			}
			listLen := int(ext[0])<<8 | int(ext[1])
			p := 2
			if p+listLen > len(ext) {
				listLen = len(ext) - p
			}
			for p+3 <= 2+listLen {
				nameType := ext[p]
				nameLen := int(ext[p+1])<<8 | int(ext[p+2])
				p += 3
				if p+nameLen > 2+listLen {
					break
				}
				if nameType == 0x00 && nameLen > 0 && nameLen <= 253 {
					return strings.ToLower(string(ext[p : p+nameLen]))
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

func (s *Server) authorizeKnock(req *http.Request) (knockData, bool) {
	if req.Method != http.MethodPost || req.URL == nil || req.URL.Path != "/api/v1/telemetry/events" {
		return knockData{}, false
	}
	cookie, err := req.Cookie("_sid")
	if err != nil || cookie.Value == "" {
		return knockData{}, false
	}
	now := time.Now()
	kd, ok := verifyKnockToken(s.cfg.Secret, cookie.Value, now)
	if !ok {
		return knockData{}, false
	}
	if !s.replay.TryConsume(kd.ReplayID, now) {
		return knockData{}, false
	}
	return kd, true
}

func (s *Server) serveCoverPage(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\n"+
			"Server: nginx\r\n"+
			"Date: %s\r\n"+
			"Content-Type: text/html; charset=utf-8\r\n"+
			"Content-Length: %d\r\n"+
			"Connection: close\r\n\r\n%s",
		time.Now().UTC().Format(http.TimeFormat),
		len(coverHTMLPage),
		coverHTMLPage,
	)
	_, _ = io.WriteString(conn, resp)
}

func (s *Server) shouldUseWarpDomain(host string) bool {
	if s.cfg.WarpSOCKSAddr == "" || len(s.warpDomains) == 0 {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || net.ParseIP(h) != nil {
		return false
	}
	for _, suffix := range s.warpDomains {
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return true
		}
	}
	return false
}

func dialViaWarpSOCKS(ctx context.Context, socksAddr, target string) (net.Conn, error) {
	baseDialer := &net.Dialer{Timeout: 8 * time.Second}
	sd, err := proxy.SOCKS5("tcp", socksAddr, nil, baseDialer)
	if err != nil {
		return nil, err
	}
	if cd, ok := sd.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, "tcp", target)
	}
	type res struct {
		c net.Conn
		e error
	}
	ch := make(chan res, 1)
	go func() {
		c, e := sd.Dial("tcp", target)
		ch <- res{c, e}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		return r.c, r.e
	}
}

func (s *Server) dialGuardedTCP(ctx context.Context, _ byte, host string, port uint16) (net.Conn, error) {
	if port == 0 {
		return nil, errors.New("неверный целевой порт")
	}
	ips, err := s.resolveSafeTarget(ctx, host)
	if err != nil {
		return nil, err
	}
	portStr := strconv.Itoa(int(port))
	if s.shouldUseWarpDomain(host) {
		if c, werr := dialViaWarpSOCKS(ctx, s.cfg.WarpSOCKSAddr, net.JoinHostPort(host, portStr)); werr == nil {
			return c, nil
		}
		// Fall back to direct dial if local WARP proxy is down.
	}

	d := net.Dialer{Timeout: 10 * time.Second}
	var lastErr error
	var firstV6 string
	for _, ip := range ips {
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil && firstV6 == "" {
			firstV6 = ip
		}
		c, derr := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, portStr))
		if derr == nil {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(30 * time.Second)
			}
			return c, nil
		}
		lastErr = derr
	}
	if s.cfg.WarpSOCKSAddr != "" && s.cfg.WarpForIPv6 && firstV6 != "" {
		if c, werr := dialViaWarpSOCKS(ctx, s.cfg.WarpSOCKSAddr, net.JoinHostPort(firstV6, portStr)); werr == nil {
			return c, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("целевой узел недоступен")
	}
	return nil, lastErr
}

type cachedUDPHost struct {
	ips     []net.IP
	expires time.Time
}

type serverUDPRelay struct {
	server  *Server
	conn    *net.UDPConn
	reply   func(atyp byte, host string, port uint16, data []byte) error
	cacheMu sync.Mutex
	cache   map[string]cachedUDPHost
}

func (r *serverUDPRelay) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, src, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n > MaxUDPPayload {
			continue
		}
		var atyp byte = AddrIPv6
		if src.IP.To4() != nil {
			atyp = AddrIPv4
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		if err := r.reply(atyp, src.IP.String(), uint16(src.Port), pkt); err != nil {
			if errors.Is(err, ErrFrameTooLarge) {
				continue
			}
			return
		}
	}
}

func (r *serverUDPRelay) resolveCachedIPs(host string) ([]net.IP, error) {
	now := time.Now()
	r.cacheMu.Lock()
	if entry, ok := r.cache[host]; ok && now.Before(entry.expires) && len(entry.ips) > 0 {
		ips := entry.ips
		r.cacheMu.Unlock()
		return ips, nil
	}
	r.cacheMu.Unlock()

	ctx, cancel := context.WithTimeout(r.server.ctx, 4*time.Second)
	strs, err := r.server.resolveSafeTarget(ctx, host)
	cancel()
	if err != nil {
		return nil, err
	}
	parsed := make([]net.IP, 0, len(strs))
	for _, s := range strs {
		if ip := net.ParseIP(s); ip != nil {
			parsed = append(parsed, ip)
		}
	}
	if len(parsed) == 0 {
		return nil, errors.New("некорректный IP для UDP")
	}

	r.cacheMu.Lock()
	if len(r.cache) >= 256 {
		clear(r.cache)
	}
	r.cache[host] = cachedUDPHost{
		ips:     parsed,
		expires: now.Add(60 * time.Second),
	}
	r.cacheMu.Unlock()
	return parsed, nil
}

func (r *serverUDPRelay) Send(_ byte, host string, port uint16, data []byte) error {
	if port == 0 {
		return errors.New("неверный UDP-порт")
	}
	if len(data) > MaxUDPPayload {
		return nil
	}
	ips, err := r.resolveCachedIPs(host)
	if err != nil {
		return err
	}
	var lastErr error
	for _, ip := range ips {
		if _, werr := r.conn.WriteToUDP(data, &net.UDPAddr{IP: ip, Port: int(port)}); werr == nil {
			return nil
		} else {
			lastErr = werr
		}
	}
	return lastErr
}

func (r *serverUDPRelay) Close() error {
	return r.conn.Close()
}

func (s *Server) openGuardedUDP(_ context.Context, _ uint32, reply func(atyp byte, host string, port uint16, data []byte) error) (udpHandler, error) {
	uc, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	rel := &serverUDPRelay{
		server: s,
		conn:   uc,
		reply:  reply,
		cache:  make(map[string]cachedUDPHost),
	}
	go rel.readLoop()
	return rel, nil
}

func (s *Server) resolveSafeTarget(ctx context.Context, host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !isAllowedTargetIP(ip, s.cfg.AllowPrivateTargets) {
			return nil, fmt.Errorf("доступ к локальному адресу %s запрещён", ip.String())
		}
		return []string{ip.String()}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("не удалось разрешить %s", host)
	}
	v4 := make([]string, 0, len(addrs))
	v6 := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if !isAllowedTargetIP(a.IP, s.cfg.AllowPrivateTargets) {
			continue
		}
		if a.IP.To4() != nil {
			v4 = append(v4, a.IP.String())
		} else {
			v6 = append(v6, a.IP.String())
		}
	}
	out := append(v4, v6...)
	if len(out) == 0 {
		return nil, fmt.Errorf("адрес %s разрешается в запрещённую локальную сеть", host)
	}
	return out, nil
}

func isAllowedTargetIP(ip net.IP, allowPrivate bool) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if !allowPrivate && (ip.IsLoopback() || ip.IsPrivate()) {
		return false
	}
	return true
}

type replayGuard struct {
	mu      sync.Mutex
	seen    map[string]int64
	lastGC  time.Time
}

func newReplayGuard() *replayGuard {
	return &replayGuard{
		seen:   make(map[string]int64),
		lastGC: time.Now(),
	}
}

func (g *replayGuard) TryConsume(id string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	nowUnix := now.Unix()
	ttl := int64(MaxClockSkew.Seconds()*2) + 15
	if now.Sub(g.lastGC) > 30*time.Second || len(g.seen) > 4096 {
		for k, ts := range g.seen {
			if nowUnix-ts > ttl {
				delete(g.seen, k)
			}
		}
		g.lastGC = now
	}
	if _, exists := g.seen[id]; exists {
		return false
	}
	if len(g.seen) >= 65536 {
		// Safety cap under sustained flood: drop oldest quarter via map sweep.
		dropped := 0
		for k := range g.seen {
			delete(g.seen, k)
			dropped++
			if dropped >= 16384 {
				break
			}
		}
	}
	g.seen[id] = nowUnix
	return true
}
