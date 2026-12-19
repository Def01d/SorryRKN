//go:build !clientonly

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"sorryrkn/internal/mirage"
)

func runServerCmd(args []string) error {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	listen := fs.String("listen", ":443", "TLS listen address")
	certFile := fs.String("cert", "", "path to TLS certificate PEM")
	keyFile := fs.String("key", "", "path to TLS private key PEM")
	secretFile := fs.String("secret-file", "", "path to 32-byte PSK file (base64url/hex)")
	secretVal := fs.String("secret", os.Getenv("MIRAGE_SECRET"), "PSK (base64url/hex)")
	chaff := fs.Bool("chaff", true, "enable obfuscation chaff padding")
	warpSocks := fs.String("warp-socks", os.Getenv("MIRAGE_WARP_SOCKS"), "optional local SOCKS5 proxy for geo/403/IPv6 detour (e.g. 127.0.0.1:40000)")
	warpDomains := fs.String("warp-domains", os.Getenv("MIRAGE_WARP_DOMAINS"), "comma-separated domain suffixes routed via --warp-socks")
	warpIPv6 := fs.Bool("warp-ipv6", false, "route unreachable IPv6 destinations via --warp-socks")
	if err := fs.Parse(args); err != nil {
		return err
	}

	secStr := strings.TrimSpace(*secretVal)
	if *secretFile != "" {
		raw, err := os.ReadFile(*secretFile)
		if err != nil {
			return err
		}
		secStr = strings.TrimSpace(string(raw))
	}
	if secStr == "" {
		return errors.New("не указан секретный ключ (--secret-file)")
	}
	secret, err := mirage.DecodeSecret(secStr)
	if err != nil {
		return err
	}

	var domainsList []string
	if strings.TrimSpace(*warpDomains) != "" {
		for _, part := range strings.Split(*warpDomains, ",") {
			if d := strings.TrimSpace(part); d != "" {
				domainsList = append(domainsList, d)
			}
		}
	}

	srv, err := mirage.NewServer(mirage.ServerConfig{
		ListenAddr:          *listen,
		Secret:              secret,
		CertFile:            *certFile,
		KeyFile:             *keyFile,
		Chaff:               *chaff,
		AllowPrivateTargets: false,
		WarpSOCKSAddr:       *warpSocks,
		WarpDomains:         domainsList,
		WarpForIPv6:         *warpIPv6,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return srv.Serve(ctx)
}

func runKeygenCmd(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	cn := fs.String("cn", "ya.ru", "certificate CommonName / SNI hint")
	outDir := fs.String("out-dir", "", "optional directory to write cert.pem, key.pem, secret, pin")
	if err := fs.Parse(args); err != nil {
		return err
	}

	secB64, pinHex, certPEM, keyPEM, err := mirage.GenerateCredentials(*cn)
	if err != nil {
		return err
	}

	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*outDir, "cert.pem"), certPEM, 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*outDir, "key.pem"), keyPEM, 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*outDir, "secret"), []byte(secB64+"\n"), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*outDir, "pin"), []byte(pinHex+"\n"), 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("SECRET=%s\nPIN=%s\n", secB64, pinHex)
	return nil
}
