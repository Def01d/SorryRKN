//go:build darwin

package main

import (
	"fmt"
	"os"

	"sorryrkn/internal/core"
)

const macOSAppVersion = "1.1.1"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sorryrkn-engine <user-server|tunnel-daemon|install-helper|uninstall-helper|version> [flags]")
		os.Exit(2)
	}
	sub := os.Args[1]
	rest := os.Args[2:]
	switch sub {
	case "user-server":
		if err := runUserServer(rest); err != nil {
			fmt.Fprintf(os.Stderr, "user-server error: %v\n", err)
			os.Exit(1)
		}
	case "tunnel-daemon":
		if err := runTunnelDaemon(rest); err != nil {
			fmt.Fprintf(os.Stderr, "tunnel-daemon error: %v\n", err)
			os.Exit(1)
		}
	case "install-helper":
		if err := runInstallHelper(rest); err != nil {
			fmt.Fprintf(os.Stderr, "install-helper error: %v\n", err)
			os.Exit(1)
		}
	case "uninstall-helper":
		if err := runUninstallHelper(rest); err != nil {
			fmt.Fprintf(os.Stderr, "uninstall-helper error: %v\n", err)
			os.Exit(1)
		}
	case "version":
		fmt.Printf("sorryrkn-engine macOS %s (core %s)\n", macOSAppVersion, core.Version)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		os.Exit(2)
	}
}
