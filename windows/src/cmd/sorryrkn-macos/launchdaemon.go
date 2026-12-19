//go:build darwin

package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	helperLabel     = "io.github.def01d.sorryrkn.helper"
	helperPlistPath = "/Library/LaunchDaemons/io.github.def01d.sorryrkn.helper.plist"
	helperDir       = "/Library/Application Support/SorryRKN/helper"
	helperLogPath   = "/var/log/sorryrkn-daemon.log"
)

func xmlEscape(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func renderLaunchDaemonPlist(enginePath, singBoxPath, sockPath, tokenFile string, ownerUID int, logPath string) ([]byte, error) {
	if strings.TrimSpace(enginePath) == "" || strings.TrimSpace(singBoxPath) == "" {
		return nil, errors.New("укажите пути к sorryrkn-engine и sing-box")
	}
	if strings.TrimSpace(sockPath) == "" {
		sockPath = "/var/run/sorryrkn-tunnel.sock"
	}
	if strings.TrimSpace(tokenFile) == "" {
		tokenFile = "/var/run/sorryrkn-tunnel.token"
	}
	if strings.TrimSpace(logPath) == "" {
		logPath = helperLogPath
	}

	args := []string{
		enginePath,
		"tunnel-daemon",
		"--socket", sockPath,
		"--token-file", tokenFile,
		"--singbox", singBoxPath,
		"--owner-uid", strconv.Itoa(ownerUID),
	}

	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n")
	b.WriteString("<dict>\n")

	escLabel, err := xmlEscape(helperLabel)
	if err != nil {
		return nil, err
	}
	b.WriteString("\t<key>Label</key>\n")
	b.WriteString("\t<string>" + escLabel + "</string>\n")

	b.WriteString("\t<key>ProgramArguments</key>\n")
	b.WriteString("\t<array>\n")
	for _, arg := range args {
		esc, err := xmlEscape(arg)
		if err != nil {
			return nil, err
		}
		b.WriteString("\t\t<string>" + esc + "</string>\n")
	}
	b.WriteString("\t</array>\n")

	b.WriteString("\t<key>RunAtLoad</key>\n")
	b.WriteString("\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n")
	b.WriteString("\t<true/>\n")
	b.WriteString("\t<key>ProcessType</key>\n")
	b.WriteString("\t<string>Interactive</string>\n")
	b.WriteString("\t<key>SoftResourceLimits</key>\n")
	b.WriteString("\t<dict>\n")
	b.WriteString("\t\t<key>NumberOfFiles</key>\n")
	b.WriteString("\t\t<integer>16384</integer>\n")
	b.WriteString("\t</dict>\n")
	b.WriteString("\t<key>HardResourceLimits</key>\n")
	b.WriteString("\t<dict>\n")
	b.WriteString("\t\t<key>NumberOfFiles</key>\n")
	b.WriteString("\t\t<integer>65536</integer>\n")
	b.WriteString("\t</dict>\n")

	escLog, err := xmlEscape(logPath)
	if err != nil {
		return nil, err
	}
	b.WriteString("\t<key>StandardOutPath</key>\n")
	b.WriteString("\t<string>" + escLog + "</string>\n")
	b.WriteString("\t<key>StandardErrorPath</key>\n")
	b.WriteString("\t<string>" + escLog + "</string>\n")

	b.WriteString("</dict>\n")
	b.WriteString("</plist>\n")
	return []byte(b.String()), nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		_ = tmp.Chown(0, 0)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	if _, err := exec.LookPath("xattr"); err == nil {
		_ = exec.Command("xattr", "-d", "com.apple.quarantine", dst).Run()
	}
	return nil
}

func writeFileAtomic(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		_ = tmp.Chown(0, 0)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func installHelperBinaries(srcEngine, srcSingBox, dstDir string) (string, string, error) {
	if strings.TrimSpace(srcEngine) == "" || strings.TrimSpace(srcSingBox) == "" {
		return "", "", errors.New("укажите пути к sorryrkn-engine и sing-box")
	}
	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return "", "", err
	}
	if os.Geteuid() == 0 {
		_ = os.Chmod(dstDir, 0755)
		_ = os.Chown(dstDir, 0, 0)
	}
	dstEngine := filepath.Join(dstDir, "sorryrkn-engine")
	dstSingBox := filepath.Join(dstDir, "sing-box")
	if err := copyFileAtomic(srcEngine, dstEngine, 0755); err != nil {
		return "", "", fmt.Errorf("копирование sorryrkn-engine: %w", err)
	}
	if err := copyFileAtomic(srcSingBox, dstSingBox, 0755); err != nil {
		return "", "", fmt.Errorf("копирование sing-box: %w", err)
	}
	return dstEngine, dstSingBox, nil
}

func runInstallHelper(args []string) error {
	fs := flag.NewFlagSet("install-helper", flag.ContinueOnError)
	srcEngine := fs.String("engine", "", "source sorryrkn-engine path")
	srcSingBox := fs.String("singbox", "", "source sing-box path")
	sockPath := fs.String("socket", "/var/run/sorryrkn-tunnel.sock", "unix socket path")
	tokenFile := fs.String("token-file", "/var/run/sorryrkn-tunnel.token", "auth token path")
	ownerUID := fs.Int("owner-uid", -1, "uid allowed to access socket")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("install-helper требует прав root")
	}

	if *srcEngine == "" {
		if exe, err := os.Executable(); err == nil {
			*srcEngine = exe
		}
	}
	if *srcSingBox == "" && *srcEngine != "" {
		*srcSingBox = filepath.Join(filepath.Dir(*srcEngine), "sing-box")
	}

	dstEngine, dstSingBox, err := installHelperBinaries(*srcEngine, *srcSingBox, helperDir)
	if err != nil {
		return err
	}

	plistBytes, err := renderLaunchDaemonPlist(dstEngine, dstSingBox, *sockPath, *tokenFile, *ownerUID, helperLogPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(helperPlistPath), 0755); err != nil {
		return err
	}
	if err := writeFileAtomic(helperPlistPath, plistBytes, 0644); err != nil {
		return fmt.Errorf("запись %s: %w", helperPlistPath, err)
	}
	if _, err := os.Stat("/usr/bin/plutil"); err == nil {
		if out, perr := exec.Command("/usr/bin/plutil", "-lint", helperPlistPath).CombinedOutput(); perr != nil {
			return fmt.Errorf("некорректный plist %s: %v (%s)", helperPlistPath, perr, strings.TrimSpace(string(out)))
		}
	}

	_ = exec.Command("/bin/launchctl", "bootout", "system/"+helperLabel).Run()
	_ = exec.Command("/usr/bin/pkill", "-f", "sorryrkn-engine tunnel-daemon").Run()
	_ = os.Remove(*sockPath)

	_ = exec.Command("/bin/launchctl", "enable", "system/"+helperLabel).Run()
	if out, err := exec.Command("/bin/launchctl", "bootstrap", "system", helperPlistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl bootstrap: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("/bin/launchctl", "kickstart", "-k", "system/"+helperLabel).Run()
	return nil
}

func runUninstallHelper(args []string) error {
	fs := flag.NewFlagSet("uninstall-helper", flag.ContinueOnError)
	sockPath := fs.String("socket", "/var/run/sorryrkn-tunnel.sock", "unix socket path")
	tokenFile := fs.String("token-file", "/var/run/sorryrkn-tunnel.token", "auth token path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("uninstall-helper требует прав root")
	}

	_ = exec.Command("/bin/launchctl", "bootout", "system/"+helperLabel).Run()
	_ = exec.Command("/usr/bin/pkill", "-f", "sorryrkn-engine tunnel-daemon").Run()
	_ = os.Remove(helperPlistPath)
	_ = os.Remove(*sockPath)
	_ = os.Remove(*tokenFile)
	_ = os.RemoveAll(helperDir)
	return nil
}
