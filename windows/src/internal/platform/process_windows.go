//go:build windows

package platform

import (
	"bytes"
	"encoding/base64"
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"sorryrkn/internal/core"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

type Runner struct{}
type child struct {
	job   windows.Handle
	cmd   *exec.Cmd
	alive atomic.Bool
	once  sync.Once
	done  chan struct{}
}

func (c *child) Alive() bool { return c.alive.Load() }
func (c *child) Stop() {
	c.once.Do(func() {
		windows.TerminateJobObject(c.job, 1)
		windows.CloseHandle(c.job)
		c.alive.Store(false)
		<-c.done
	})
}

var tcpTimestampsOnce sync.Once

func isZapretBinary(name string) bool {
	return strings.EqualFold(name, "winws.exe") || strings.EqualFold(name, "winws2.exe")
}

func ensureTCPTimestampsEnabled() {
	tcpTimestampsOnce.Do(func() {
		cmd := exec.Command("netsh", "interface", "tcp", "set", "global", "timestamps=enabled")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		_ = cmd.Run()
	})
}

// FindConflictingPacketInterceptors detects third-party WinDivert DPI tools
// (external winws.exe, winws2.exe, or goodbyedpi.exe) that corrupt 0-hop TUN packets when VPN is active.
func FindConflictingPacketInterceptors() string {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snapshot)
	selfPID := uint32(os.Getpid())
	entry := windows.ProcessEntry32{}
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if entry.ParentProcessID == selfPID || entry.ProcessID == selfPID {
			continue
		}
		name := strings.TrimSpace(windows.UTF16ToString(entry.ExeFile[:]))
		switch {
		case isZapretBinary(name):
			return "zapret (" + name + ")"
		case strings.EqualFold(name, "goodbyedpi.exe"):
			return "GoodbyeDPI (goodbyedpi.exe)"
		}
	}
	return ""
}
func (Runner) Start(program string, args []string, dir string, input []byte, log string) (core.Process, error) {
	if isZapretBinary(filepath.Base(program)) {
		snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if err == nil {
			defer windows.CloseHandle(snapshot)
			entry := windows.ProcessEntry32{}
			entry.Size = uint32(unsafe.Sizeof(entry))
			for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
				if isZapretBinary(windows.UTF16ToString(entry.ExeFile[:])) && entry.ParentProcessID != uint32(os.Getpid()) {
					return nil, errors.New("закройте другой zapret перед включением SorryRKN")
				}
			}
		}
		ensureTCPTimestampsEnabled()
	}
	job, e := windows.CreateJobObject(nil, nil)
	if e != nil {
		return nil, e
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, e = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); e != nil {
		windows.CloseHandle(job)
		return nil, e
	}
	f, e := core.OpenLog(log)
	if e != nil {
		windows.CloseHandle(job)
		return nil, e
	}
	cmd := exec.Command(program, args...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Stdout = f
	cmd.Stderr = f
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	if e = cmd.Start(); e != nil {
		f.Close()
		windows.CloseHandle(job)
		return nil, e
	}
	process, e := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if e == nil {
		e = windows.AssignProcessToJobObject(job, process)
		windows.CloseHandle(process)
	}
	if e != nil {
		cmd.Process.Kill()
		cmd.Wait()
		f.Close()
		windows.CloseHandle(job)
		return nil, e
	}
	c := &child{job: job, cmd: cmd, done: make(chan struct{})}
	c.alive.Store(true)
	go func() { defer close(c.done); cmd.Wait(); f.Close(); c.alive.Store(false) }()
	return c, nil
}
func protectBytes(data []byte) (string, error) {
	if len(data) == 0 {
		return "", nil
	}
	blob := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if e := windows.CryptProtectData(&blob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); e != nil {
		return "", e
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return base64.StdEncoding.EncodeToString(unsafe.Slice(out.Data, out.Size)), nil
}
func unprotectBytes(value string) ([]byte, error) {
	if value == "" {
		return nil, nil
	}
	data, e := base64.StdEncoding.DecodeString(value)
	if e != nil || len(data) == 0 {
		return nil, errors.New("invalid stored secret")
	}
	blob := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if e = windows.CryptUnprotectData(&blob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); e != nil {
		return nil, e
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	plain := make([]byte, out.Size)
	copy(plain, unsafe.Slice(out.Data, out.Size))
	return plain, nil
}
func ProtectText(plain string) (string, error) { return protectBytes([]byte(plain)) }
func UnprotectText(value string) (string, error) {
	b, err := unprotectBytes(value)
	if err != nil {
		return "", err
	}
	defer clear(b)
	return string(b), nil
}
func ProtectSecret(secret string) (string, error) {
	return protectBytes([]byte(secret))
}
func UnprotectSecret(value string) (string, error) {
	b, err := unprotectBytes(value)
	if err != nil {
		return "", err
	}
	defer clear(b)
	secret := string(b)
	if !core.ValidSecret(secret) {
		return "", errors.New("invalid proxy secret")
	}
	return secret, nil
}
