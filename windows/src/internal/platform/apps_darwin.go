//go:build darwin

package platform

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"sorryrkn/internal/core"
)

type MacAppInfo struct {
	Name           string `json:"name"`
	BundleID       string `json:"bundle_id,omitempty"`
	BundlePath     string `json:"bundle_path,omitempty"`
	ExecutablePath string `json:"executable_path,omitempty"`
	Entry          string `json:"entry"`
	Running        bool   `json:"running"`
	System         bool   `json:"system"`
}

var internalMacBinaries = map[string]bool{
	"sorryrkn":        true,
	"sorryrkn-engine": true,
	"sing-box":        true,
	"tunnel-daemon":   true,
	"user-server":     true,
}

type plistFields struct {
	DisplayName string
	Name        string
	BundleID    string
	Executable  string
}

func readInfoPlist(plistPath string) plistFields {
	raw, err := os.ReadFile(plistPath)
	if err != nil {
		return plistFields{}
	}
	// Fast path for XML Info.plist files; convert binary plists with plutil.
	if bytes.HasPrefix(raw, []byte("bplist")) {
		out, err := exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", plistPath).Output()
		if err != nil {
			return plistFields{}
		}
		var m map[string]any
		if json.Unmarshal(out, &m) != nil {
			return plistFields{}
		}
		str := func(k string) string {
			v, _ := m[k].(string)
			return strings.TrimSpace(v)
		}
		return plistFields{
			DisplayName: str("CFBundleDisplayName"),
			Name:        str("CFBundleName"),
			BundleID:    str("CFBundleIdentifier"),
			Executable:  str("CFBundleExecutable"),
		}
	}

	var f plistFields
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var currentKey string
	var expectVal bool
	var dictDepth int
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				dictDepth++
			case "key":
				if dictDepth == 1 {
					var k string
					if dec.DecodeElement(&k, &t) == nil {
						currentKey = k
						expectVal = true
					}
				}
			case "string":
				if dictDepth == 1 && expectVal {
					var v string
					if dec.DecodeElement(&v, &t) == nil {
						switch currentKey {
						case "CFBundleDisplayName":
							f.DisplayName = strings.TrimSpace(v)
						case "CFBundleName":
							f.Name = strings.TrimSpace(v)
						case "CFBundleIdentifier":
							f.BundleID = strings.TrimSpace(v)
						case "CFBundleExecutable":
							f.Executable = strings.TrimSpace(v)
						}
					}
					expectVal = false
				}
			default:
				if dictDepth == 1 && expectVal {
					expectVal = false
				}
			}
		case xml.EndElement:
			if t.Name.Local == "dict" {
				dictDepth--
			}
		}
	}
	return f
}

func appBundleRoot(execPath string) string {
	idx := strings.Index(execPath, ".app/Contents/")
	if idx < 0 {
		return ""
	}
	return execPath[:idx+len(".app")]
}

type runningProc struct {
	PID        int
	Comm       string
	BundleRoot string
	Base       string
}

func listRunningProcesses() ([]runningProc, error) {
	out, err := exec.Command("/bin/ps", "-axo", "pid=,comm=").Output()
	if err != nil {
		return nil, err
	}
	selfPID := os.Getpid()
	lines := strings.Split(string(out), "\n")
	procs := make([]runningProc, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sp := strings.IndexAny(line, " \t")
		if sp <= 0 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(line[:sp]))
		if err != nil || pid <= 0 || pid == selfPID {
			continue
		}
		comm := strings.TrimSpace(line[sp+1:])
		if comm == "" {
			continue
		}
		base := filepath.Base(comm)
		if internalMacBinaries[strings.ToLower(base)] {
			continue
		}
		root := appBundleRoot(comm)
		if strings.EqualFold(filepath.Base(root), "SorryRKN.app") {
			continue
		}
		procs = append(procs, runningProc{
			PID:        pid,
			Comm:       comm,
			BundleRoot: root,
			Base:       base,
		})
	}
	return procs, nil
}

func isSystemPath(p string) bool {
	return strings.HasPrefix(p, "/System/") ||
		strings.HasPrefix(p, "/usr/libexec/") ||
		strings.HasPrefix(p, "/usr/sbin/") ||
		strings.HasPrefix(p, "/sbin/")
}

func discoverBundleDirs() []string {
	dirs := []string{"/Applications", "/System/Applications"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, "Applications"))
	}
	return dirs
}

func scanAppDirectory(dir string, depth int, byEntry map[string]*MacAppInfo) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, de := range entries {
		name := de.Name()
		full := filepath.Join(dir, name)
		if strings.HasSuffix(strings.ToLower(name), ".app") {
			if strings.EqualFold(name, "SorryRKN.app") {
				continue
			}
			info := readInfoPlist(filepath.Join(full, "Contents", "Info.plist"))
			displayName := info.DisplayName
			if displayName == "" {
				displayName = info.Name
			}
			if displayName == "" {
				displayName = strings.TrimSuffix(name, filepath.Ext(name))
			}
			execPath := ""
			if info.Executable != "" {
				execPath = filepath.Join(full, "Contents", "MacOS", info.Executable)
			}
			key := strings.ToLower(full)
			byEntry[key] = &MacAppInfo{
				Name:           displayName,
				BundleID:       info.BundleID,
				BundlePath:     full,
				ExecutablePath: execPath,
				Entry:          full,
				System:         isSystemPath(full),
			}
			continue
		}
		if depth > 0 && de.IsDir() {
			scanAppDirectory(full, depth-1, byEntry)
		}
	}
}

// DiscoverMacApps returns installed .app bundles merged with currently running macOS processes.
func DiscoverMacApps() ([]MacAppInfo, error) {
	byEntry := map[string]*MacAppInfo{}
	for _, dir := range discoverBundleDirs() {
		scanAppDirectory(dir, 1, byEntry)
	}

	procs, _ := listRunningProcesses()
	runningBundles := map[string]bool{}
	for _, p := range procs {
		if p.BundleRoot != "" {
			key := strings.ToLower(p.BundleRoot)
			runningBundles[key] = true
			if app, ok := byEntry[key]; ok {
				app.Running = true
				continue
			}
			info := readInfoPlist(filepath.Join(p.BundleRoot, "Contents", "Info.plist"))
			display := info.DisplayName
			if display == "" {
				display = info.Name
			}
			if display == "" {
				display = strings.TrimSuffix(filepath.Base(p.BundleRoot), ".app")
			}
			byEntry[key] = &MacAppInfo{
				Name:           display,
				BundleID:       info.BundleID,
				BundlePath:     p.BundleRoot,
				ExecutablePath: p.Comm,
				Entry:          p.BundleRoot,
				Running:        true,
				System:         isSystemPath(p.BundleRoot),
			}
			continue
		}
		if !strings.HasPrefix(p.Comm, "/") {
			continue
		}
		key := strings.ToLower(p.Comm)
		if app, ok := byEntry[key]; ok {
			app.Running = true
			continue
		}
		byEntry[key] = &MacAppInfo{
			Name:           p.Base,
			ExecutablePath: p.Comm,
			Entry:          p.Comm,
			Running:        true,
			System:         isSystemPath(p.Comm),
		}
	}
	for k, app := range byEntry {
		if runningBundles[k] {
			app.Running = true
		}
	}

	out := make([]MacAppInfo, 0, len(byEntry))
	for _, item := range byEntry {
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Running != out[j].Running {
			return out[i].Running
		}
		if out[i].System != out[j].System {
			return !out[i].System
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

// MatchMacProcess reports whether comm (full process path) matches a normalized macOS app entry.
func MatchMacProcess(comm, entry string) bool {
	if comm == "" || entry == "" {
		return false
	}
	lowerComm := strings.ToLower(comm)
	lowerEntry := strings.ToLower(entry)
	if strings.HasSuffix(lowerEntry, ".app") {
		return lowerComm == lowerEntry || strings.HasPrefix(lowerComm, lowerEntry+"/")
	}
	if strings.HasPrefix(lowerEntry, "/") {
		return comm == entry || lowerComm == lowerEntry
	}
	return strings.EqualFold(filepath.Base(comm), entry)
}

// TerminateMatchingProcesses sends SIGTERM to running processes belonging to Kill Switch entries.
func TerminateMatchingProcesses(entries []string) int {
	norm, err := core.NormalizeMacAppList(entries)
	if err != nil || len(norm) == 0 {
		return 0
	}
	procs, err := listRunningProcesses()
	if err != nil {
		return 0
	}
	killed := 0
	for _, p := range procs {
		for _, entry := range norm {
			if MatchMacProcess(p.Comm, entry) {
				if syscall.Kill(p.PID, syscall.SIGTERM) == nil {
					killed++
				}
				break
			}
		}
	}
	return killed
}
