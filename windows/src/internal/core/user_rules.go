package core

import (
	"errors"
	"fmt"
	"golang.org/x/net/idna"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

const MaxDomainText = 32768
const MaxDomains = 256
const MaxExcludedApps = 256

var domainLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var domainIDNA = idna.New(idna.MapForLookup(), idna.Transitional(true), idna.StrictDomainName(true), idna.ValidateLabels(true))

func ParseDomains(text string) ([]string, error) {
	if len([]rune(text)) > MaxDomainText {
		return nil, errors.New("список слишком длинный")
	}
	result := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		value := strings.TrimSpace(line)
		if value == "" {
			continue
		}
		value = strings.TrimPrefix(value, "*.")
		invalid := func() ([]string, error) { return nil, fmt.Errorf("неверный домен: %.80s", value) }
		if strings.IndexFunc(value, unicode.IsSpace) >= 0 || strings.Contains(value, "\\") {
			return invalid()
		}
		raw := value
		if !strings.Contains(raw, "://") {
			raw = "//" + raw
		}
		u, e := url.Parse(raw)
		if e != nil || u.User != nil || u.Hostname() == "" || u.Scheme != "" && !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
			return invalid()
		}
		if port := u.Port(); port != "" {
			number, e := strconv.Atoi(port)
			if e != nil || number < 1 || number > 65535 {
				return invalid()
			}
		}
		host, e := domainIDNA.ToASCII(strings.TrimSuffix(u.Hostname(), "."))
		host = strings.ToLower(host)
		if e != nil || net.ParseIP(host) != nil || len(host) > 253 || !strings.Contains(host, ".") {
			return invalid()
		}
		for _, label := range strings.Split(host, ".") {
			if !domainLabel.MatchString(label) {
				return invalid()
			}
		}
		if !seen[host] {
			result = append(result, host)
			seen[host] = true
		}
		if len(result) > MaxDomains {
			return nil, errors.New("не больше 256 доменов в каждом списке")
		}
	}
	if len(strings.Join(result, "\n")) > MaxDomainText {
		return nil, errors.New("список доменов после преобразования слишком длинный")
	}
	return result, nil
}

func NormalizeAppName(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	value = strings.Trim(value, "\"'")
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("пустое имя приложения")
	}
	if strings.HasSuffix(value, "\\") || strings.HasSuffix(value, "/") {
		return "", fmt.Errorf("неверное имя приложения: %.80s", raw)
	}
	if idx := strings.LastIndexAny(value, "\\/"); idx >= 0 {
		value = value[idx+1:]
	}
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || len([]rune(value)) > 128 {
		return "", fmt.Errorf("неверное имя приложения: %.80s", raw)
	}
	for _, r := range value {
		if unicode.IsControl(r) || strings.ContainsRune("<>:\"|?*\\/", r) {
			return "", fmt.Errorf("неверное имя приложения: %.80s", raw)
		}
	}
	if strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return "", fmt.Errorf("неверное имя приложения: %.80s", raw)
	}
	if !strings.HasSuffix(value, ".exe") {
		value += ".exe"
	}
	if len(value) <= len(".exe") {
		return "", fmt.Errorf("неверное имя приложения: %.80s", raw)
	}
	return value, nil
}

func NormalizeExcludedApps(apps []string) ([]string, error) {
	result := []string{}
	seen := map[string]bool{}
	for _, item := range apps {
		if strings.TrimSpace(item) == "" {
			continue
		}
		name, err := NormalizeAppName(item)
		if err != nil {
			return nil, err
		}
		if !seen[name] {
			seen[name] = true
			result = append(result, name)
		}
		if len(result) > MaxExcludedApps {
			return nil, errors.New("не больше 256 приложений в исключениях")
		}
	}
	sort.Strings(result)
	return result, nil
}

// NormalizeMacAppEntry normalizes a macOS .app bundle path, executable path, or binary name.
func NormalizeMacAppEntry(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	value = strings.Trim(value, "\"'")
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("пустое имя приложения")
	}
	for _, r := range value {
		if unicode.IsControl(r) || r == '\x00' {
			return "", fmt.Errorf("неверное имя приложения: %.80s", raw)
		}
	}
	if strings.Contains(value, "\\") {
		return "", fmt.Errorf("неверное имя приложения: %.80s", raw)
	}
	for len(value) > 1 && strings.HasSuffix(value, "/") {
		value = strings.TrimSuffix(value, "/")
	}
	if value == "" || value == "/" || value == "." || value == ".." || len([]rune(value)) > 512 {
		return "", fmt.Errorf("неверное имя приложения: %.80s", raw)
	}
	if strings.HasPrefix(value, "/") {
		cleaned := filepath.ToSlash(filepath.Clean(value))
		if cleaned == "/" || cleaned == "." || strings.Contains(cleaned, "/../") || strings.HasSuffix(cleaned, "/..") {
			return "", fmt.Errorf("неверный путь приложения: %.80s", raw)
		}
		return cleaned, nil
	}
	if strings.Contains(value, "/") {
		return "", fmt.Errorf("укажите полный путь от / или имя бинарника: %.80s", raw)
	}
	if strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return "", fmt.Errorf("неверное имя приложения: %.80s", raw)
	}
	return value, nil
}

// NormalizeMacAppList validates, deduplicates, and sorts macOS app bundle paths or binary names.
func NormalizeMacAppList(apps []string) ([]string, error) {
	result := []string{}
	seen := map[string]bool{}
	for _, item := range apps {
		if strings.TrimSpace(item) == "" {
			continue
		}
		entry, err := NormalizeMacAppEntry(item)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(entry)
		if !seen[key] {
			seen[key] = true
			result = append(result, entry)
		}
		if len(result) > MaxExcludedApps {
			return nil, errors.New("не больше 256 приложений в списке")
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return strings.ToLower(result[i]) < strings.ToLower(result[j])
	})
	return result, nil
}

type DomainRules struct {
	Geo          []string
	Direct       []string
	DPI          []string
	ExcludedApps []string
	Builtin      bool
	Secure       bool
	DNSProfile   string
	DNSDirectory string
	ServiceDNS   map[string]string
}

func MatchDomains(host string, domains []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}
func (r DomainRules) IsDirect(host string) bool { return MatchDomains(host, r.Direct) }
func (r DomainRules) IsGeo(host string) bool {
	return !r.IsDirect(host) && (MatchDomains(host, r.Geo) || r.Builtin && IsAI(host))
}
func (r DomainRules) IsDPI(host string) bool {
	return !r.IsDirect(host) && !r.IsGeo(host) && MatchDomains(host, r.DPI)
}
func (r DomainRules) ShouldResolveDNS(host string) bool {
	return !r.IsDirect(host) && (r.IsGeo(host) || r.IsDPI(host) || r.Secure && MatchDomains(host, ProtectedDNSHosts))
}
func (c Config) Rules() (DomainRules, error) {
	if err := ValidateServiceDNS(c.ServiceDNS); err != nil {
		return DomainRules{}, err
	}
	geo, e := ParseDomains(strings.Join(c.GeoDomains, "\n"))
	if e != nil {
		return DomainRules{}, e
	}
	direct, e := ParseDomains(strings.Join(c.DirectDomains, "\n"))
	if e != nil {
		return DomainRules{}, e
	}
	dpi, e := ParseDomains(strings.Join(c.DPIDomains, "\n"))
	if e != nil {
		return DomainRules{}, e
	}
	excludedApps, e := NormalizeExcludedApps(c.ExcludedApps)
	if e != nil {
		return DomainRules{}, e
	}
	return DomainRules{
		Geo:          geo,
		Direct:       direct,
		DPI:          dpi,
		ExcludedApps: excludedApps,
		Builtin:      c.Extras,
		Secure:       c.DPI || c.Telegram || c.Extras || c.InstagramEnabled() || len(dpi) > 0,
		DNSProfile:   c.DNSProfile,
		ServiceDNS:   c.ServiceDNS,
	}, nil
}
func WriteUserDPIList(data string, r DomainRules) (string, error) {
	seen := map[string]bool{}
	var hosts []string
	for _, host := range r.DPI {
		if !r.IsDirect(host) && !r.IsGeo(host) && !seen[host] {
			hosts = append(hosts, host)
			seen[host] = true
		}
	}
	path := filepath.Join(data, "user-dpi.txt")
	if len(hosts) == 0 {
		_ = os.Remove(path)
		return "", nil
	}
	if e := os.MkdirAll(data, 0700); e != nil {
		return "", e
	}
	if e := os.WriteFile(path, []byte(strings.Join(hosts, "\n")+"\n"), 0600); e != nil {
		return "", e
	}
	return path, nil
}
func WithUserDPI(args []string, list string) []string {
	if list == "" {
		return args
	}
	return WithInstagram(args, list)
}
func WriteBypassList(data string, r DomainRules) (string, error) {
	hosts := append(append([]string{}, r.Direct...), r.Geo...)
	if r.Builtin {
		hosts = append(hosts, AIHosts...)
	}
	seen := map[string]bool{}
	unique := []string{}
	for _, host := range hosts {
		if !seen[host] {
			unique = append(unique, host)
			seen[host] = true
		}
	}
	hosts = unique
	if len(hosts) == 0 {
		return "", nil
	}
	if e := os.MkdirAll(data, 0700); e != nil {
		return "", e
	}
	path := filepath.Join(data, "user-no-desync.txt")
	if e := os.WriteFile(path, []byte(strings.Join(hosts, "\n")+"\n"), 0600); e != nil {
		return "", e
	}
	return path, nil
}

func isGlobalZapretArg(arg string) bool {
	for _, prefix := range []string{"--wf-", "--ipcache-", "--blob=", "--lua-init=", "--lua-gc=", "--ctrack-"} {
		if strings.HasPrefix(arg, prefix) {
			return true
		}
	}
	return false
}

func isZapret2Args(args []string) bool {
	for _, arg := range args {
		if strings.HasPrefix(arg, "--wf-tcp-out=") || strings.HasPrefix(arg, "--wf-udp-out=") || strings.HasPrefix(arg, "--lua-init=") || strings.HasPrefix(arg, "--lua-desync=") {
			return true
		}
	}
	return false
}

// First matching winws/winws2 profile forwards unchanged; it outranks all desync rules.
func WithDirect(args []string, list string) []string {
	if list == "" {
		return args
	}
	global, profiles := []string{}, []string{}
	for _, arg := range args {
		if isGlobalZapretArg(arg) {
			global = append(global, arg)
		} else {
			profiles = append(profiles, arg)
		}
	}
	out := append(global, "--filter-tcp=1-65535", "--filter-udp=1-65535", "--hostlist="+list, "--new")
	return append(out, profiles...)
}
