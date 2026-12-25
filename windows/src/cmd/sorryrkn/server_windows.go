//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sorryrkn/internal/core"
	"sorryrkn/internal/platform"
	"sorryrkn/internal/selfhost"
	"sorryrkn/internal/tunnel"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"
)

type protocolSpec struct {
	Key        string
	Title      string
	Summary    string
	ComboLabel string
	InstallAct selfhost.Action
	ExportAct  selfhost.Action
	StopAct    selfhost.Action
	PurgeAct   selfhost.Action
}

var vpnProtocolsList = []protocolSpec{
	{
		Key:        "mirage",
		Title:      "SRKN-Mirage v1 («Мираж»)",
		Summary:    "TCP 2096 · Анти-DPI, uTLS Chrome + обфускация",
		ComboLabel: "SRKN-Mirage v1 («Мираж» · TCP 2096 · Анти-DPI, uTLS Chrome + обфускация)",
		InstallAct: selfhost.InstallMirage,
		ExportAct:  selfhost.ExportMirage,
		StopAct:    selfhost.StopMirage,
		PurgeAct:   selfhost.PurgeMirage,
	},
	{
		Key:        "reality",
		Title:      "VLESS + REALITY Vision",
		Summary:    "TCP 8443 · Vision, маскировка под TLS 1.3",
		ComboLabel: "VLESS + REALITY (TCP 8443 · Vision, маскировка под TLS 1.3)",
		InstallAct: selfhost.InstallTCP,
		ExportAct:  selfhost.ExportTCP,
		StopAct:    selfhost.StopTCP,
		PurgeAct:   selfhost.PurgeTCP,
	},
	{
		Key:        "https",
		Title:      "HTTPS / NaïveProxy",
		Summary:    "TCP 443 · трафик Chrome HTTP/2 + UDP-реле",
		ComboLabel: "HTTPS / NaïveProxy (TCP 443 · трафик Chrome HTTP/2 + UDP)",
		InstallAct: selfhost.InstallHTTPS,
		ExportAct:  selfhost.ExportHTTPS,
		StopAct:    selfhost.StopHTTPS,
		PurgeAct:   selfhost.PurgeHTTPS,
	},
	{
		Key:        "hy2",
		Title:      "Hysteria2 + Salamander",
		Summary:    "UDP 8443 · скоростной QUIC с обфускацией",
		ComboLabel: "Hysteria2 + Salamander (UDP 8443 · быстрый QUIC с обфускацией)",
		InstallAct: selfhost.InstallHy2,
		ExportAct:  selfhost.ExportHy2,
		StopAct:    selfhost.StopHy2,
		PurgeAct:   selfhost.PurgeHy2,
	},
	{
		Key:        "grpc",
		Title:      "VLESS + REALITY gRPC",
		Summary:    "TCP 2053 · мультиплексированный HTTP/2",
		ComboLabel: "VLESS + REALITY gRPC (TCP 2053 · мультиплексированный HTTP/2)",
		InstallAct: selfhost.InstallGRPC,
		ExportAct:  selfhost.ExportGRPC,
		StopAct:    selfhost.StopGRPC,
		PurgeAct:   selfhost.PurgeGRPC,
	},
	{
		Key:        "ss2022",
		Title:      "Shadowsocks 2022",
		Summary:    "TCP+UDP 2083 · AEAD 2022-blake3-aes-256-gcm",
		ComboLabel: "Shadowsocks 2022 (TCP+UDP 2083 · AEAD 2022-blake3-aes-256-gcm)",
		InstallAct: selfhost.InstallSS2022,
		ExportAct:  selfhost.ExportSS2022,
		StopAct:    selfhost.StopSS2022,
		PurgeAct:   selfhost.PurgeSS2022,
	},
}

type savedServer struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Host           string            `json:"host"`
	Port           int               `json:"port"`
	User           string            `json:"user"`
	KeyPath        string            `json:"key_path,omitempty"`
	EncPassword    string            `json:"enc_password,omitempty"`
	Fleet          map[string]string `json:"fleet,omitempty"`
	Nodes          map[string]string `json:"nodes,omitempty"`
	PublicSOCKS    string            `json:"public_socks,omitempty"`
	PublicTelegram string            `json:"public_telegram,omitempty"`
	ViaSSH         bool              `json:"via_ssh,omitempty"`
}

// Older releases wrote raw links. New device profiles are bound to the
// current Windows user, just like the library and remembered SSH password.
func (s savedServer) nodeLink(key string) (string, error) {
	value := s.Nodes[key]
	if enc, ok := strings.CutPrefix(value, "dpapi:"); ok {
		link, err := platform.UnprotectText(enc)
		if err != nil {
			return "", errors.New("не удалось открыть сохранённый профиль VPN")
		}
		return link, nil
	}
	return value, nil
}

type serverPrefs struct {
	SchemaVersion int               `json:"schema_version,omitempty"`
	ActiveID      string            `json:"active_id,omitempty"`
	Servers       []savedServer     `json:"servers,omitempty"`
	ClientID      string            `json:"client_id,omitempty"`
	Pins          map[string]string `json:"pins,omitempty"`
	// Legacy v1 fields retained solely for seamless upgrade migration.
	Host, User, KeyPath string
	Port                int
}

var sshPrefs serverPrefs
var prefsError error
var editingNewServer bool
var serverEditorOpen bool
var rememberPassChecked bool
var viaSSHChecked bool
var serverLogMessage string

// Preserve sshPass == 1213 for native validation scripts.
const (
	sshHost = 1210 + iota
	sshPort
	sshUser
	sshPass
	sshKey
	sshActions
	sshRun
	sshOutput
	sshForget
)

const (
	sshServerList    = 1220
	sshNewServer     = 1221
	sshSaveServer    = 1222
	sshDelServer     = 1223
	sshName          = 1224
	sshRememberPass  = 1225
	sshViaVPN        = 1226
	sshFleetCheck    = 1227
	sshPurgeAll      = 1228
	sshEditServer    = 1229
	sshCancelEdit    = 1230
	sshSocksSSH      = 1233
	sshSocksPub      = 1234
	sshSocksCopy     = 1235
	sshSocksTelegram = 1236
	sshSocksPurge    = 1237
)

const (
	sshProtoInstallBase = 1240 // 1240..1245
	sshProtoUseBase     = 1250 // 1250..1255
	sshProtoCopyBase    = 1260 // 1260..1265
	sshProtoStopBase    = 1270 // 1270..1275
	sshProtoPurgeBase   = 1280 // 1280..1285
)

// Dark macOS-inspired tint tokens (Win32 COLORREF: 0x00BBGGRR)
const (
	GREEN_TINT = 0x263218
	AMBER_TINT = 0x162933
	RED_TINT   = 0x231d36
	MUTED_TINT = 0x242020
	BTN_TEXT_DARK = 0x0c140e
)

type measureitem struct {
	Type, ID, ItemID, ItemWidth, ItemHeight uint32
	Data                                    uintptr
}

var forwardMu sync.Mutex
var activeForward *selfhost.SOCKSForward
var forwardHost string
var forwardTelegramURL string
var forwardLifetime, endForwardLifetime = context.WithCancel(context.Background())

func replaceForward(address string, f *selfhost.SOCKSForward) {
	forwardMu.Lock()
	defer forwardMu.Unlock()
	if f == nil && address != "" && address != forwardHost {
		return
	}
	if activeForward != nil {
		activeForward.Close()
	}
	activeForward, forwardHost = f, address
	forwardTelegramURL = ""
	if f != nil {
		if u, err := url.Parse(f.URL); err == nil && u.User != nil {
			pw, _ := u.User.Password()
			forwardTelegramURL = "tg://socks?" + (url.Values{
				"server": {u.Hostname()},
				"port":   {u.Port()},
				"user":   {u.User.Username()},
				"pass":   {pw},
			}).Encode()
		}
	}
}

func currentForwardLabel() string {
	forwardMu.Lock()
	defer forwardMu.Unlock()
	if activeForward == nil {
		return ""
	}
	return "SOCKS5 (SSH) через " + forwardHost + " -> " + activeForward.URL
}

func currentForwardURLs() (socksURL, tgURL string) {
	forwardMu.Lock()
	defer forwardMu.Unlock()
	if activeForward == nil {
		return "", ""
	}
	return activeForward.URL, forwardTelegramURL
}

func serverPrefsPath() string { return filepath.Join(data, "ssh-servers.json") }

func readServerPrefs() {
	sshPrefs = serverPrefs{SchemaVersion: 2, User: "root", Port: 22, Pins: map[string]string{}}
	b, e := os.ReadFile(serverPrefsPath())
	if errors.Is(e, os.ErrNotExist) {
		e = nil
	} else if e == nil {
		e = json.Unmarshal(b, &sshPrefs)
	}
	prefsError = e
	if sshPrefs.Pins == nil {
		sshPrefs.Pins = map[string]string{}
	}
	if len(sshPrefs.Servers) == 0 && strings.TrimSpace(sshPrefs.Host) != "" {
		port := sshPrefs.Port
		if port < 1 || port > 65535 {
			port = 22
		}
		user := strings.TrimSpace(sshPrefs.User)
		if user == "" {
			user = "root"
		}
		id, _ := selfhost.NewClientID()
		if id == "" {
			id = fmt.Sprintf("%x", time.Now().UnixNano())
		}
		sshPrefs.Servers = []savedServer{{
			ID:      id,
			Name:    strings.TrimSpace(sshPrefs.Host),
			Host:    strings.TrimSpace(sshPrefs.Host),
			Port:    port,
			User:    user,
			KeyPath: strings.TrimSpace(sshPrefs.KeyPath),
			Fleet:   map[string]string{},
			Nodes:   map[string]string{},
		}}
		sshPrefs.ActiveID = id
		sshPrefs.SchemaVersion = 2
	}
	for i := range sshPrefs.Servers {
		if sshPrefs.Servers[i].Port < 1 || sshPrefs.Servers[i].Port > 65535 {
			sshPrefs.Servers[i].Port = 22
		}
		if sshPrefs.Servers[i].User == "" {
			sshPrefs.Servers[i].User = "root"
		}
		if sshPrefs.Servers[i].Name == "" {
			sshPrefs.Servers[i].Name = sshPrefs.Servers[i].Host
		}
		if sshPrefs.Servers[i].Fleet == nil {
			sshPrefs.Servers[i].Fleet = map[string]string{}
		}
		if sshPrefs.Servers[i].Nodes == nil {
			sshPrefs.Servers[i].Nodes = map[string]string{}
		}
	}
	if sshPrefs.ActiveID == "" && len(sshPrefs.Servers) > 0 {
		sshPrefs.ActiveID = sshPrefs.Servers[0].ID
	}
}

func activeServerIndex() int {
	for i, s := range sshPrefs.Servers {
		if s.ID == sshPrefs.ActiveID {
			return i
		}
	}
	if len(sshPrefs.Servers) > 0 {
		return 0
	}
	return -1
}

func smallBtn(id int, label string, x, y, w, h int) {
	field("BUTTON", label, id, x, y, w, h, 0x00010000|BS_OWNERDRAW)
}
func comboAdd(h uintptr, s string) {
	call(user, "SendMessageW", h, 0x0143, 0, uintptr(unsafe.Pointer(u(s))))
}
func comboSelect(h uintptr, n int) { call(user, "SendMessageW", h, 0x014e, uintptr(n), 0) }
func comboIndex(h uintptr) int     { return int(call(user, "SendMessageW", h, 0x0147, 0, 0)) }
func confirm(title, question string) bool {
	return call(user, "MessageBoxW", vpnWindow, uintptr(unsafe.Pointer(u(question))), uintptr(unsafe.Pointer(u(title))), 0x124) == 6
}
func showField(id int, visible bool) {
	h := fields[id]
	if h == 0 {
		return
	}
	var cmd uintptr
	if visible {
		cmd = SW_SHOW
	}
	call(user, "ShowWindow", h, cmd)
}
func enableField(id int, enabled bool) {
	h := fields[id]
	if h == 0 {
		return
	}
	call(user, "EnableWindow", h, boolInt(enabled))
}

func createServerPage() {
	readServerPrefs()
	editingNewServer = len(sshPrefs.Servers) == 0
	serverEditorOpen = len(sshPrefs.Servers) == 0
	serverLogMessage = "Готов к работе · выберите протокол (рекомендуем SRKN-Mirage v1) или проверьте статусы"

	// Top header close button
	smallBtn(2, "Закрыть", 838, 15, 102, 32)

	// Left Sidebar: Server Fleet List (x=16..270, y=58..624)
	smallBtn(sshNewServer, "+ Добавить", 162, 68, 96, 28)
	// Custom owner-drawn listbox (item height 52dp via WM_MEASUREITEM)
	field("LISTBOX", "", sshServerList, 26, 108, 234, 434, 0x00210151)
	smallBtn(sshViaVPN, "VPN через SSH", 26, 554, 234, 30)

	// Right Pane — Overview Mode Controls
	// Card 1: Server header actions (y=116)
	smallBtn(sshEditServer, "Редактировать", 300, 116, 120, 28)
	smallBtn(sshFleetCheck, "Проверить статусы", 428, 116, 144, 28)
	smallBtn(sshDelServer, "Удалить", 580, 116, 86, 28)
	smallBtn(sshPurgeAll, "Очистить VPS", 800, 116, 124, 28)

	// Card 2: 6 Protocol Rows (y=204 + i*44)
	for i := range vpnProtocolsList {
		rowY := 204 + i*44
		smallBtn(sshProtoInstallBase+i, "Развернуть", 630, rowY+6, 94, 26)
		smallBtn(sshProtoUseBase+i, "Выбрать", 730, rowY+6, 72, 26)
		smallBtn(sshProtoCopyBase+i, "Коп.", 808, rowY+6, 44, 26)
		smallBtn(sshProtoStopBase+i, "Стоп", 858, rowY+6, 36, 26)
		smallBtn(sshProtoPurgeBase+i, "✕", 898, rowY+6, 26, 26)
	}

	// Card 3: SOCKS5 Proxy controls (y=524)
	smallBtn(sshSocksSSH, "Через SSH (127.0.0.1)", 300, 522, 158, 28)
	smallBtn(sshSocksPub, "Публичный (:10808)", 466, 522, 142, 28)
	smallBtn(sshSocksCopy, "Копировать", 616, 522, 92, 28)
	smallBtn(sshSocksTelegram, "Telegram ↗", 716, 522, 98, 28)
	smallBtn(sshSocksPurge, "Удалить", 822, 522, 102, 28)

	// Right Pane — Editor Mode Controls (always created as child windows so GetDlgItem(1213) succeeds)
	input(sshName, "", 308, 140, 598, 0)
	input(sshHost, "", 308, 204, 468, 0)
	input(sshPort, "22", 790, 204, 116, 0)
	input(sshUser, "root", 308, 268, 240, 0)
	input(sshPass, "", 562, 268, 344, 0x20)
	smallBtn(sshRememberPass, "Запомнить пароль на этом ПК (DPAPI)", 308, 312, 326, 30)
	input(sshKey, "", 308, 378, 598, 0)
	smallBtn(sshForget, "Сбросить отпечаток SSH", 308, 434, 210, 32)
	smallBtn(sshCancelEdit, "Отмена", 666, 434, 106, 32)
	smallBtn(sshSaveServer, "Сохранить", 782, 434, 124, 32)

	// Bottom Activity / Output Strip (always visible, no harsh white scrollbar)
	field("EDIT", serverLogMessage, sshOutput, 296, 580, 632, 38, 0x00010844)

	rebuildServerList()
	syncServerForm()

	if details := currentForwardLabel(); details != "" {
		setServerLog(details)
	}
	if prefsError != nil {
		setServerLog("Не удалось прочитать список серверов: " + prefsError.Error())
	}
}

func setServerLog(msg string) {
	serverLogMessage = strings.TrimSpace(msg)
	if h := fields[sshOutput]; h != 0 {
		setLabel(h, serverLogMessage)
	}
}

func handleServerMeasureItem(l uintptr) {
	var mi measureitem
	call(kernel, "RtlMoveMemory", uintptr(unsafe.Pointer(&mi)), l, unsafe.Sizeof(mi))
	if mi.ID == sshServerList {
		mi.ItemHeight = uint32(dp(54))
		call(kernel, "RtlMoveMemory", l, uintptr(unsafe.Pointer(&mi)), unsafe.Sizeof(mi))
	}
}

func drawPill(dc uintptr, x, y, w, h int, label string, fg, bg, stroke int) {
	r := logicalRect(x, y, w, h)
	rounded(dc, r, bg, stroke, h/2)
	ellipse(dc, logicalRect(x+8, y+(h-6)/2, 6, 6), fg, fg)
	text(dc, label, x+18, y+2, w-22, h-4, 11, fg, 600, false)
}

func paintServerPage(dc uintptr) {
	// Header
	text(dc, "Мои VPS-серверы", 20, 12, 340, 28, 20, WHITE, 600, false)
	text(dc, "Управление протоколами, профилями и SOCKS5 по SSH", 20, 38, 520, 16, 11, GRAY, 400, false)

	// Left Sidebar Card
	rounded(dc, logicalRect(16, 58, 254, 566), PANEL, BORDER, 14)
	text(dc, "Серверы", 28, 71, 126, 22, 14, WHITE, 600, false)
	text(dc, "Для Миража и HTTPS-реле", 28, 590, 230, 18, 10, DIM, 400, false)

	// Bottom Activity Log Card
	rounded(dc, logicalRect(284, 572, 656, 52), PANEL, BORDER, 12)

	if serverEditorOpen {
		// Right Editor Card
		rounded(dc, logicalRect(284, 58, 656, 504), PANEL, BORDER, 14)
		title := "Добавить новый VPS-сервер"
		sub := "Debian / Ubuntu с systemd · вход по паролю SSH или приватному ключу"
		if !editingNewServer {
			if idx := activeServerIndex(); idx >= 0 {
				s := sshPrefs.Servers[idx]
				title = "Настройки сервера · " + s.Name
				sub = fmt.Sprintf("%s@%s:%d", s.User, s.Host, s.Port)
			}
		}
		text(dc, title, 308, 70, 600, 26, 17, WHITE, 600, false)
		text(dc, sub, 308, 95, 600, 16, 11, GRAY, 400, false)
		line(dc, 308, 114, 906, 114, BORDER)

		text(dc, "Название сервера (например, Сербия)", 308, 121, 420, 16, 11, GRAY, 500, false)
		text(dc, "IP-адрес или домен VPS", 308, 185, 440, 16, 11, GRAY, 500, false)
		text(dc, "Порт SSH", 790, 185, 116, 16, 11, GRAY, 500, false)
		text(dc, "Пользователь SSH", 308, 249, 240, 16, 11, GRAY, 500, false)
		text(dc, "Пароль SSH", 562, 249, 344, 16, 11, GRAY, 500, false)
		text(dc, "Путь к приватному SSH-ключу (необязательно)", 308, 359, 560, 16, 11, GRAY, 500, false)

		hint := "Отпечаток SSH проверяется при первом подключении и защищает от подмены сервера"
		if !editingNewServer {
			if idx := activeServerIndex(); idx >= 0 {
				s := sshPrefs.Servers[idx]
				addr := net.JoinHostPort(strings.ToLower(s.Host), strconv.Itoa(s.Port))
				if fp := sshPrefs.Pins[addr]; fp != "" {
					hint = "Подтверждённый ключ SSH: " + fp
				}
			}
		}
		text(dc, hint, 308, 480, 598, 20, 11, DIM, 400, false)
		return
	}

	// Overview Mode: 3 Clean Stacked Cards
	idx := activeServerIndex()
	if idx < 0 {
		rounded(dc, logicalRect(284, 58, 656, 504), PANEL, BORDER, 14)
		text(dc, "Серверы не добавлены", 308, 84, 580, 26, 17, WHITE, 600, false)
		text(dc, "Нажмите «+ Добавить» слева, чтобы подключить свой VPS по SSH", 308, 116, 580, 20, 12, GRAY, 400, false)
		return
	}
	s := sshPrefs.Servers[idx]

	// Card 1: Server Header Card
	rounded(dc, logicalRect(284, 58, 656, 98), PANEL, BORDER, 14)
	text(dc, s.Name, 300, 68, 420, 24, 17, WHITE, 600, false)
	text(dc, fmt.Sprintf("%s@%s:%d", s.User, s.Host, s.Port), 300, 93, 420, 18, 11, GRAY, 400, false)

	addr := net.JoinHostPort(strings.ToLower(s.Host), strconv.Itoa(s.Port))
	if sshPrefs.Pins[addr] != "" {
		drawPill(dc, 756, 70, 168, 24, "Ключ SSH подтверждён", GREEN, GREEN_TINT, GREEN)
	} else {
		drawPill(dc, 774, 70, 150, 24, "Новый ключ SSH", AMBER, AMBER_TINT, AMBER)
	}

	// Card 2: VPN Protocols Card (6 structured rows)
	rounded(dc, logicalRect(284, 166, 656, 308), PANEL, BORDER, 14)
	text(dc, "VPN-протоколы на этом сервере", 300, 176, 290, 20, 14, WHITE, 600, false)
	text(dc, "Развёртывание по SSH и экспорт в активный узел", 590, 178, 334, 18, 11, GRAY, 400, false)

	activeProf, hasActiveProf := selectedNode()
	for i, spec := range vpnProtocolsList {
		rowY := 204 + i*44
		st := s.Fleet[spec.Key]
		hasNode := s.Nodes[spec.Key] != ""
		isSelectedNode := false
		if hasActiveProf && vpnLibrary.SelectedSource >= 0 && vpnLibrary.SelectedSource < len(vpnLibrary.Sources) {
			if vpnLibrary.Sources[vpnLibrary.SelectedSource].ManagedID == "vps/"+s.ID+"/"+spec.Key && activeProf.Link != "" {
				isSelectedNode = true
			}
		}

		rowBg := PANEL_ELEV
		rowStroke := BORDER
		if isSelectedNode {
			rowBg = GREEN_TINT
			rowStroke = GREEN
		}
		rounded(dc, logicalRect(298, rowY, 632, 38), rowBg, rowStroke, 8)
		text(dc, spec.Title, 308, rowY+4, 212, 18, 12, WHITE, 600, false)
		text(dc, spec.Summary, 308, rowY+21, 212, 15, 10, GRAY, 400, false)

		pillLabel, pillFG, pillBG := "Не уст.", GRAY, MUTED_TINT
		switch {
		case st == "running":
			pillLabel, pillFG, pillBG = "Работает", GREEN, GREEN_TINT
		case st == "stopped":
			pillLabel, pillFG, pillBG = "Остановлен", AMBER, AMBER_TINT
		case hasNode:
			pillLabel, pillFG, pillBG = "Сохранён", GREEN, GREEN_TINT
		}
		drawPill(dc, 524, rowY+8, 98, 22, pillLabel, pillFG, pillBG, pillFG)
	}

	// Card 3: SOCKS5 Proxy Card
	rounded(dc, logicalRect(284, 484, 656, 78), PANEL, BORDER, 14)
	text(dc, "SOCKS5-прокси", 300, 494, 150, 20, 14, WHITE, 600, false)
	socksSummary := "Приватный через SSH или публичный на TCP 10808"
	sshURL, _ := currentForwardURLs()
	if sshURL != "" {
		socksSummary = "Активен SSH-туннель: " + sshURL
	} else if s.PublicSOCKS != "" {
		socksSummary = "Публичный SOCKS5: " + s.PublicSOCKS
	}
	text(dc, socksSummary, 444, 496, 480, 18, 11, GRAY, 400, false)
}

func drawVPNDialogItem(d *drawitem) {
	dc := d.Hdc
	if dc == 0 {
		return
	}
	// Custom Owner-Draw Server ListBox
	if d.ID == sshServerList {
		drawServerListItem(d)
		return
	}
	width := int(float64(d.Rect.Right-d.Rect.Left) / scale)
	height := int(float64(d.Rect.Bottom-d.Rect.Top) / scale)
	disabled := d.State&4 != 0
	pressed := d.State&1 != 0

	// Toggle-style buttons
	if int(d.ID) == sshViaVPN || int(d.ID) == sshRememberPass {
		checked := viaSSHChecked
		if int(d.ID) == sshRememberPass {
			checked = rememberPassChecked
		}
		fill(dc, d.Rect, PANEL)
		bg, stroke, fg := PANEL_ELEV, BORDER_STRONG, GRAY
		if checked {
			bg, stroke, fg = GREEN_TINT, GREEN, WHITE
		}
		if disabled {
			fg = DIM
			stroke = BORDER
		}
		rounded(dc, logicalRect(0, 0, width, height), bg, stroke, 8)
		dotX := 10
		dotColor := DIM
		if checked {
			dotColor = GREEN
		}
		ellipse(dc, logicalRect(dotX, (height-10)/2, 10, 10), dotColor, dotColor)
		lbl := editText(d.Hwnd)
		text(dc, lbl, 26, (height-16)/2, width-34, 18, 12, fg, 500, false)
		return
	}

	// Regular dark-themed rounded buttons across both Server & Subscriptions windows
	parentBg := PANEL
	if int(d.ID) == 2 {
		parentBg = BG
	} else if int(d.ID) >= sshProtoInstallBase && int(d.ID) < sshProtoPurgeBase+len(vpnProtocolsList) {
		parentBg = PANEL_ELEV
		rowIdx := (int(d.ID) - sshProtoInstallBase) % 10
		if rowIdx >= 0 && rowIdx < len(vpnProtocolsList) {
			if idx := activeServerIndex(); idx >= 0 {
				if vpnLibrary.SelectedSource >= 0 && vpnLibrary.SelectedSource < len(vpnLibrary.Sources) &&
					vpnLibrary.Sources[vpnLibrary.SelectedSource].ManagedID == "vps/"+sshPrefs.Servers[idx].ID+"/"+vpnProtocolsList[rowIdx].Key {
					parentBg = GREEN_TINT
				}
			}
		}
	} else if vpnPage == vpnSourcesID {
		parentBg = BG
	}
	fill(dc, d.Rect, parentBg)

	bg := PANEL_ELEV
	stroke := BORDER_STRONG
	fg := WHITE
	weight := 600

	switch {
	case int(d.ID) == sshNewServer || int(d.ID) == sshSaveServer || int(d.ID) == subUse || int(d.ID) == subImport:
		bg = GREEN
		stroke = GREEN
		fg = BTN_TEXT_DARK
	case int(d.ID) == sshPurgeAll || int(d.ID) == sshSocksPurge || int(d.ID) == subDelete ||
		(int(d.ID) >= sshProtoPurgeBase && int(d.ID) < sshProtoPurgeBase+len(vpnProtocolsList)):
		bg = RED_TINT
		stroke = RED
		fg = RED
	case int(d.ID) >= sshProtoInstallBase && int(d.ID) < sshProtoInstallBase+len(vpnProtocolsList):
		rowIdx := int(d.ID) - sshProtoInstallBase
		if rowIdx == 0 { // Emphasize primary SRKN-Mirage v1 deploy
			bg = GREEN
			stroke = GREEN
			fg = BTN_TEXT_DARK
		}
	case int(d.ID) >= sshProtoUseBase && int(d.ID) < sshProtoUseBase+len(vpnProtocolsList):
		bg = GREEN_TINT
		stroke = GREEN
		fg = GREEN
	}

	if disabled {
		bg = PANEL
		stroke = BORDER
		fg = DIM
		weight = 400
	} else if pressed {
		stroke = WHITE
	}

	rounded(dc, logicalRect(0, 0, width, height), bg, stroke, 8)
	lbl := editText(d.Hwnd)
	fontSize := 12
	if height <= 28 {
		fontSize = 11
	}
	text(dc, lbl, 4, (height-fontSize-4)/2, width-8, fontSize+6, fontSize, fg, weight, true)
}

func drawServerListItem(d *drawitem) {
	dc := d.Hdc
	idx := int(int32(d.ItemID))
	fill(dc, d.Rect, PANEL)
	if idx < 0 || idx >= len(sshPrefs.Servers) {
		return
	}
	s := sshPrefs.Servers[idx]
	selected := (d.State&1 != 0) && !editingNewServer

	left := int(float64(d.Rect.Left) / scale)
	top := int(float64(d.Rect.Top) / scale)
	width := int(float64(d.Rect.Right-d.Rect.Left) / scale)
	height := int(float64(d.Rect.Bottom-d.Rect.Top) / scale)

	bg, stroke := PANEL_ELEV, BORDER
	if selected {
		bg, stroke = GREEN_TINT, GREEN
	}
	rounded(dc, logicalRect(left+1, top+2, width-2, height-6), bg, stroke, 9)

	nameColor := WHITE
	text(dc, s.Name, left+12, top+7, width-38, 18, 13, nameColor, 600, false)
	text(dc, fmt.Sprintf("%s@%s:%d", s.User, s.Host, s.Port), left+12, top+26, width-24, 16, 10, GRAY, 400, false)

	if selected {
		ellipse(dc, logicalRect(left+width-20, top+12, 8, 8), GREEN, GREEN)
	}
}

func rebuildServerList() {
	h := fields[sshServerList]
	if h == 0 {
		return
	}
	call(user, "SendMessageW", h, 0x0184, 0, 0) // LB_RESETCONTENT
	activeIdx := activeServerIndex()
	for i, s := range sshPrefs.Servers {
		title := s.Name
		if title == "" {
			title = s.Host
		}
		line := fmt.Sprintf("%s (%s:%d)", title, s.Host, s.Port)
		call(user, "SendMessageW", h, 0x0180, 0, uintptr(unsafe.Pointer(u(line))))
		if i == activeIdx && !editingNewServer {
			call(user, "SendMessageW", h, 0x0186, uintptr(i), 0) // LB_SETCURSEL
		}
	}
}

func syncServerForm() {
	idx := activeServerIndex()
	if idx < 0 {
		editingNewServer = true
		serverEditorOpen = true
	}

	overviewVisible := !serverEditorOpen && idx >= 0
	editorVisible := serverEditorOpen

	// Toggle Overview controls
	for _, id := range []int{sshEditServer, sshFleetCheck, sshDelServer, sshPurgeAll, sshSocksSSH, sshSocksPub, sshSocksCopy, sshSocksTelegram, sshSocksPurge} {
		showField(id, overviewVisible)
	}
	for i := range vpnProtocolsList {
		showField(sshProtoInstallBase+i, overviewVisible)
		showField(sshProtoUseBase+i, overviewVisible)
		showField(sshProtoCopyBase+i, overviewVisible)
		showField(sshProtoStopBase+i, overviewVisible)
		showField(sshProtoPurgeBase+i, overviewVisible)
	}

	// Toggle Editor controls
	for _, id := range []int{sshName, sshHost, sshPort, sshUser, sshPass, sshRememberPass, sshKey, sshForget, sshSaveServer} {
		showField(id, editorVisible)
	}
	showField(sshCancelEdit, editorVisible && len(sshPrefs.Servers) > 0)

	// Populate editor fields from selected server (or defaults for new)
	if editingNewServer || idx < 0 {
		setLabel(fields[sshName], "")
		setLabel(fields[sshHost], "")
		setLabel(fields[sshPort], "22")
		setLabel(fields[sshUser], "root")
		setLabel(fields[sshPass], "")
		setLabel(fields[sshKey], "")
		rememberPassChecked = true
		viaSSHChecked = false
		enableField(sshForget, false)
	} else {
		s := sshPrefs.Servers[idx]
		viaSSHChecked = s.ViaSSH
		setLabel(fields[sshName], s.Name)
		setLabel(fields[sshHost], s.Host)
		setLabel(fields[sshPort], strconv.Itoa(s.Port))
		setLabel(fields[sshUser], s.User)
		setLabel(fields[sshKey], s.KeyPath)
		if s.EncPassword != "" {
			if plain, err := platform.UnprotectText(s.EncPassword); err == nil {
				setLabel(fields[sshPass], plain)
				rememberPassChecked = true
			} else {
				setLabel(fields[sshPass], "")
				rememberPassChecked = false
			}
		} else {
			setLabel(fields[sshPass], "")
			rememberPassChecked = false
		}
		addr := net.JoinHostPort(strings.ToLower(s.Host), strconv.Itoa(s.Port))
		enableField(sshForget, sshPrefs.Pins[addr] != "")

		// Enable/disable per-protocol row buttons cleanly
		for i, spec := range vpnProtocolsList {
			st := s.Fleet[spec.Key]
			hasNode := s.Nodes[spec.Key] != ""
			if st == "running" {
				setLabel(fields[sshProtoInstallBase+i], "Обновить")
			} else {
				setLabel(fields[sshProtoInstallBase+i], "Развернуть")
			}
			enableField(sshProtoUseBase+i, hasNode)
			enableField(sshProtoCopyBase+i, hasNode)
			enableField(sshProtoStopBase+i, st == "running")
			enableField(sshProtoPurgeBase+i, st != "" && st != "missing" || hasNode)
		}
		sshURL, _ := currentForwardURLs()
		hasSocks := sshURL != "" || s.PublicSOCKS != ""
		enableField(sshSocksCopy, hasSocks)
		enableField(sshSocksTelegram, hasSocks)
		enableField(sshSocksPurge, hasSocks || s.Fleet["socks_pub"] == "running" || s.Fleet["socks_ssh"] == "running")
	}

	if vpnWindow != 0 {
		call(user, "InvalidateRect", vpnWindow, 0, 0)
		for _, h := range fields {
			call(user, "InvalidateRect", h, 0, 0)
		}
	}
}

func readFormServer(existing *savedServer) (savedServer, string, error) {
	host := strings.TrimSpace(editText(fields[sshHost]))
	port, e := strconv.Atoi(strings.TrimSpace(editText(fields[sshPort])))
	user := strings.TrimSpace(editText(fields[sshUser]))
	if user == "" {
		user = "root"
	}
	if host == "" || e != nil || port < 1 || port > 65535 {
		return savedServer{}, "", errors.New("Укажите адрес VPS и корректный порт SSH (1–65535)")
	}
	name := strings.TrimSpace(editText(fields[sshName]))
	if name == "" {
		name = host
	}
	pass := editText(fields[sshPass])
	keyPath := strings.TrimSpace(editText(fields[sshKey]))
	var out savedServer
	if existing != nil {
		out = *existing
	} else {
		id, err := selfhost.NewClientID()
		if err != nil {
			return savedServer{}, "", err
		}
		out.ID = id
		out.Fleet = map[string]string{}
		out.Nodes = map[string]string{}
	}
	out.Name = name
	out.Host = host
	out.Port = port
	out.User = user
	out.KeyPath = keyPath
	out.ViaSSH = viaSSHChecked

	if rememberPassChecked && pass != "" {
		enc, err := platform.ProtectText(pass)
		if err != nil {
			return savedServer{}, "", err
		}
		out.EncPassword = enc
	} else if !rememberPassChecked {
		out.EncPassword = ""
	}
	return out, pass, nil
}

func saveServerEntry(s savedServer) (int, error) {
	if sshPrefs.ClientID == "" {
		cid, err := selfhost.NewClientID()
		if err != nil {
			return -1, err
		}
		sshPrefs.ClientID = cid
	}
	idx := -1
	for i := range sshPrefs.Servers {
		if sshPrefs.Servers[i].ID == s.ID {
			idx = i
			sshPrefs.Servers[i] = s
			break
		}
	}
	if idx < 0 {
		sshPrefs.Servers = append(sshPrefs.Servers, s)
		idx = len(sshPrefs.Servers) - 1
	}
	sshPrefs.ActiveID = s.ID
	sshPrefs.SchemaVersion = 2
	if err := core.SaveJSON(serverPrefsPath(), sshPrefs); err != nil {
		return -1, err
	}
	editingNewServer = false
	serverEditorOpen = false
	return idx, nil
}

func removeSourcesForServer(lib *tunnel.Library, srv savedServer, onlyProto string) {
	targetPrefix := "vps/" + srv.ID + "/"
	legacyAddr := "/" + net.JoinHostPort(strings.ToLower(srv.Host), strconv.Itoa(srv.Port))
	var selectedLink string
	if lib.SelectedSource >= 0 && lib.SelectedSource < len(lib.Sources) {
		src := lib.Sources[lib.SelectedSource]
		if lib.SelectedNode >= 0 && lib.SelectedNode < len(src.Profiles) {
			selectedLink = src.Profiles[lib.SelectedNode].Link
		}
	}
	kept := make([]tunnel.Source, 0, len(lib.Sources))
	for _, src := range lib.Sources {
		if onlyProto != "" {
			if src.ManagedID == targetPrefix+onlyProto {
				continue
			}
		} else if strings.HasPrefix(src.ManagedID, targetPrefix) || (src.ManagedID != "" && strings.HasSuffix(src.ManagedID, legacyAddr)) {
			continue
		}
		kept = append(kept, src)
	}
	lib.Sources = kept
	if len(lib.Sources) == 0 {
		lib.SelectedSource, lib.SelectedNode = -1, -1
		return
	}
	for si, src := range lib.Sources {
		for ni, p := range src.Profiles {
			if p.Link == selectedLink {
				lib.SelectedSource, lib.SelectedNode = si, ni
				return
			}
		}
	}
	lib.SelectedSource, lib.SelectedNode = 0, 0
}

func activateSavedNode(srv savedServer, spec protocolSpec) {
	link, err := srv.nodeLink(spec.Key)
	if err != nil {
		errorMessage(err.Error())
		return
	}
	if link == "" {
		errorMessage("Профиль «" + spec.Title + "» ещё не развёрнут на этом сервере. Нажмите «Развернуть»")
		return
	}
	profiles, err := tunnel.Import(context.Background(), link)
	if err != nil || len(profiles) == 0 {
		errorMessage("Не удалось открыть профиль «" + spec.Title + "»")
		return
	}
	imported := profiles[0]
	imported.Name = spec.Title + " · " + srv.Name
	source := tunnel.Source{
		Name:      imported.Name,
		ManagedID: "vps/" + srv.ID + "/" + spec.Key,
		Profiles:  []tunnel.Profile{imported},
	}
	next := copyLibrary()
	replaceSource(&next, source, -1)
	if commitLibrary(next) {
		syncServerForm()
		setServerLog("Выбран активный узел: " + imported.Name + " · закройте окно и включите VPN")
	}
}

func serverCommand(n, notify int) {
	if prefsError != nil {
		errorMessage(prefsError.Error())
		return
	}

	if n == sshServerList {
		if notify != 1 { // LBN_SELCHANGE
			return
		}
		sel := int(call(user, "SendMessageW", fields[sshServerList], 0x0188, 0, 0))
		if sel >= 0 && sel < len(sshPrefs.Servers) {
			editingNewServer = false
			serverEditorOpen = false
			sshPrefs.ActiveID = sshPrefs.Servers[sel].ID
			_ = core.SaveJSON(serverPrefsPath(), sshPrefs)
			syncServerForm()
		}
		return
	}
	if notify != 0 {
		return
	}

	switch n {
	case sshRememberPass:
		rememberPassChecked = !rememberPassChecked
		call(user, "InvalidateRect", fields[sshRememberPass], 0, 0)
		return

	case sshViaVPN:
		viaSSHChecked = !viaSSHChecked
		if !editingNewServer {
			if idx := activeServerIndex(); idx >= 0 {
				if viaSSHChecked && sshPrefs.Servers[idx].EncPassword == "" && sshPrefs.Servers[idx].KeyPath == "" {
					viaSSHChecked = false
					errorMessage("Для VPN через SSH сначала сохраните пароль или укажите SSH-ключ в настройках сервера")
					return
				}
				sshPrefs.Servers[idx].ViaSSH = viaSSHChecked
				_ = core.SaveJSON(serverPrefsPath(), sshPrefs)
			}
		}
		call(user, "InvalidateRect", fields[sshViaVPN], 0, 0)
		if viaSSHChecked {
			setServerLog("VPN через SSH включён: Мираж и HTTPS-реле будут подключаться через SSH-туннель")
		} else {
			setServerLog("VPN через SSH выключен: прямое подключение к портам протоколов")
		}
		return

	case sshNewServer:
		editingNewServer = true
		serverEditorOpen = true
		call(user, "SendMessageW", fields[sshServerList], 0x0186, ^uintptr(0), 0)
		syncServerForm()
		setServerLog("Заполните параметры нового VPS и нажмите «Сохранить»")
		return

	case sshEditServer:
		if activeServerIndex() < 0 {
			return
		}
		editingNewServer = false
		serverEditorOpen = true
		syncServerForm()
		setServerLog("Редактирование параметров подключения SSH")
		return

	case sshCancelEdit:
		if len(sshPrefs.Servers) == 0 {
			return
		}
		editingNewServer = false
		serverEditorOpen = false
		rebuildServerList()
		syncServerForm()
		return

	case sshSaveServer:
		var cur *savedServer
		if !editingNewServer {
			if idx := activeServerIndex(); idx >= 0 {
				cur = &sshPrefs.Servers[idx]
			}
		}
		srv, _, err := readFormServer(cur)
		if err != nil {
			errorMessage(err.Error())
			return
		}
		if srv.ViaSSH && srv.EncPassword == "" && srv.KeyPath == "" {
			errorMessage("Для VPN через SSH укажите SSH-ключ или сохраните пароль на этом компьютере")
			return
		}
		if _, err := saveServerEntry(srv); err != nil {
			errorMessage(err.Error())
			return
		}
		rebuildServerList()
		syncServerForm()
		setServerLog("Сервер «" + srv.Name + "» сохранён")
		return

	case sshDelServer:
		idx := activeServerIndex()
		if editingNewServer || idx < 0 {
			return
		}
		srv := sshPrefs.Servers[idx]
		if !confirm("Удалить сервер", "Удалить «"+srv.Name+"» и его узлы из приложения?\n\nЧтобы удалить службы с самого VPS, сначала нажмите «Очистить VPS».") {
			return
		}
		addr := net.JoinHostPort(strings.ToLower(srv.Host), strconv.Itoa(srv.Port))
		replaceForward(addr, nil)
		sshPrefs.Servers = append(sshPrefs.Servers[:idx], sshPrefs.Servers[idx+1:]...)
		if len(sshPrefs.Servers) > 0 {
			sshPrefs.ActiveID = sshPrefs.Servers[0].ID
			editingNewServer = false
			serverEditorOpen = false
		} else {
			sshPrefs.ActiveID = ""
			editingNewServer = true
			serverEditorOpen = true
		}
		if err := core.SaveJSON(serverPrefsPath(), sshPrefs); err != nil {
			errorMessage(err.Error())
			return
		}
		next := copyLibrary()
		removeSourcesForServer(&next, srv, "")
		commitLibrary(next)
		rebuildServerList()
		syncServerForm()
		setServerLog("Сервер «" + srv.Name + "» удалён из списка")
		return

	case sshSocksCopy:
		sshURL, _ := currentForwardURLs()
		var pubURL string
		if !editingNewServer {
			if idx := activeServerIndex(); idx >= 0 {
				pubURL = sshPrefs.Servers[idx].PublicSOCKS
			}
		}
		target := sshURL
		if target == "" {
			target = pubURL
		}
		if target == "" {
			errorMessage("Сначала запустите SOCKS5 через SSH или публичный SOCKS5 (:10808)")
			return
		}
		copyToClipboard(target)
		setServerLog("Адрес SOCKS5 скопирован: " + target)
		return

	case sshSocksTelegram:
		_, sshTG := currentForwardURLs()
		var pubTG string
		if !editingNewServer {
			if idx := activeServerIndex(); idx >= 0 {
				pubTG = sshPrefs.Servers[idx].PublicTelegram
			}
		}
		target := sshTG
		if target == "" {
			target = pubTG
		}
		if target == "" {
			errorMessage("Сначала поднимите SOCKS5 на этом сервере")
			return
		}
		openURL(target)
		setServerLog("Открываем настройки прокси в Telegram…")
		return
	}

	// Per-protocol local actions (Use / Copy)
	if n >= sshProtoUseBase && n < sshProtoUseBase+len(vpnProtocolsList) {
		idx := activeServerIndex()
		if idx < 0 {
			return
		}
		activateSavedNode(sshPrefs.Servers[idx], vpnProtocolsList[n-sshProtoUseBase])
		return
	}
	if n >= sshProtoCopyBase && n < sshProtoCopyBase+len(vpnProtocolsList) {
		idx := activeServerIndex()
		if idx < 0 {
			return
		}
		spec := vpnProtocolsList[n-sshProtoCopyBase]
		link, err := sshPrefs.Servers[idx].nodeLink(spec.Key)
		if err != nil {
			errorMessage(err.Error())
			return
		}
		if link == "" {
			errorMessage("Профиль «" + spec.Title + "» ещё не получен для этого сервера")
			return
		}
		copyToClipboard(link)
		setServerLog("Ссылка " + spec.Title + " скопирована в буфер обмена")
		return
	}

	// Determine SSH action
	var spec protocolSpec
	var action selfhost.Action
	var confirmMsg string

	switch {
	case n == sshForget:
		// Handled below using current server
	case n == sshFleetCheck:
		action = selfhost.FleetStatus
	case n == sshPurgeAll:
		action = selfhost.PurgeAll
		confirmMsg = "ПОЛНАЯ ОЧИСТКА VPS\n\nБудут остановлены и удалены ВСЕ службы SorryRKN, правила iptables и файлы в /etc/sorryrkn-*.\nПродолжить?"
	case n == sshSocksSSH:
		action = selfhost.InstallSOCKS
	case n == sshSocksPub:
		action = selfhost.InstallPublicSOCKS
	case n == sshSocksPurge:
		action = selfhost.PurgePublicSOCKS
		confirmMsg = "Остановить и удалить SSH SOCKS5 и публичный SOCKS5 (10808) на сервере?"
	case n >= sshProtoInstallBase && n < sshProtoInstallBase+len(vpnProtocolsList):
		if libraryError != nil {
			errorMessage(libraryError.Error())
			return
		}
		spec = vpnProtocolsList[n-sshProtoInstallBase]
		action = spec.InstallAct
	case n >= sshProtoStopBase && n < sshProtoStopBase+len(vpnProtocolsList):
		spec = vpnProtocolsList[n-sshProtoStopBase]
		action = spec.StopAct
		confirmMsg = "Остановить «" + spec.Title + "» на сервере?"
	case n >= sshProtoPurgeBase && n < sshProtoPurgeBase+len(vpnProtocolsList):
		spec = vpnProtocolsList[n-sshProtoPurgeBase]
		action = spec.PurgeAct
		confirmMsg = "Удалить «" + spec.Title + "» (юнит, конфиги и правило брандмауэра) с сервера?"
	default:
		return
	}

	var cur *savedServer
	if !editingNewServer {
		if idx := activeServerIndex(); idx >= 0 {
			cur = &sshPrefs.Servers[idx]
		}
	}
	srv, pass, err := readFormServer(cur)
	if err != nil {
		errorMessage(err.Error())
		return
	}
	address := net.JoinHostPort(strings.ToLower(srv.Host), strconv.Itoa(srv.Port))

	if n == sshForget {
		if _, ok := sshPrefs.Pins[address]; ok && confirm("Ключ SSH", "Забыть сохранённый отпечаток SSH для "+address+"?") {
			old := sshPrefs.Pins[address]
			delete(sshPrefs.Pins, address)
			if e := core.SaveJSON(serverPrefsPath(), sshPrefs); e != nil {
				sshPrefs.Pins[address] = old
				errorMessage(e.Error())
			} else {
				syncServerForm()
				setServerLog("Отпечаток SSH удалён · при следующем соединении потребуется проверка")
			}
		}
		return
	}

	if confirmMsg != "" && !confirm("Свой сервер", confirmMsg) {
		return
	}

	if srv.ViaSSH && srv.EncPassword == "" && srv.KeyPath == "" && (action == selfhost.InstallMirage || action == selfhost.InstallHTTPS) {
		errorMessage("Для VPN через SSH укажите SSH-ключ или сохраните пароль на этом компьютере")
		return
	}
	if _, err := saveServerEntry(srv); err != nil {
		errorMessage(err.Error())
		return
	}
	rebuildServerList()

	sshTarget := selfhost.Server{
		Host:        srv.Host,
		Port:        srv.Port,
		User:        srv.User,
		Password:    pass,
		KeyPath:     srv.KeyPath,
		Fingerprint: sshPrefs.Pins[address],
		ClientID:    sshPrefs.ClientID,
	}

	executeWithPin := func(pin string) {
		sshTarget.Fingerprint = pin
		sshPrefs.Pins[address] = pin
		if err := core.SaveJSON(serverPrefsPath(), sshPrefs); err != nil {
			errorMessage(err.Error())
			return
		}
		setServerLog("Выполняется SSH-операция: " + string(action) + "…")
		startWork("Выполняется SSH-операция…", 10*time.Minute, func(ctx context.Context) (func(), error) {
			result, err := selfhost.Run(ctx, sshTarget, action)
			if err != nil {
				return nil, err
			}
			if action == selfhost.PurgePublicSOCKS {
				_, _ = selfhost.Run(ctx, sshTarget, selfhost.PurgeSOCKS)
			}

			var imported tunnel.Profile
			var hasProfile bool
			var protectedLink string
			if result.NodeURL != "" {
				profiles, impErr := tunnel.Import(ctx, result.NodeURL)
				if impErr != nil {
					return nil, impErr
				}
				if len(profiles) > 0 {
					protectedLink, impErr = platform.ProtectText(result.NodeURL)
					if impErr != nil {
						return nil, errors.New("не удалось защитить новый профиль VPN")
					}
					imported = profiles[0]
					hasProfile = true
				}
			}

			var localSSHURL string
			if result.SOCKSURL != "" {
				c, stop := context.WithCancel(forwardLifetime)
				detach := context.AfterFunc(ctx, stop)
				forward, ferr := selfhost.OpenSOCKS(c, sshTarget, result.SOCKSURL)
				detach()
				if ferr != nil {
					stop()
					return nil, ferr
				}
				replaceForward(address, forward)
				localSSHURL = forward.URL
			}
			if action == selfhost.PurgePublicSOCKS || action == selfhost.PurgeAll {
				replaceForward(address, nil)
			}

			return func() {
				curIdx := -1
				for i := range sshPrefs.Servers {
					if sshPrefs.Servers[i].ID == srv.ID {
						curIdx = i
						break
					}
				}
				msg := result.Status
				if curIdx >= 0 {
					updated := &sshPrefs.Servers[curIdx]
					switch {
					case action == selfhost.PurgeAll:
						updated.Fleet = map[string]string{}
						updated.Nodes = map[string]string{}
						updated.PublicSOCKS = ""
						updated.PublicTelegram = ""
						next := copyLibrary()
						removeSourcesForServer(&next, *updated, "")
						commitLibrary(next)
					case action == selfhost.FleetStatus:
						updated.Fleet = result.Fleet
					case spec.Key != "" && action == spec.PurgeAct:
						updated.Fleet[spec.Key] = "missing"
						delete(updated.Nodes, spec.Key)
						next := copyLibrary()
						removeSourcesForServer(&next, *updated, spec.Key)
						commitLibrary(next)
					case spec.Key != "" && action == spec.StopAct:
						updated.Fleet[spec.Key] = "stopped"
					case action == selfhost.PurgePublicSOCKS:
						updated.PublicSOCKS = ""
						updated.PublicTelegram = ""
						updated.Fleet["socks_pub"] = "missing"
						updated.Fleet["socks_ssh"] = "missing"
					case action == selfhost.InstallPublicSOCKS:
						updated.PublicSOCKS = result.PublicSOCKSURL
						updated.PublicTelegram = result.TelegramURL
						updated.Fleet["socks_pub"] = "running"
						msg += " · " + result.PublicSOCKSURL
					case action == selfhost.InstallSOCKS:
						updated.Fleet["socks_ssh"] = "running"
					case hasProfile && spec.Key != "":
						updated.Fleet[spec.Key] = "running"
						updated.Nodes[spec.Key] = "dpapi:" + protectedLink
						imported.Name = spec.Title + " · " + updated.Name
						source := tunnel.Source{
							Name:      imported.Name,
							ManagedID: "vps/" + updated.ID + "/" + spec.Key,
							Profiles:  []tunnel.Profile{imported},
						}
						next := copyLibrary()
						replaceSource(&next, source, -1)
						if commitLibrary(next) {
							msg += " · выбран как активный узел"
						}
					}
					_ = core.SaveJSON(serverPrefsPath(), sshPrefs)
				}
				if localSSHURL != "" {
					msg += " · Локальный SOCKS5: " + localSSHURL
				}
				syncServerForm()
				setServerLog(msg)
			}, nil
		})
	}

	if sshTarget.Fingerprint != "" {
		executeWithPin(sshTarget.Fingerprint)
		return
	}
	startWork("Проверка ключа SSH", 20*time.Second, func(ctx context.Context) (func(), error) {
		fp, err := selfhost.ProbeFingerprint(ctx, sshTarget)
		if err != nil {
			return nil, err
		}
		return func() {
			if confirm("Первое соединение по SSH", fmt.Sprintf("Сверьте отпечаток с консолью VPS %s:\n\n%s\n\nСохранить ключ и выполнить операцию?", address, fp)) {
				executeWithPin(fp)
			}
		}, nil
	})
}

// An imported link or subscription cannot opt itself into using SSH.
// Match the app-owned source, device profile and confirmed host key.
func routeServer(src tunnel.Source, p tunnel.Profile) (*selfhost.Server, error) {
	if src.URL != "" || !strings.HasPrefix(src.ManagedID, "vps/") || (p.Protocol != "mirage" && p.Protocol != "naive") {
		return nil, nil
	}
	var prefs serverPrefs
	b, err := os.ReadFile(serverPrefsPath())
	if err != nil || json.Unmarshal(b, &prefs) != nil {
		return nil, errors.New("не удалось прочитать параметры своего сервера")
	}
	defer clear(b)
	return matchServerRoute(prefs, src, p)
}

func matchServerRoute(prefs serverPrefs, src tunnel.Source, p tunnel.Profile) (*selfhost.Server, error) {
	key := "mirage"
	if p.Protocol == "naive" {
		key = "https"
	} else if p.Protocol != "mirage" {
		return nil, nil
	}
	for _, srv := range prefs.Servers {
		if src.URL != "" || srv.ID == "" || src.ManagedID != "vps/"+srv.ID+"/"+key || !srv.ViaSSH {
			continue
		}
		link, err := srv.nodeLink(key)
		if err != nil {
			return nil, err
		}
		if p.Link == "" || link != p.Link || len(src.Profiles) != 1 || src.Profiles[0].Link != p.Link {
			return nil, errors.New("профиль изменился. Обновите его в разделе «Свой сервер»")
		}
		pin := prefs.Pins[net.JoinHostPort(strings.ToLower(srv.Host), strconv.Itoa(srv.Port))]
		if pin == "" {
			return nil, errors.New("подтвердите ключ SSH в разделе «Свой сервер»")
		}
		target := &selfhost.Server{Host: srv.Host, Port: srv.Port, User: srv.User, KeyPath: srv.KeyPath, Fingerprint: pin}
		if srv.EncPassword != "" {
			pw, err := platform.UnprotectText(srv.EncPassword)
			if err != nil {
				return nil, errors.New("не удалось прочитать сохранённый пароль SSH")
			}
			target.Password = pw
		}
		return target, nil
	}
	return nil, nil
}
