import SwiftUI
import AppKit

enum MainTab: String, CaseIterable, Identifiable {
    case dashboard = "Пульт"
    case killSwitch = "Kill Switch"
    case servers = "Свой сервер"
    case subscriptions = "Подписки"
    case exclusions = "Исключения"

    var id: String { rawValue }
    var icon: String {
        switch self {
        case .dashboard: return "gauge.with.needle"
        case .killSwitch: return "lock.shield.fill"
        case .servers: return "server.rack"
        case .subscriptions: return "link.badge.plus"
        case .exclusions: return "app.badge.checkmark"
        }
    }
}

struct ContentView: View {
    @ObservedObject var store: AppStore
    @State private var selectedTab: MainTab = .dashboard

    var body: some View {
        VStack(spacing: 0) {
            if !store.bannerMessage.isEmpty {
                HStack(spacing: 10) {
                    Image(systemName: store.bannerIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .foregroundColor(store.bannerIsError ? SRKNTheme.red : SRKNTheme.green)
                    Text(store.bannerMessage)
                        .font(.callout)
                        .foregroundColor(SRKNTheme.textPrimary)
                        .lineLimit(2)
                    Spacer()
                    Button("✕") {
                        store.bannerMessage = ""
                    }
                    .buttonStyle(.plain)
                    .foregroundColor(SRKNTheme.textMuted)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(store.bannerIsError ? SRKNTheme.red.opacity(0.15) : SRKNTheme.green.opacity(0.12))
            }

            HStack(spacing: 0) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 10) {
                        Image(systemName: "shield.lefthalf.filled")
                            .font(.title2)
                            .foregroundColor(SRKNTheme.green)
                        VStack(alignment: .leading, spacing: 1) {
                            Text("SorryRKN")
                                .font(.headline)
                                .foregroundColor(SRKNTheme.textPrimary)
                            Text("macOS \(store.snapshot.version)")
                                .font(.caption2)
                                .foregroundColor(SRKNTheme.textMuted)
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 14)

                    ForEach(MainTab.allCases) { tab in
                        let active = selectedTab == tab
                        Button {
                            selectedTab = tab
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: tab.icon)
                                    .frame(width: 18)
                                Text(tab.rawValue)
                                    .fontWeight(active ? .semibold : .regular)
                                Spacer()
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 9)
                            .foregroundColor(active ? SRKNTheme.textPrimary : SRKNTheme.textMuted)
                            .background(active ? SRKNTheme.bgElevated : Color.clear)
                            .cornerRadius(8)
                        }
                        .buttonStyle(.plain)
                    }

                    Spacer()

                    VStack(alignment: .leading, spacing: 6) {
                        StatusPill(
                            text: store.snapshot.tunnel.vpnConnected
                                ? "VPN OK"
                                : (store.snapshot.tunnel.guardActive ? "Kill Switch ON" : "Отключено"),
                            color: store.snapshot.tunnel.vpnConnected
                                ? SRKNTheme.green
                                : (store.snapshot.tunnel.guardActive ? SRKNTheme.amber : SRKNTheme.textMuted)
                        )
                        if let ip = store.snapshot.tunnel.vpnExitIP, !ip.isEmpty {
                            Text("IP: \(ip)")
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundColor(SRKNTheme.textMuted)
                        }
                    }
                    .padding(12)
                }
                .frame(width: 205)
                .padding(.horizontal, 10)
                .background(SRKNTheme.bgCard)
                .overlay(Rectangle().frame(width: 1).foregroundColor(SRKNTheme.border), alignment: .trailing)

                Group {
                    switch selectedTab {
                    case .dashboard:
                        DashboardView(store: store, openTab: { selectedTab = $0 })
                    case .killSwitch:
                        KillSwitchView(store: store)
                    case .servers:
                        ServersView(store: store)
                    case .subscriptions:
                        SubscriptionsView(store: store)
                    case .exclusions:
                        ExclusionsView(store: store)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(SRKNTheme.bgPrimary)
            }
        }
        .frame(minWidth: 940, minHeight: 620)
        .preferredColorScheme(.dark)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let store = AppStore()
    var window: NSWindow?
    var statusItem: NSStatusItem?

    func applicationDidFinishLaunching(_ notification: Notification) {
        store.boot()

        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1020, height: 680),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        win.title = "SorryRKN"
        win.center()
        win.isReleasedWhenClosed = false
        win.appearance = NSAppearance(named: .darkAqua)
        win.contentView = NSHostingView(rootView: ContentView(store: store))
        win.delegate = self
        win.makeKeyAndOrderFront(nil)
        self.window = win

        setupMenuBar()
        NSApp.activate(ignoringOtherApps: true)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        sender.orderOut(nil)
        return false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        store.shutdownUserEngine()
    }

    @objc func showMainWindow() {
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc func toggleVPNFromMenu() {
        Task {
            if store.snapshot.tunnel.vpnConnected {
                await store.disconnectVPN()
            } else {
                await store.connectVPN()
            }
        }
    }

    @objc func toggleKillSwitchFromMenu() {
        Task {
            if store.snapshot.config.killSwitchEnabled == true {
                await store.disarmKillSwitch()
            } else {
                await store.armKillSwitch()
            }
        }
    }

    @objc func quitApp() {
        if store.snapshot.tunnel.vpnConnected || store.snapshot.tunnel.guardActive {
            let alert = NSAlert()
            alert.messageText = "Защита SorryRKN сейчас активна"
            alert.informativeText = "Отключить VPN и Kill Switch при выходе, или оставить блокировку/туннель активными в фоне?"
            alert.addButton(withTitle: "Отключить и выйти")
            alert.addButton(withTitle: "Оставить в фоне и выйти")
            alert.addButton(withTitle: "Отмена")
            let resp = alert.runModal()
            if resp == .alertFirstButtonReturn {
                Task {
                    await store.disarmKillSwitch()
                    store.shutdownUserEngine()
                    NSApp.terminate(nil)
                }
                return
            } else if resp == .alertThirdButtonReturn {
                return
            }
        }
        store.shutdownUserEngine()
        NSApp.terminate(nil)
    }

    private func setupMenuBar() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let btn = item.button {
            btn.image = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: "SorryRKN")
        }
        let menu = NSMenu()
        menu.addItem(withTitle: "Открыть SorryRKN", action: #selector(showMainWindow), keyEquivalent: "o")
        menu.addItem(.separator())
        menu.addItem(withTitle: "Подключить / Отключить VPN", action: #selector(toggleVPNFromMenu), keyEquivalent: "v")
        menu.addItem(withTitle: "Включить / Выключить Kill Switch", action: #selector(toggleKillSwitchFromMenu), keyEquivalent: "k")
        menu.addItem(.separator())
        menu.addItem(withTitle: "Выход", action: #selector(quitApp), keyEquivalent: "q")
        item.menu = menu
        self.statusItem = item
    }
}

@main
struct SorryRKNMain {
    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.setActivationPolicy(.regular)
        app.delegate = delegate
        app.run()
    }
}
