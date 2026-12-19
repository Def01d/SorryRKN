import SwiftUI
import AppKit

struct KillSwitchView: View {
    @ObservedObject var store: AppStore

    @State private var search: String = ""
    @State private var onlyRunning: Bool = false
    @State private var showSystem: Bool = false
    @State private var manualEntry: String = ""
    @State private var workingApps: [String] = []
    @State private var initialized: Bool = false

    private var cfg: AppConfig { store.snapshot.config }
    private var tunnel: TunnelStatus { store.snapshot.tunnel }

    private var shieldColor: Color {
        switch tunnel.state {
        case "verified": return (cfg.killSwitchEnabled == true) ? SRKNTheme.green : SRKNTheme.textMuted
        case "guard", "switching", "connecting": return SRKNTheme.amber
        case "error": return SRKNTheme.red
        default: return (cfg.killSwitchEnabled == true) ? SRKNTheme.amber : SRKNTheme.textMuted
        }
    }

    private var shieldTitle: String {
        if cfg.killSwitchEnabled != true {
            return "Kill Switch выключен"
        }
        switch tunnel.state {
        case "verified":
            return "Защита активна · VPN IP проверен (\(tunnel.vpnExitIP ?? "OK"))"
        case "guard":
            return "Блокировка активна · Выбранные приложения отрезаны от реального IP"
        case "connecting", "switching":
            return "Переход под PF-щитом… Утечка невозможна"
        default:
            return "Kill Switch включён в настройках (нажмите «Активировать щит»)"
        }
    }

    private var filteredApps: [MacAppItem] {
        let excludedSet = Set(workingApps.map { $0.lowercased() })
        return store.apps.filter { app in
            if excludedSet.contains(app.entry.lowercased()) { return false }
            if onlyRunning && !app.running { return false }
            if !showSystem && app.system { return false }
            if !search.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let q = search.lowercased()
                return app.name.lowercased().contains(q) || app.entry.lowercased().contains(q)
            }
            return true
        }
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                SectionCard(
                    title: "Kill Switch и защита от утечки реального IP",
                    subtitle: "Блокирует выбранные программы через Guard-TUN + PF-щит, если VPN не подключился или вернул реальный IP"
                ) {
                    VStack(alignment: .leading, spacing: 14) {
                        HStack {
                            StatusPill(text: shieldTitle, color: shieldColor)
                            Spacer()
                            if cfg.killSwitchEnabled == true {
                                Button("Выключить Kill Switch") {
                                    Task { await store.disarmKillSwitch() }
                                }
                                .disabled(store.busy)
                            } else {
                                Button("Активировать щит сейчас") {
                                    Task {
                                        await store.saveConfig(killSwitchEnabled: true, killSwitchApps: workingApps)
                                        await store.armKillSwitch()
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(SRKNTheme.green)
                                .disabled(store.busy)
                            }
                        }

                        Divider().background(SRKNTheme.border)

                        Toggle(isOn: Binding(
                            get: { cfg.verifyIPEnabled },
                            set: { v in Task { await store.saveConfig(verifyIP: v) } }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Проверять реальный IP перед разблокировкой")
                                    .fontWeight(.medium)
                                Text("Если VPN не отвечает или внешний IP совпадает с вашим реальным IP — доступ сразу блокируется")
                                    .font(.caption)
                                    .foregroundColor(SRKNTheme.textMuted)
                            }
                        }

                        Toggle(isOn: Binding(
                            get: { cfg.killSwitchTerminateOnDrop ?? false },
                            set: { v in Task { await store.saveConfig(terminateOnDrop: v) } }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Закрывать выбранные приложения при обрыве VPN")
                                    .fontWeight(.medium)
                                Text("При неожиданном разрыве туннеля процессы выбранных программ получат SIGTERM до сброса маршрутов")
                                    .font(.caption)
                                    .foregroundColor(SRKNTheme.textMuted)
                            }
                        }

                        Toggle(isOn: Binding(
                            get: { cfg.killSwitchStrictGlobal ?? false },
                            set: { v in Task { await store.saveConfig(strictGlobal: v) } }
                        )) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Глобальный PF-щит (весь Mac только через VPN)")
                                    .fontWeight(.medium)
                                Text("Уровень ядра macOS PF: блокирует весь исходящий трафик не через utun-интерфейс VPN (кроме LAN и порта сервера)")
                                    .font(.caption)
                                    .foregroundColor(SRKNTheme.textMuted)
                            }
                        }
                    }
                }

                HStack(alignment: .top, spacing: 16) {
                    SectionCard(title: "Установленные и запущенные приложения", subtitle: "Нажмите +, чтобы поместить программу под защиту Kill Switch") {
                        VStack(spacing: 10) {
                            HStack {
                                TextField("Поиск приложения…", text: $search)
                                    .textFieldStyle(.roundedBorder)
                                Button {
                                    Task { await store.refreshApps() }
                                } label: {
                                    Image(systemName: "arrow.clockwise")
                                }
                            }
                            HStack(spacing: 14) {
                                Toggle("Только запущенные", isOn: $onlyRunning)
                                    .toggleStyle(.checkbox)
                                Toggle("Системные", isOn: $showSystem)
                                    .toggleStyle(.checkbox)
                                Spacer()
                                Button("Выбрать .app…") {
                                    pickAppFile()
                                }
                            }
                            .font(.caption)

                            List(filteredApps) { app in
                                HStack(spacing: 10) {
                                    Image(nsImage: appIconForEntry(app.entry))
                                        .resizable()
                                        .frame(width: 24, height: 24)
                                    VStack(alignment: .leading, spacing: 1) {
                                        HStack(spacing: 6) {
                                            Text(app.name)
                                                .fontWeight(.medium)
                                            if app.running {
                                                Text("Запущено")
                                                    .font(.caption2.weight(.semibold))
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 1)
                                                    .background(SRKNTheme.green.opacity(0.18))
                                                    .foregroundColor(SRKNTheme.green)
                                                    .cornerRadius(4)
                                            }
                                        }
                                        Text(app.entry)
                                            .font(.caption2)
                                            .foregroundColor(SRKNTheme.textMuted)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    Button {
                                        addEntry(app.entry)
                                    } label: {
                                        Image(systemName: "plus.circle.fill")
                                            .foregroundColor(SRKNTheme.green)
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(.vertical, 2)
                            }
                            .frame(height: 300)
                        }
                    }

                    SectionCard(title: "Под защитой Kill Switch (\(workingApps.count))", subtitle: "Не работают без VPN и не видят реальный IP") {
                        VStack(spacing: 10) {
                            HStack {
                                TextField("/Applications/Telegram.app или имя бинарника", text: $manualEntry)
                                    .textFieldStyle(.roundedBorder)
                                Button("Добавить") {
                                    let trimmed = manualEntry.trimmingCharacters(in: .whitespacesAndNewlines)
                                    if !trimmed.isEmpty {
                                        addEntry(trimmed)
                                        manualEntry = ""
                                    }
                                }
                            }

                            List {
                                ForEach(workingApps, id: \.self) { entry in
                                    HStack(spacing: 10) {
                                        Image(nsImage: appIconForEntry(entry))
                                            .resizable()
                                            .frame(width: 22, height: 22)
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text((entry as NSString).lastPathComponent)
                                                .fontWeight(.medium)
                                            Text(entry)
                                                .font(.caption2)
                                                .foregroundColor(SRKNTheme.textMuted)
                                                .lineLimit(1)
                                        }
                                        Spacer()
                                        if cfg.safeExcludedApps.contains(where: { $0.caseInsensitiveCompare(entry) == .orderedSame }) {
                                            Text("Приоритет над искл.")
                                                .font(.caption2)
                                                .foregroundColor(SRKNTheme.amber)
                                        }
                                        Button {
                                            workingApps.removeAll { $0 == entry }
                                        } label: {
                                            Image(systemName: "trash")
                                                .foregroundColor(SRKNTheme.red)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                            .frame(height: 266)

                            Text("Подсказка: сетевые процессы Safari/WebKit работают внутри системного /System/..., поэтому для Safari рекомендуем дополнительно включить «Глобальный PF-щит».")
                                .font(.caption2)
                                .foregroundColor(SRKNTheme.textMuted)

                            HStack {
                                Button("Очистить") {
                                    workingApps.removeAll()
                                }
                                .disabled(workingApps.isEmpty)
                                Spacer()
                                Button("Сохранить список") {
                                    Task { await store.saveConfig(killSwitchApps: workingApps) }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(SRKNTheme.green)
                                .disabled(store.busy)
                            }
                        }
                    }
                }
            }
            .padding(20)
        }
        .onAppear {
            if !initialized {
                workingApps = store.snapshot.config.safeKillSwitchApps
                initialized = true
            }
        }
        .onChange(of: store.snapshot.config.safeKillSwitchApps) { next in
            workingApps = next
        }
    }

    private func addEntry(_ entry: String) {
        if !workingApps.contains(where: { $0.caseInsensitiveCompare(entry) == .orderedSame }) {
            workingApps.append(entry)
            workingApps.sort { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
        }
    }

    private func pickAppFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        panel.treatsFilePackagesAsDirectories = false
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.message = "Выберите .app приложение или бинарник для защиты Kill Switch"
        if panel.runModal() == .OK {
            for url in panel.urls {
                addEntry(url.path)
            }
        }
    }
}
