import SwiftUI
import AppKit

struct ServersView: View {
    @ObservedObject var store: AppStore

    @State private var editID: String = ""
    @State private var name: String = ""
    @State private var host: String = ""
    @State private var port: String = "22"
    @State private var user: String = "root"
    @State private var keyPath: String = ""
    @State private var password: String = ""
    @State private var editingHasSavedPass: Bool = false
    @State private var showingEditor: Bool = false

    @State private var pendingActionServerID: String = ""
    @State private var pendingActionName: String = ""
    @State private var pendingFingerprint: String = ""
    @State private var showingFingerprintAlert: Bool = false

    private var servers: [SavedServer] { store.snapshot.servers ?? [] }
    private var selectedServer: SavedServer? {
        if let active = store.snapshot.activeServerID {
            return servers.first(where: { $0.id == active }) ?? servers.first
        }
        return servers.first
    }

    var body: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("Мои VPS-серверы")
                        .font(.headline)
                    Spacer()
                    Button("+ Добавить") {
                        editID = ""
                        name = ""
                        host = ""
                        port = "22"
                        user = "root"
                        keyPath = ""
                        password = ""
                        editingHasSavedPass = false
                        showingEditor = true
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(SRKNTheme.green)
                }

                List(servers) { srv in
                    let isSelected = srv.id == selectedServer?.id
                    Button {
                        Task { await store.selectServer(id: srv.id) }
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(srv.name)
                                    .fontWeight(.semibold)
                                    .foregroundColor(SRKNTheme.textPrimary)
                                Text("\(srv.user)@\(srv.host):\(srv.port)")
                                    .font(.caption)
                                    .foregroundColor(SRKNTheme.textMuted)
                            }
                            Spacer()
                            if isSelected {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundColor(SRKNTheme.green)
                            }
                        }
                        .padding(6)
                        .background(isSelected ? SRKNTheme.green.opacity(0.12) : Color.clear)
                        .cornerRadius(6)
                    }
                    .buttonStyle(.plain)
                }
            }
            .frame(width: 260)
            .padding(16)
            .background(SRKNTheme.bgCard)
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(SRKNTheme.border, lineWidth: 1))
            .cornerRadius(12)

            ScrollView {
                VStack(spacing: 16) {
                    if let srv = selectedServer {
                        SectionCard(title: srv.name, subtitle: "\(srv.user)@\(srv.host):\(srv.port)") {
                            HStack(spacing: 10) {
                                Button("Редактировать") {
                                    editID = srv.id
                                    name = srv.name
                                    host = srv.host
                                    port = "\(srv.port)"
                                    user = srv.user
                                    keyPath = srv.keyPath ?? ""
                                    password = ""
                                    editingHasSavedPass = srv.hasPassword == true
                                    showingEditor = true
                                }
                                Button("Проверить статусы") {
                                    triggerAction(serverID: srv.id, action: "fleet-status")
                                }
                                .disabled(store.busy)
                                Button("Сбросить ключ SSH") {
                                    Task { await store.forgetServerPin(id: srv.id) }
                                }
                                .disabled(store.busy)
                                Button("Удалить из программы") {
                                    Task { await store.deleteServer(id: srv.id) }
                                }
                                Spacer()
                                Button("Очистить всё с VPS") {
                                    triggerAction(serverID: srv.id, action: "purge-all")
                                }
                                .foregroundColor(SRKNTheme.red)
                                .disabled(store.busy)
                            }
                        }

                        SectionCard(title: "VPN-протоколы на этом сервере", subtitle: "Развёртывание по SSH + экспорт в список узлов") {
                            VStack(spacing: 10) {
                                ForEach(store.snapshot.protocols ?? []) { spec in
                                    let status = srv.fleet?[spec.key] ?? "missing"
                                    let link = srv.nodes?[spec.key] ?? ""
                                    HStack {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(spec.title).fontWeight(.semibold)
                                            Text(spec.summary).font(.caption).foregroundColor(SRKNTheme.textMuted)
                                        }
                                        Spacer()
                                        StatusPill(
                                            text: status == "running" ? "Работает" : (status == "stopped" ? "Остановлен" : "Не установлен"),
                                            color: status == "running" ? SRKNTheme.green : (status == "stopped" ? SRKNTheme.amber : SRKNTheme.textMuted)
                                        )
                                        Button("Развернуть") {
                                            triggerAction(serverID: srv.id, action: actionName(for: spec.key, kind: "install"))
                                        }
                                        .disabled(store.busy)

                                        if !link.isEmpty {
                                            Button("Копировать") {
                                                NSPasteboard.general.clearContents()
                                                NSPasteboard.general.setString(link, forType: .string)
                                                store.bannerMessage = "Ссылка \(spec.title) скопирована"
                                                store.bannerIsError = false
                                            }
                                            Button("Подключить") {
                                                Task { await store.connectVPN(link: link) }
                                            }
                                            .buttonStyle(.borderedProminent)
                                            .tint(SRKNTheme.green)
                                            .disabled(store.busy)
                                        }
                                        if status == "running" {
                                            Button("Остановить") {
                                                triggerAction(serverID: srv.id, action: actionName(for: spec.key, kind: "stop"))
                                            }
                                            .disabled(store.busy)
                                        }
                                        if status != "missing" {
                                            Button("Удалить") {
                                                triggerAction(serverID: srv.id, action: actionName(for: spec.key, kind: "purge"))
                                            }
                                            .disabled(store.busy)
                                        }
                                    }
                                    .padding(10)
                                    .background(SRKNTheme.bgElevated)
                                    .cornerRadius(8)
                                }
                            }
                        }

                        SectionCard(title: "SOCKS5-прокси (Telegram и другие клиенты)", subtitle: "Публичный аутентифицированный SOCKS5 на TCP 10808") {
                            VStack(alignment: .leading, spacing: 10) {
                                HStack(spacing: 10) {
                                    Button("Поднять публичный SOCKS5") {
                                        triggerAction(serverID: srv.id, action: "socks-pub-on")
                                    }
                                    .disabled(store.busy)
                                    Button("Остановить SOCKS5") {
                                        triggerAction(serverID: srv.id, action: "socks-pub-off")
                                    }
                                    .disabled(store.busy)
                                    Button("Удалить SOCKS5") {
                                        triggerAction(serverID: srv.id, action: "socks-pub-purge")
                                    }
                                    .disabled(store.busy)
                                }
                                if let tg = srv.publicTelegram, !tg.isEmpty {
                                    HStack {
                                        Text(srv.publicSocks ?? tg)
                                            .font(.system(.caption, design: .monospaced))
                                            .textSelection(.enabled)
                                        Spacer()
                                        Button("Копировать tg://socks") {
                                            NSPasteboard.general.clearContents()
                                            NSPasteboard.general.setString(tg, forType: .string)
                                        }
                                        Button("Открыть в Telegram") {
                                            if let url = URL(string: tg) {
                                                NSWorkspace.shared.open(url)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        SectionCard(title: "Серверы не добавлены", subtitle: "Нажмите «+ Добавить», чтобы подключить свой Debian/Ubuntu VPS по SSH") {
                            EmptyView()
                        }
                    }
                }
            }
        }
        .padding(20)
        .sheet(isPresented: $showingEditor) {
            VStack(alignment: .leading, spacing: 12) {
                Text(editID.isEmpty ? "Добавить свой VPS" : "Редактировать VPS")
                    .font(.title3.weight(.semibold))
                TextField("Название (например, Amsterdam)", text: $name)
                HStack {
                    TextField("IP или домен", text: $host)
                    TextField("Порт", text: $port).frame(width: 70)
                }
                TextField("Пользователь SSH", text: $user)
                SecureField(
                    editingHasSavedPass ? "Пароль сохранён (оставьте пустым, чтобы не менять)" : "Пароль SSH (шифруется в Keychain)",
                    text: $password
                )
                TextField("Путь к приватному ключу (необязательно)", text: $keyPath)
                HStack {
                    Button("Отмена") { showingEditor = false }
                    Spacer()
                    Button("Сохранить") {
                        Task {
                            await store.saveServer(
                                id: editID,
                                name: name,
                                host: host,
                                port: Int(port) ?? 22,
                                user: user,
                                keyPath: keyPath,
                                password: password
                            )
                            showingEditor = false
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(SRKNTheme.green)
                }
            }
            .textFieldStyle(.roundedBorder)
            .padding(20)
            .frame(width: 420)
        }
        .alert("Подтверждение SSH-ключа сервера", isPresented: $showingFingerprintAlert) {
            Button("Доверять и продолжить") {
                let sID = pendingActionServerID
                let act = pendingActionName
                let fp = pendingFingerprint
                Task { await store.runServerAction(id: sID, action: act, trustFingerprint: fp) }
            }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Сверьте отпечаток SSH из панели хостинга:\n\(pendingFingerprint)")
        }
    }

    private func actionName(for proto: String, kind: String) -> String {
        switch (proto, kind) {
        case ("mirage", "install"): return "mirage-on"
        case ("mirage", "stop"): return "mirage-off"
        case ("mirage", "purge"): return "mirage-purge"
        case ("reality", "install"): return "reality-on"
        case ("reality", "stop"): return "reality-off"
        case ("reality", "purge"): return "reality-purge"
        case ("https", "install"): return "https-on"
        case ("https", "stop"): return "https-off"
        case ("https", "purge"): return "https-purge"
        case ("hy2", "install"): return "hy2-on"
        case ("hy2", "stop"): return "hy2-off"
        case ("hy2", "purge"): return "hy2-purge"
        case ("grpc", "install"): return "grpc-on"
        case ("grpc", "stop"): return "grpc-off"
        case ("grpc", "purge"): return "grpc-purge"
        case ("ss2022", "install"): return "ss2022-on"
        case ("ss2022", "stop"): return "ss2022-off"
        case ("ss2022", "purge"): return "ss2022-purge"
        default: return proto
        }
    }

    private func triggerAction(serverID: String, action: String) {
        Task {
            do {
                let probe = try await store.probeFingerprint(id: serverID)
                if probe.pinned.isEmpty {
                    pendingActionServerID = serverID
                    pendingActionName = action
                    pendingFingerprint = probe.fingerprint
                    showingFingerprintAlert = true
                } else {
                    await store.runServerAction(id: serverID, action: action)
                }
            } catch {
                store.bannerMessage = error.localizedDescription
                store.bannerIsError = true
            }
        }
    }
}
