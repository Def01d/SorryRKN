import SwiftUI
import AppKit

struct ExclusionsView: View {
    @ObservedObject var store: AppStore

    @State private var search: String = ""
    @State private var onlyRunning: Bool = false
    @State private var excludedList: [String] = []
    @State private var directDomainsText: String = ""
    @State private var initialized: Bool = false

    private var killSwitchSet: Set<String> {
        Set(store.snapshot.config.safeKillSwitchApps.map { $0.lowercased() })
    }

    private var availableApps: [MacAppItem] {
        let exSet = Set(excludedList.map { $0.lowercased() })
        return store.apps.filter { app in
            if app.system { return false }
            if exSet.contains(app.entry.lowercased()) { return false }
            if onlyRunning && !app.running { return false }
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
                HStack(alignment: .top, spacing: 16) {
                    SectionCard(title: "Приложения на Mac", subtitle: "Выберите программы, которым нужен прямой выход в сеть в обход VPN") {
                        VStack(spacing: 10) {
                            HStack {
                                TextField("Поиск…", text: $search)
                                    .textFieldStyle(.roundedBorder)
                                Toggle("Запущенные", isOn: $onlyRunning)
                                    .toggleStyle(.checkbox)
                                    .font(.caption)
                                Button("Выбрать .app…") {
                                    pickAppFile()
                                }
                            }
                            List(availableApps) { app in
                                HStack(spacing: 10) {
                                    Image(nsImage: appIconForEntry(app.entry))
                                        .resizable()
                                        .frame(width: 22, height: 22)
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(app.name).fontWeight(.medium)
                                        Text(app.entry).font(.caption2).foregroundColor(SRKNTheme.textMuted).lineLimit(1)
                                    }
                                    Spacer()
                                    Button {
                                        addEntry(app.entry)
                                    } label: {
                                        Image(systemName: "plus.circle.fill").foregroundColor(SRKNTheme.blue)
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .frame(height: 250)
                        }
                    }

                    SectionCard(title: "В исключениях (\(excludedList.count))", subtitle: "Работают напрямую, если не добавлены в Kill Switch") {
                        VStack(spacing: 10) {
                            List {
                                ForEach(excludedList, id: \.self) { entry in
                                    HStack(spacing: 10) {
                                        Image(nsImage: appIconForEntry(entry))
                                            .resizable()
                                            .frame(width: 22, height: 22)
                                        VStack(alignment: .leading, spacing: 1) {
                                            Text((entry as NSString).lastPathComponent).fontWeight(.medium)
                                            Text(entry).font(.caption2).foregroundColor(SRKNTheme.textMuted).lineLimit(1)
                                        }
                                        Spacer()
                                        if killSwitchSet.contains(entry.lowercased()) {
                                            Text("В Kill Switch")
                                                .font(.caption2.weight(.semibold))
                                                .foregroundColor(SRKNTheme.amber)
                                        }
                                        Button {
                                            excludedList.removeAll { $0 == entry }
                                        } label: {
                                            Image(systemName: "trash").foregroundColor(SRKNTheme.red)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                            .frame(height: 250)
                        }
                    }
                }

                SectionCard(title: "Домены напрямую (без VPN)", subtitle: "По одному домену на строке — трафик и DNS на эти домены идут в обход туннеля") {
                    TextEditor(text: $directDomainsText)
                        .font(.system(.caption, design: .monospaced))
                        .frame(height: 110)
                        .padding(6)
                        .background(SRKNTheme.bgElevated)
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(SRKNTheme.border, lineWidth: 1))
                        .cornerRadius(8)

                    HStack {
                        Spacer()
                        Button("Сохранить исключения и домены") {
                            let domains = directDomainsText
                                .components(separatedBy: .newlines)
                                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                                .filter { !$0.isEmpty }
                            Task {
                                await store.saveConfig(excludedApps: excludedList, directDomains: domains)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(SRKNTheme.green)
                        .disabled(store.busy)
                    }
                }
            }
            .padding(20)
        }
        .onAppear {
            if !initialized {
                excludedList = store.snapshot.config.safeExcludedApps
                directDomainsText = store.snapshot.config.safeDirectDomains.joined(separator: "\n")
                initialized = true
            }
        }
    }

    private func addEntry(_ entry: String) {
        if !excludedList.contains(where: { $0.caseInsensitiveCompare(entry) == .orderedSame }) {
            excludedList.append(entry)
            excludedList.sort { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
        }
    }

    private func pickAppFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        panel.treatsFilePackagesAsDirectories = false
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        if panel.runModal() == .OK {
            for url in panel.urls {
                addEntry(url.path)
            }
        }
    }
}
