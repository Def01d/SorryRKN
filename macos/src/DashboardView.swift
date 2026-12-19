import SwiftUI

struct DashboardView: View {
    @ObservedObject var store: AppStore
    var openTab: (MainTab) -> Void

    private var tunnel: TunnelStatus { store.snapshot.tunnel }
    private var cfg: AppConfig { store.snapshot.config }

    private var ringColor: Color {
        switch tunnel.state {
        case "verified": return SRKNTheme.green
        case "guard", "switching", "connecting": return SRKNTheme.amber
        case "error": return SRKNTheme.red
        default: return SRKNTheme.textMuted
        }
    }

    private var statusHeadline: String {
        switch tunnel.state {
        case "verified":
            return "VPN подключён"
        case "guard":
            return "Kill Switch блокирует без VPN"
        case "connecting":
            return "Подключение и проверка IP…"
        case "switching":
            return "Переключение под PF-щитом…"
        case "error":
            return "Ошибка туннеля"
        default:
            return "Отключено"
        }
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                HStack(spacing: 16) {
                    SectionCard(title: "Пульт управления", subtitle: "macOS · Sing-box + SRKN-Mirage + Kill Switch") {
                        VStack(spacing: 18) {
                            Button {
                                Task {
                                    if tunnel.vpnConnected {
                                        await store.disconnectVPN()
                                    } else {
                                        await store.connectVPN()
                                    }
                                }
                            } label: {
                                ZStack {
                                    Circle()
                                        .fill(ringColor.opacity(0.12))
                                        .frame(width: 132, height: 132)
                                    Circle()
                                        .stroke(ringColor, lineWidth: 3)
                                        .frame(width: 120, height: 120)
                                    VStack(spacing: 6) {
                                        Image(systemName: tunnel.vpnConnected ? "power.circle.fill" : "power")
                                            .font(.system(size: 34, weight: .semibold))
                                            .foregroundColor(ringColor)
                                        Text(tunnel.vpnConnected ? "Отключить" : "Подключить")
                                            .font(.callout.weight(.semibold))
                                            .foregroundColor(SRKNTheme.textPrimary)
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                            .disabled(store.busy)

                            StatusPill(text: statusHeadline, color: ringColor)

                            if let active = store.snapshot.vault.activeProfile {
                                HStack {
                                    Text("Активный узел:")
                                        .foregroundColor(SRKNTheme.textMuted)
                                    Text(active.Name)
                                        .fontWeight(.semibold)
                                        .foregroundColor(SRKNTheme.textPrimary)
                                }
                                .font(.caption)
                            } else {
                                Button("Добавить сервер или подписку →") {
                                    openTab(.servers)
                                }
                                .buttonStyle(.link)
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                    }

                    VStack(spacing: 12) {
                        SectionCard(title: "Проверка реального IP и щит", subtitle: "Контроль утечек до и во время сессии") {
                            VStack(alignment: .leading, spacing: 10) {
                                HStack {
                                    Text("Реальный IP до VPN")
                                        .foregroundColor(SRKNTheme.textMuted)
                                    Spacer()
                                    Text(tunnel.realIP?.isEmpty == false ? tunnel.realIP! : "—")
                                        .font(.system(.body, design: .monospaced))
                                }
                                HStack {
                                    Text("Проверенный IP туннеля")
                                        .foregroundColor(SRKNTheme.textMuted)
                                    Spacer()
                                    Text(tunnel.vpnExitIP?.isEmpty == false ? tunnel.vpnExitIP! : "—")
                                        .font(.system(.body, design: .monospaced))
                                        .foregroundColor(tunnel.vpnExitIP?.isEmpty == false ? SRKNTheme.green : SRKNTheme.textMuted)
                                }
                                Divider().background(SRKNTheme.border)
                                HStack {
                                    Text("Приложений в Kill Switch:")
                                        .foregroundColor(SRKNTheme.textMuted)
                                    Spacer()
                                    Text("\(cfg.safeKillSwitchApps.count)")
                                        .fontWeight(.semibold)
                                }
                                HStack {
                                    Text("Ядро PF Firewall:")
                                        .foregroundColor(SRKNTheme.textMuted)
                                    Spacer()
                                    StatusPill(
                                        text: tunnel.pfActive ? "PF-щит активен" : "PF-щит в ожидании",
                                        color: tunnel.pfActive ? SRKNTheme.green : SRKNTheme.textMuted
                                    )
                                }
                                HStack {
                                    Text("Системный помощник:")
                                        .foregroundColor(SRKNTheme.textMuted)
                                    Spacer()
                                    Text(store.snapshot.daemonRunning ? "Постоянная служба" : "Ожидает установки")
                                        .font(.caption.weight(.medium))
                                        .foregroundColor(store.snapshot.daemonRunning ? SRKNTheme.green : SRKNTheme.textMuted)
                                }
                                HStack(spacing: 10) {
                                    Button(cfg.killSwitchEnabled == true ? "Выключить щит" : "Включить щит") {
                                        Task {
                                            if cfg.killSwitchEnabled == true {
                                                await store.disarmKillSwitch()
                                            } else {
                                                await store.armKillSwitch()
                                            }
                                        }
                                    }
                                    .disabled(store.busy)

                                    Button("Приложения →") {
                                        openTab(.killSwitch)
                                    }
                                }
                                .padding(.top, 4)
                            }
                            .font(.callout)
                        }

                        SectionCard(title: "Быстрые действия") {
                            HStack(spacing: 10) {
                                Button("Исключения (\(cfg.safeExcludedApps.count))") {
                                    openTab(.exclusions)
                                }
                                .fixedSize()
                                Button("Подписки (\(store.snapshot.vault.safeSources.count))") {
                                    openTab(.subscriptions)
                                }
                                .fixedSize()
                                Spacer()
                                Button("Диагностика") {
                                    Task { await store.exportDiagnostics() }
                                }
                                .fixedSize()
                                .disabled(store.busy)
                            }
                        }
                    }
                }

                if !store.snapshot.vault.safeSources.isEmpty {
                    SectionCard(title: "Выбор узла VPN") {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(Array(store.snapshot.vault.safeSources.enumerated()), id: \.offset) { sIdx, src in
                                Text(src.Name)
                                    .font(.caption.weight(.semibold))
                                    .foregroundColor(SRKNTheme.textMuted)
                                LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 8)], spacing: 8) {
                                    ForEach(Array(src.safeProfiles.enumerated()), id: \.offset) { nIdx, node in
                                        let isSelected = store.snapshot.vault.SelectedSource == sIdx && store.snapshot.vault.SelectedNode == nIdx
                                        Button {
                                            Task { await store.selectNode(source: sIdx, node: nIdx) }
                                        } label: {
                                            HStack {
                                                VStack(alignment: .leading, spacing: 2) {
                                                    Text(node.Name)
                                                        .lineLimit(1)
                                                        .font(.callout.weight(.medium))
                                                    Text(node.ProtocolName.uppercased())
                                                        .font(.caption2)
                                                        .foregroundColor(SRKNTheme.textMuted)
                                                }
                                                Spacer()
                                                if isSelected {
                                                    Image(systemName: "checkmark.circle.fill")
                                                        .foregroundColor(SRKNTheme.green)
                                                }
                                            }
                                            .padding(10)
                                            .background(isSelected ? SRKNTheme.green.opacity(0.12) : SRKNTheme.bgElevated)
                                            .overlay(
                                                RoundedRectangle(cornerRadius: 8)
                                                    .stroke(isSelected ? SRKNTheme.green.opacity(0.5) : SRKNTheme.border, lineWidth: 1)
                                            )
                                            .cornerRadius(8)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                        }
                    }
                }

                SectionCard(title: "Журнал событий", subtitle: "Последние сообщения движка и Kill Switch") {
                    let allLogs = (tunnel.logs ?? []) + (store.snapshot.logs ?? [])
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 4) {
                            ForEach(Array(allLogs.suffix(40).reversed().enumerated()), id: \.offset) { _, line in
                                Text(line)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundColor(SRKNTheme.textMuted)
                                    .textSelection(.enabled)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 130)
                }
            }
            .padding(20)
        }
    }
}
