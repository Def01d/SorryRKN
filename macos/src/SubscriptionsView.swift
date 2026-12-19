import SwiftUI

struct SubscriptionsView: View {
    @ObservedObject var store: AppStore

    @State private var subName: String = ""
    @State private var subInput: String = ""

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                SectionCard(
                    title: "Импорт подписки или узла",
                    subtitle: "Поддерживаются HTTPS-подписки, Base64-списки и ссылки mirage://, vless://, hy2://, naive+https://, vmess://, trojan://, ss://"
                ) {
                    VStack(alignment: .leading, spacing: 10) {
                        TextField("Название (необязательно)", text: $subName)
                            .textFieldStyle(.roundedBorder)
                        TextEditor(text: $subInput)
                            .font(.system(.caption, design: .monospaced))
                            .frame(height: 90)
                            .padding(6)
                            .background(SRKNTheme.bgElevated)
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(SRKNTheme.border, lineWidth: 1))
                            .cornerRadius(8)
                        HStack {
                            Spacer()
                            Button("Импортировать") {
                                let name = subName
                                let input = subInput
                                Task {
                                    await store.importSubscription(name: name, input: input)
                                    subName = ""
                                    subInput = ""
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(SRKNTheme.green)
                            .disabled(store.busy || subInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    }
                }

                ForEach(Array(store.snapshot.vault.safeSources.enumerated()), id: \.offset) { sIdx, src in
                    SectionCard(title: src.Name, subtitle: src.URL?.isEmpty == false ? src.URL : "Локальный / управляемый источник") {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Text("Узлов: \(src.safeProfiles.count)")
                                    .font(.caption)
                                    .foregroundColor(SRKNTheme.textMuted)
                                Spacer()
                                if let u = src.URL, !u.isEmpty {
                                    Button("Обновить по HTTPS") {
                                        Task { await store.refreshSource(source: sIdx) }
                                    }
                                    .disabled(store.busy)
                                }
                                if src.ManagedID == nil {
                                    Button("Удалить") {
                                        Task { await store.deleteSource(source: sIdx) }
                                    }
                                    .foregroundColor(SRKNTheme.red)
                                    .disabled(store.busy)
                                }
                            }

                            LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 8)], spacing: 8) {
                                ForEach(Array(src.safeProfiles.enumerated()), id: \.offset) { nIdx, node in
                                    let isSelected = store.snapshot.vault.SelectedSource == sIdx && store.snapshot.vault.SelectedNode == nIdx
                                    HStack {
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(node.Name).lineLimit(1).fontWeight(.medium)
                                            Text(node.ProtocolName.uppercased())
                                                .font(.caption2)
                                                .foregroundColor(SRKNTheme.textMuted)
                                        }
                                        Spacer()
                                        Button(isSelected ? "Выбран" : "Выбрать") {
                                            Task { await store.selectNode(source: sIdx, node: nIdx) }
                                        }
                                        .disabled(isSelected)
                                    }
                                    .padding(10)
                                    .background(isSelected ? SRKNTheme.green.opacity(0.12) : SRKNTheme.bgElevated)
                                    .cornerRadius(8)
                                }
                            }
                        }
                    }
                }
            }
            .padding(20)
        }
    }
}
