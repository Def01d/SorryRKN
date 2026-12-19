import SwiftUI
import AppKit

enum SRKNTheme {
    static let bgPrimary = Color(red: 0.043, green: 0.043, blue: 0.051)       // #0B0B0D
    static let bgCard = Color(red: 0.078, green: 0.078, blue: 0.094)          // #141418
    static let bgElevated = Color(red: 0.110, green: 0.110, blue: 0.133)      // #1C1C22
    static let border = Color.white.opacity(0.08)
    static let borderStrong = Color.white.opacity(0.15)
    static let textPrimary = Color(red: 0.96, green: 0.95, blue: 0.96)
    static let textMuted = Color(red: 0.62, green: 0.61, blue: 0.65)
    static let green = Color(red: 0.204, green: 0.827, blue: 0.600)           // #34D399
    static let amber = Color(red: 0.984, green: 0.749, blue: 0.141)           // #FBBF24
    static let red = Color(red: 0.973, green: 0.443, blue: 0.443)             // #F87171
    static let blue = Color(red: 0.376, green: 0.647, blue: 0.980)            // #60A5FA
}

struct SectionCard<Content: View>: View {
    let title: String?
    let subtitle: String?
    @ViewBuilder let content: () -> Content

    init(title: String? = nil, subtitle: String? = nil, @ViewBuilder content: @escaping () -> Content) {
        self.title = title
        self.subtitle = subtitle
        self.content = content
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if title != nil || subtitle != nil {
                VStack(alignment: .leading, spacing: 3) {
                    if let title {
                        Text(title)
                            .font(.headline)
                            .foregroundColor(SRKNTheme.textPrimary)
                    }
                    if let subtitle {
                        Text(subtitle)
                            .font(.caption)
                            .foregroundColor(SRKNTheme.textMuted)
                    }
                }
            }
            content()
        }
        .padding(16)
        .background(SRKNTheme.bgCard)
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(SRKNTheme.border, lineWidth: 1)
        )
        .cornerRadius(12)
    }
}

struct StatusPill: View {
    let text: String
    let color: Color

    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(color)
                .frame(width: 7, height: 7)
            Text(text)
                .font(.caption.weight(.semibold))
                .foregroundColor(color)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(color.opacity(0.14))
        .overlay(
            Capsule().stroke(color.opacity(0.35), lineWidth: 1)
        )
        .clipShape(Capsule())
    }
}

func appIconForEntry(_ entry: String) -> NSImage {
    if entry.hasPrefix("/") && FileManager.default.fileExists(atPath: entry) {
        return NSWorkspace.shared.icon(forFile: entry)
    }
    return NSImage(systemSymbolName: "terminal.fill", accessibilityDescription: entry) ?? NSImage()
}
