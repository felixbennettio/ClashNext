import Foundation
import SwiftUI

#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

struct InstrumentPalette: Sendable {
    let isDark: Bool

    var canvas: Color {
        isDark ? Self.hex(0x0D, 0x11, 0x17) : Self.hex(0xF4, 0xF6, 0xFA)
    }

    var plane: Color {
        isDark ? Self.hex(0x16, 0x1C, 0x26) : Self.hex(0xFF, 0xFF, 0xFF)
    }

    var recessed: Color {
        isDark ? Self.hex(0x11, 0x16, 0x1F) : Self.hex(0xED, 0xF1, 0xF7)
    }

    var hairline: Color {
        isDark ? Self.hex(0x23, 0x2B, 0x38) : Self.hex(0xE2, 0xE8, 0xF0)
    }

    var inkPrimary: Color {
        isDark ? Self.hex(0xF1, 0xF5, 0xF9) : Self.hex(0x0F, 0x17, 0x2A)
    }

    var inkSecondary: Color {
        isDark ? Self.hex(0x94, 0xA3, 0xB8) : Self.hex(0x47, 0x55, 0x69)
    }

    var inkMuted: Color {
        isDark ? Self.hex(0x64, 0x74, 0x8B) : Self.hex(0x64, 0x74, 0x8B)
    }

    // Semantic status tokens (Precision Signal Instrument specification)
    static let healthy = hex(0x0E, 0x9F, 0x6E)   // #0E9F6E
    static let degraded = hex(0xD9, 0x77, 0x06)  // #D97706
    static let blocked = hex(0xE1, 0x1D, 0x48)   // #E11D48
    static let focus = hex(0x25, 0x63, 0xEB)     // #2563EB

    private static func hex(_ r: UInt8, _ g: UInt8, _ b: UInt8) -> Color {
        Color(.sRGB, red: Double(r) / 255.0, green: Double(g) / 255.0, blue: Double(b) / 255.0, opacity: 1.0)
    }
}

enum SignalTone: Sendable {
    case neutral
    case healthy
    case degraded
    case blocked
    case focus

    func color(in palette: InstrumentPalette) -> Color {
        switch self {
        case .neutral: palette.inkSecondary
        case .healthy: InstrumentPalette.healthy
        case .degraded: InstrumentPalette.degraded
        case .blocked: InstrumentPalette.blocked
        case .focus: InstrumentPalette.focus
        }
    }
}

enum InstrumentFormat {
    static func rate(_ bytesPerSec: UInt64?) -> String {
        guard let bytesPerSec else { return "—" }
        if bytesPerSec == 0 { return "0 B/s" }
        let units = ["B/s", "KB/s", "MB/s", "GB/s"]
        var value = Double(bytesPerSec)
        var idx = 0
        while value >= 1024.0 && idx < units.count - 1 {
            value /= 1024.0
            idx += 1
        }
        if idx == 0 {
            return "\(bytesPerSec) B/s"
        }
        return String(format: "%.1f %@", value, units[idx])
    }

    static func bytes(_ total: UInt64?) -> String {
        guard let total else { return "—" }
        if total == 0 { return "0 B" }
        let units = ["B", "KB", "MB", "GB", "TB"]
        var value = Double(total)
        var idx = 0
        while value >= 1024.0 && idx < units.count - 1 {
            value /= 1024.0
            idx += 1
        }
        if idx == 0 {
            return "\(total) B"
        }
        return String(format: "%.2f %@", value, units[idx])
    }

    static func rtt(_ ms: UInt64?) -> String {
        guard let ms else { return "—" }
        return "\(ms) ms"
    }

    static func rttTone(_ ms: UInt64?, healthy: Bool?) -> SignalTone {
        if healthy == false { return .blocked }
        guard let ms else { return healthy == true ? .healthy : .neutral }
        if ms < 80 { return .healthy }
        if ms <= 180 { return .degraded }
        return .blocked
    }

    @MainActor
    static func copyToClipboard(_ text: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = text
        #endif
    }
}

@MainActor
struct InstrumentPlane<Content: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    var recessed = false
    var padding: CGFloat = 14
    @ViewBuilder let content: () -> Content

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(alignment: .leading, spacing: 10, content: content)
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(recessed ? palette.recessed : palette.plane)
            .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
            .shadow(color: .black.opacity(palette.isDark ? 0 : 0.045), radius: 5, y: 2)
            .overlay(
                RoundedRectangle(cornerRadius: 15, style: .continuous)
                    .strokeBorder(palette.hairline, lineWidth: 1)
            )
    }
}

@MainActor
struct InstrumentBadge: View {
    @Environment(\.colorScheme) private var colorScheme
    let label: String
    let tone: SignalTone
    var showDot = true

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        let accent = tone.color(in: palette)
        HStack(spacing: 5) {
            if showDot {
                Circle()
                    .fill(accent)
                    .frame(width: 6, height: 6)
            }
            Text(label)
                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(tone == .neutral ? palette.inkSecondary : accent)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(palette.recessed)
        .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 5, style: .continuous)
                .strokeBorder(tone == .neutral ? palette.hairline : accent.opacity(0.35), lineWidth: 1)
        )
    }
}

@MainActor
struct SignalWaveformView: View {
    @Environment(\.colorScheme) private var colorScheme
    let samples: [TrafficSampleV2]
    let filterPeaksOnly: Bool

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        let history = samples.suffix(60)
        let peak = history.map { max($0.up_bps, $0.down_bps) }.max() ?? 0
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("实时速率")
                Spacer()
                Text("↑ 上传").foregroundStyle(InstrumentPalette.healthy)
                Text("↓ 下载").foregroundStyle(InstrumentPalette.focus)
            }
            .font(.caption)
            if history.isEmpty {
                Text("等待流量采样").font(.caption).foregroundStyle(palette.inkSecondary)
            } else {
                Canvas { context, size in
                    func plot(_ values: [UInt64], color: Color) {
                        var line = Path()
                        for (index, value) in values.enumerated() {
                            let ratio = CGFloat(value) / CGFloat(max(1, peak))
                            let x = CGFloat(index) / CGFloat(max(1, values.count - 1)) * size.width
                            let y = size.height - 2 - ((filterPeaksOnly && ratio < 0.25) ? 0 : ratio) * (size.height - 4)
                            let point = CGPoint(x: x, y: y)
                            if index == 0 { line.move(to: point) } else { line.addLine(to: point) }
                            if values.count == 1 {
                                context.fill(Path(ellipseIn: CGRect(x: x, y: y - 2, width: 4, height: 4)), with: .color(color))
                            }
                        }
                        context.stroke(line, with: .color(color), lineWidth: 2)
                    }
                    plot(history.map(\.down_bps), color: InstrumentPalette.focus)
                    plot(history.map(\.up_bps), color: InstrumentPalette.healthy)
                }
                .frame(height: 50)
                .accessibilityLabel("流量峰值 \(InstrumentFormat.rate(peak))")
            }
        }
        .padding(10)
        .background(palette.recessed, in: RoundedRectangle(cornerRadius: 10))
    }
}

enum ClientAppearance: String, CaseIterable {
    case system = "跟随系统"
    case light = "浅色"
    case dark = "深色"

    var scheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}

enum ClientAccent: String, CaseIterable {
    case blue = "蓝色"
    case teal = "青色"
    case purple = "紫色"

    var color: Color {
        switch self {
        case .blue: .blue
        case .teal: .teal
        case .purple: .purple
        }
    }
}
