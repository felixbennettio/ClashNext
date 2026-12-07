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
        isDark ? Self.hex(0x0D, 0x10, 0x15) : Self.hex(0xF7, 0xF8, 0xFA)
    }

    var plane: Color {
        isDark ? Self.hex(0x15, 0x1A, 0x22) : Self.hex(0xFF, 0xFF, 0xFF)
    }

    var recessed: Color {
        isDark ? Self.hex(0x10, 0x14, 0x1B) : Self.hex(0xF1, 0xF3, 0xF7)
    }

    var hairline: Color {
        isDark ? Self.hex(0x23, 0x2B, 0x38) : Self.hex(0xE5, 0xE8, 0xEE)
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
    static func rate(_ bytesPerSec: UInt64) -> String {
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

    static func bytes(_ total: UInt64) -> String {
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
        if ms <= 180 { return .healthy }
        if ms <= 450 { return .degraded }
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
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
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
        let padded = normalizedSeries()
        let peakBps = padded.map { max($0.up_bps, $0.down_bps) }.max() ?? 0
        let ceiling = max(peakBps, 1024)
        let threshold = filterPeaksOnly ? UInt64(Double(ceiling) * 0.25) : 0

        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("60S TELEMETRY RING")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundStyle(palette.inkMuted)
                Spacer()
                Text("PEAK \(InstrumentFormat.rate(peakBps))")
                    .font(.system(size: 10, weight: .medium, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(palette.inkSecondary)
            }

            GeometryReader { geo in
                let count = max(padded.count, 1)
                let spacing: CGFloat = 2
                let barWidth = max(1.5, (geo.size.width - CGFloat(count - 1) * spacing) / CGFloat(count))
                HStack(alignment: .bottom, spacing: spacing) {
                    ForEach(Array(padded.enumerated()), id: \.offset) { _, sample in
                        let combined = max(sample.down_bps, sample.up_bps)
                        let visibleValue = combined >= threshold ? combined : 0
                        let ratio = min(1.0, CGFloat(visibleValue) / CGFloat(ceiling))
                        let barHeight = max(2.0, ratio * max(geo.size.height, 8))
                        RoundedRectangle(cornerRadius: 1.5, style: .continuous)
                            .fill(
                                visibleValue == 0
                                    ? palette.hairline
                                    : (sample.down_bps >= sample.up_bps
                                        ? InstrumentPalette.focus
                                        : InstrumentPalette.healthy)
                            )
                            .frame(width: barWidth, height: barHeight)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomLeading)
            }
            .frame(height: 36)
        }
        .padding(8)
        .background(palette.recessed)
        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .strokeBorder(palette.hairline, lineWidth: 1)
        )
    }

    private func normalizedSeries() -> [TrafficSampleV2] {
        let targetCount = 48
        if samples.count >= targetCount {
            return Array(samples.suffix(targetCount))
        }
        let padCount = targetCount - samples.count
        let zeros = (0..<padCount).map { idx in
            TrafficSampleV2(unix_sec: UInt64(idx), up_bps: 0, down_bps: 0)
        }
        return zeros + samples
    }
}
