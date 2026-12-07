import CoreGraphics
import Foundation

guard CommandLine.arguments.count == 2, let pid = Int(CommandLine.arguments[1]) else { exit(1) }
let deadline = ProcessInfo.processInfo.systemUptime + 15
repeat {
    if let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]],
       let window = windows.first(where: { $0[kCGWindowOwnerPID as String] as? Int == pid && $0[kCGWindowLayer as String] as? Int == 0 }),
       let id = window[kCGWindowNumber as String] as? Int, id > 0 {
        print(id)
        exit(0)
    }
    Thread.sleep(forTimeInterval: 0.2)
} while ProcessInfo.processInfo.systemUptime < deadline
exit(1)
