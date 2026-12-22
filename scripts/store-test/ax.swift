// Finds a control of a running app by its accessible name and presses it, or lists what is there.
//   swift ax.swift <pid> press|click|find|list <name regex> [seconds]
import AppKit
import ApplicationServices

guard ProcessInfo.processInfo.environment["RUNNER_ENVIRONMENT"] == "github-hosted" else {
    print("Only for a GitHub-hosted runner: this presses buttons in the app it is given."); exit(2)
}
let args = CommandLine.arguments
guard args.count >= 4, let pid = pid_t(args[1]) else { print("usage: ax <pid> press|click|find|list <regex> [seconds]"); exit(2) }
let mode = args[2]
let want = try! NSRegularExpression(pattern: args[3], options: [.caseInsensitive])
let limit = Double(args.count > 4 ? args[4] : "20")!
let end = Date().addingTimeInterval(limit)
let app = AXUIElementCreateApplication(pid)
guard AXIsProcessTrusted() else { print("NOT TRUSTED for Accessibility"); exit(3) }
AXUIElementSetMessagingTimeout(app, 3)
AXUIElementSetAttributeValue(app, "AXManualAccessibility" as CFString, kCFBooleanTrue)
AXUIElementSetAttributeValue(app, "AXEnhancedUserInterface" as CFString, kCFBooleanTrue)

func get(_ e: AXUIElement, _ name: String) -> AnyObject? {
    var v: AnyObject?
    return AXUIElementCopyAttributeValue(e, name as CFString, &v) == .success ? v : nil
}
func label(_ e: AXUIElement) -> String {
    for name in ["AXTitle", "AXDescription", "AXValue"] {
        if let s = get(e, name) as? String, !s.isEmpty { return s }
    }
    return ""
}
func walk(_ e: AXUIElement, _ depth: Int, _ hit: (AXUIElement, String, String) -> Bool) -> Bool {
    if depth > 60 || Date() > end { return false }
    let role = get(e, "AXRole") as? String ?? "?"
    if role == "AXMenuBar" { return false }
    if hit(e, role, label(e)) { return true }
    for c in get(e, "AXChildren") as? [AXUIElement] ?? [] where walk(c, depth + 1, hit) { return true }
    return false
}
repeat {
    var found: AXUIElement?
    _ = walk(app, 0) { e, role, text in
        if mode == "list" { if !text.isEmpty { print(role, text.prefix(120)) }; return false }
        guard ["AXButton", "AXMenuButton", "AXPopUpButton", "AXCheckBox", "AXLink"].contains(role),
            want.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil else { return false }
        print("found", role, text); found = e; return true
    }
    if mode == "list" { exit(0) }
    if let e = found {
        if mode == "find" { exit(0) }
        // Chrome ignores input on an install prompt for a moment after showing it.
        Thread.sleep(forTimeInterval: 2)
        let r = AXUIElementPerformAction(e, "AXPress" as CFString)
        print("press result", r.rawValue); exit(r == .success ? 0 : 4)
    }
    Thread.sleep(forTimeInterval: 0.5)
} while Date() < end
print("not found:", args[3]); exit(1)
