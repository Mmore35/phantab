import AppKit
import Foundation

// Keep the bundle script as the only installer. Unpack into a private directory,
// since a downloaded app can be running from a read-only translocated volume.
struct SetupFailure: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

struct Installer {
    let home: URL
    let archive: URL
    var support: URL { home.appendingPathComponent("Library/Application Support") }
    var chrome: URL { support.appendingPathComponent("Google/Chrome") }
    var runtime: URL { support.appendingPathComponent("phantab") }
    var config: URL { runtime.appendingPathComponent("config.json") }
    var program: URL { runtime.appendingPathComponent("bin/phantab") }
    var bridge: URL { runtime.appendingPathComponent("extension") }

    func read(_ url: URL) throws -> [String: Any] {
        guard let info = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
        else { throw SetupFailure(message: "Could not read the local settings.") }
        return info
    }

    func profiles() throws -> [(folder: String, label: String)] {
        let state = try read(chrome.appendingPathComponent("Local State"))
        let profile = state["profile"] as? [String: Any]
        let cache = profile?["info_cache"] as? [String: [String: Any]] ?? [:]
        // Match Chrome's cache against actual children, including custom folders
        // from --profile-directory, without treating cache keys as paths.
        let folders = try FileManager.default.contentsOfDirectory(atPath: chrome.path)
        let foldsCase = (try? chrome.resourceValues(forKeys: [.volumeSupportsCaseSensitiveNamesKey])
            .volumeSupportsCaseSensitiveNames) == false
        return folders.sorted().compactMap { folder in
            // Keep the spelling on disk, as the installer does when saving the binding.
            let entry = cache[folder] ?? (foldsCase ? cache.first {
                folder.caseInsensitiveCompare($0.key) == .orderedSame
            }?.value : nil)
            guard let info = entry,
                  folder.caseInsensitiveCompare("Guest Profile") != .orderedSame,
                  folder.caseInsensitiveCompare("System Profile") != .orderedSame,
                  !folder.unicodeScalars.contains(where: { $0.properties.generalCategory == .control })
            else { return nil }
            let preferences = chrome.appendingPathComponent(folder).appendingPathComponent("Preferences")
            guard (try? preferences.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true
            else { return nil }
            let name = info["name"] as? String ?? "Chrome"
            return (folder, name + " (" + folder + ")")
        }
    }

    func run(_ executable: URL, _ arguments: [String], diagnostic: Bool = false) throws -> Data {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = executable
        process.arguments = arguments
        process.environment = ["HOME": home.path, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                               "TMPDIR": FileManager.default.temporaryDirectory.path,
                               "PHANTAB_RUNTIME": runtime.path]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let output = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            let reason = diagnostic ? "Check the local service and try again." :
                String(decoding: output.suffix(1200), as: UTF8.self)
            throw SetupFailure(message: reason)
        }
        return output
    }

    static let storePage = "https://chromewebstore.google.com/detail/pfkhlgghhmahofkhjapdddkjjbfadlak"

    // The bridge this installation accepts: the Store's, or the folder loaded by hand (also when unset).
    func store() -> Bool { (try? read(config))?["storeBridge"] as? Bool == true }

    // A link given to Chrome's own program opens in the named profile, also when Chrome is already running.
    func openStore(_ folder: String) throws {
        guard let chrome = try read(config)["chromeExecutable"] as? String else { return }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: chrome)
        process.arguments = ["--profile-directory=" + folder, Self.storePage]
        try process.run()
    }

    func install(_ folder: String, several: Bool, chromePath: String? = nil) throws {
        guard !FileManager.default.fileExists(atPath: config.path),
              try profiles().contains(where: { $0.folder == folder }) else {
            throw SetupFailure(message: "Your settings changed. Reopen Setup to check your profile.")
        }
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: temp, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: temp) }
        _ = try run(URL(fileURLWithPath: "/usr/bin/ditto"), ["-x", "-k", archive.path, temp.path])
        let script = temp.appendingPathComponent("phantab-macos-arm64/install.sh")
        var args = [script.path, "--profile", folder]
        if several { args += ["--bridge-source", "unpacked"] }
        if let path = chromePath { args += ["--chrome", path] }
        _ = try run(URL(fileURLWithPath: "/bin/bash"), args)
    }

    func connection(_ folder: String) throws -> String {
        let output = try run(program, ["doctor"], diagnostic: true)
        guard let state = try JSONSerialization.jsonObject(with: output) as? [String: Any],
              state["profile"] as? String == folder else {
            return "Check the Chrome profile and restart the Phantab service."
        }
        if state["staleBridge"] != nil {
            return store() ? "Chrome runs a different version of the extension. Update Phantab and check again."
                : "Reload Phantab in Chrome and check again."
        }
        guard state["connected"] as? Bool == true, state["profileVerified"] as? Bool == true else {
            return store() ? "Open the chosen profile, add Phantab from the Chrome Web Store and check again."
                : "Open the chosen profile and check that the bridge is enabled there."
        }
        return "Connected. Restart your agent and try the first task."
    }
}

func prompt(_ title: String, _ text: String, _ actions: [String], _ accessory: NSView? = nil) -> Int {
    let alert = NSAlert()
    alert.messageText = title
    alert.informativeText = text
    alert.accessoryView = accessory
    for label in actions { alert.addButton(withTitle: label) }
    return alert.runModal().rawValue - NSApplication.ModalResponse.alertFirstButtonReturn.rawValue
}

func copy(_ value: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(value, forType: .string)
}

func setup(_ installer: Installer) throws {
    guard let profiles = try? installer.profiles(), !profiles.isEmpty else {
        throw SetupFailure(message: "Open Google Chrome once in the profile you want, then reopen Setup.")
    }
    let folder: String
    if FileManager.default.fileExists(atPath: installer.config.path) {
        let existing = try installer.read(installer.config)["profileDirectory"] as? String
        guard let bound = profiles.first(where: { $0.folder == existing }),
              FileManager.default.isExecutableFile(atPath: installer.program.path),
              FileManager.default.fileExists(atPath: installer.bridge.appendingPathComponent("manifest.json").path)
        else { throw SetupFailure(message: "Your existing installation needs repair. See the Mac installation guide.") }
        folder = bound.folder
    } else {
        let picker = NSPopUpButton(frame: NSRect(x: 0, y: 34, width: 310, height: 30), pullsDown: false)
        let several = NSButton(checkboxWithTitle: "I use several Chrome profiles", target: nil, action: nil)
        several.frame = NSRect(x: 0, y: 0, width: 310, height: 24)
        let options = NSView(frame: NSRect(x: 0, y: 0, width: 310, height: 64))
        options.addSubview(picker)
        options.addSubview(several)
        picker.addItems(withTitles: profiles.map { $0.label })
        let choice = prompt("Choose your Chrome profile",
            "Agents can act as you on signed-in sites. Setup registers Phantab for this Mac user and configures Claude Code and Codex if its settings exist.",
            ["Install Phantab", "Cancel"], options)
        guard choice == 0 else { return }
        folder = profiles[picker.indexOfSelectedItem].folder
        try installer.install(folder, several: several.state == .on)
    }
    let profile = profiles.first(where: { $0.folder == folder })?.label ?? folder
    let store = installer.store()
    var status = store ? "Open the Chrome Web Store, click Add to Chrome, then Add extension. Come back here and check the connection."
        : "Open chrome://extensions, enable Developer mode and click Load unpacked. Press ⌘⇧G and paste the folder below."
    while true {
        // The same places in both lists, so one switch serves both.
        let choice = prompt("Phantab · " + profile, status + "\n\n" + (store ? Installer.storePage : installer.bridge.path),
            store ? ["Check connection", "Open Chrome Web Store", "Copy Store address", "First task", "Done"]
                : ["Check connection", "Copy folder", "Copy Chrome address", "First task", "Done"])
        switch choice {
        case 1 where store:
            do { try installer.openStore(folder) }
            catch { status = "Could not open Chrome. Copy the Store address into the chosen profile." }
        case 2 where store: copy(Installer.storePage)
        case 0: status = (try? installer.connection(folder)) ?? "Could not verify the install. Check the Mac guide and try again."
        case 1: copy(installer.bridge.path)
        case 2: copy("chrome://extensions")
        case 3:
            let task = "Use Phantab to open example.com and read the page title."
            if prompt("Try a new agent chat", task + "\n\nLook for a Phantab tool call and “Example Domain”.",
                      ["Copy request", "Back"]) == 0 { copy(task) }
        default: return
        }
    }
}

#if SETUP_TEST
// This executable is compiled separately and never packed into the app.
let fixture = Installer(home: URL(fileURLWithPath: CommandLine.arguments[1]),
                        archive: URL(fileURLWithPath: CommandLine.arguments[2]))
let choices = try fixture.profiles()
precondition(choices.map { $0.folder } == ["--Work Space", ".Office", "Default", "Profile 7", "Work"])
precondition(!fixture.store())
precondition(choices.first { $0.folder == "Default" }?.label == "Personal (Default)")
precondition(choices.first { $0.folder == "Work" }?.label == "Office (Work)")
let several = CommandLine.arguments.dropFirst(4).first == "several"
try fixture.install(several ? "--Work Space" : "Default", several: several, chromePath: CommandLine.arguments[3])
let installed = try fixture.read(fixture.config)["profileDirectory"] as? String
let reopened = try fixture.profiles()
precondition(reopened.contains { $0.folder == installed })
precondition(fixture.store() != several, "one profile gets the Store bridge, several the unpacked one")
do {
    try fixture.install("Profile 7", several: several, chromePath: CommandLine.arguments[3])
    fatalError("Setup replaced an existing binding")
} catch is SetupFailure {}
#else
guard let archive = Bundle.main.url(forResource: "bundle", withExtension: "zip") else { exit(1) }
let installer = Installer(home: FileManager.default.homeDirectoryForCurrentUser, archive: archive)
let app = NSApplication.shared
app.setActivationPolicy(.regular)
app.activate(ignoringOtherApps: true)
do { try setup(installer) }
catch { _ = prompt("Setup couldn’t finish", error.localizedDescription, ["Close"]) }
#endif
