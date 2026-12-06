// Drive the published application through WindowServer and inspect its rendered pixels.
import AppKit
import Vision

struct VerificationError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

let pid = Int32(CommandLine.arguments[1])!
let chinese = CommandLine.arguments[2] == "zh-Hans"
let output = URL(fileURLWithPath: CommandLine.arguments[3], isDirectory: true)

func applicationWindow() throws -> (Int, CGRect) {
    for _ in 0..<60 {
        let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
        for window in windows {
            guard window[kCGWindowOwnerPID as String] as? Int32 == pid,
                  window[kCGWindowLayer as String] as? Int == 0,
                  let id = window[kCGWindowNumber as String] as? Int,
                  let bounds = window[kCGWindowBounds as String] as? [String: CGFloat],
                  let x = bounds["X"], let y = bounds["Y"],
                  let w = bounds["Width"], let h = bounds["Height"], w > 400, h > 400 else { continue }
            return (id, CGRect(x: x, y: y, width: w, height: h))
        }
        if kill(pid, 0) != 0 { break }
        Thread.sleep(forTimeInterval: 0.5)
    }
    throw VerificationError(message: "Packet Explorer did not open a visible window (see application.log).")
}

struct Label {
    let text: String
    let box: CGRect
    var compact: String { text.lowercased().filter { !$0.isWhitespace } }
}

func snapshot(_ name: String, id: Int) throws -> [Label] {
    let png = output.appendingPathComponent(name + ".png")
    let capture = Process()
    capture.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
    capture.arguments = ["-x", "-o", "-l", String(id), png.path]
    try capture.run()
    capture.waitUntilExit()
    guard capture.terminationStatus == 0 else { throw VerificationError(message: "Window screenshot failed.") }

    let request = VNRecognizeTextRequest()
    request.recognitionLevel = .accurate
    request.usesLanguageCorrection = false
    request.recognitionLanguages = chinese ? ["zh-Hans", "en-US"] : ["en-US"]
    request.minimumTextHeight = 0.004
    try VNImageRequestHandler(url: png).perform([request])
    let labels = (request.results ?? []).compactMap { observation -> Label? in
        guard let text = observation.topCandidates(1).first?.string else { return nil }
        return Label(text: text, box: observation.boundingBox)
    }
    try labels.map { $0.text }.joined(separator: "\n").write(to: output.appendingPathComponent(name + ".txt"), atomically: true, encoding: .utf8)
    return labels
}

func click(_ point: CGPoint) {
    for type in [CGEventType.leftMouseDown, .leftMouseUp] {
        CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: point, mouseButton: .left)?.post(tap: .cghidEventTap)
    }
}

func scroll(_ bounds: CGRect) {
    let point = CGPoint(x: bounds.minX + bounds.width * 0.73, y: bounds.minY + bounds.height * 0.7)
    CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: point, mouseButton: .left)?.post(tap: .cghidEventTap)
    let event = CGEvent(scrollWheelEvent2Source: nil, units: .pixel, wheelCount: 1, wheel1: -210, wheel2: 0, wheel3: 0)
    event?.location = point
    event?.post(tap: .cghidEventTap)
    Thread.sleep(forTimeInterval: 0.6)
}

func verify() throws {
    let (id, bounds) = try applicationWindow()
    NSRunningApplication(processIdentifier: pid)?.activate(options: [])
    let heading = chinese ? "记录工作台" : "recordworkbench"
    var labels: [Label] = []
    for _ in 0..<8 {
        Thread.sleep(forTimeInterval: 1)
        labels = try snapshot("capture", id: id)
        if labels.contains(where: { $0.compact.contains(heading) }),
           labels.contains(where: { $0.compact.contains("arp") }) { break }
    }
    guard labels.contains(where: { $0.compact.contains(heading) }),
          labels.contains(where: { $0.compact.contains("arp") }) else {
        throw VerificationError(message: "The localized record workbench and decoded ARP record were not both visible.")
    }

    let target = chinese ? "目标ip" : "targetip"
    var selected = false
    for _ in 0..<12 {
        if !selected, let label = labels.first(where: { $0.compact.contains(target) }) {
            click(CGPoint(x: bounds.minX + label.box.midX * bounds.width,
                          y: bounds.minY + (1 - label.box.midY) * bounds.height))
            Thread.sleep(forTimeInterval: 0.5)
            selected = true
        }
        labels = try snapshot("hex", id: id)
        let text = labels.map { $0.compact }.joined()
        if selected && text.contains("192.0.2.2") && text.contains("0026") && text.contains("0029")
            && text.contains("c0000202") && text.contains("ascii") && text.contains("0020") {
            print("Verified localized PCAP window, hex view and selected ARP target bytes.")
            return
        }
        scroll(bounds)
        labels = try snapshot("details", id: id)
    }
    throw VerificationError(message: "Could not verify the selected target IP and hex view. Inspect the screenshots and OCR.")
}

do { try verify() } catch {
    FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
    exit(1)
}
