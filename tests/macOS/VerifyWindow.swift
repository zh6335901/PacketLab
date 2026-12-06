// Drive the published application through WindowServer and inspect its rendered pixels.
import AppKit
import ImageIO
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

// The first ARP frame occupies three rows. Its target IPv4 address starts in
// column 6 of the final row. Check the four highlighted cells in both the hex
// and ASCII areas, and the centers of all 16 byte glyphs two rows above.
func alignedSelection(in url: URL, windowWidth: CGFloat) -> Bool {
    guard let source = CGImageSourceCreateWithURL(url as CFURL, nil),
          let cg = CGImageSourceCreateImageAtIndex(source, 0, nil) else { return false }
    let w = cg.width, h = cg.height, scale = Double(w) / windowWidth
    var pixels = [UInt8](repeating: 0, count: w * h * 4)
    return pixels.withUnsafeMutableBytes { buffer in
        guard let ctx = CGContext(data: buffer.baseAddress, width: w, height: h, bitsPerComponent: 8,
                                  bytesPerRow: w * 4, space: CGColorSpace(name: CGColorSpace.sRGB)!,
                                  bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue) else { return false }
        ctx.draw(cg, in: CGRect(x: 0, y: 0, width: w, height: h))
        let bytes = buffer.bindMemory(to: UInt8.self)
        func accent(_ i: Int) -> Bool {
            abs(Int(bytes[i]) - 118) < 14 && abs(Int(bytes[i + 1]) - 185) < 14 && abs(Int(bytes[i + 2]) - 237) < 14
        }
        for y in stride(from: 0, to: h, by: max(1, Int(scale))) {
            var spans: [Range<Int>] = []
            var x = 0
            while x < w {
                let start = x
                while x < w && accent(4 * (y * w + x)) { x += 1 }
                if start < x {
                    // Adjacent cells can have a one-pixel antialiased seam.
                    if let last = spans.last, start - last.upperBound <= 2 {
                        spans[spans.count - 1] = last.lowerBound..<x
                    } else {
                        spans.append(start..<x)
                    }
                }
                x += 1
            }
            let bands = spans.filter { Double($0.count) >= 20 * scale }
            for (hex, ascii) in zip(bands, bands.dropFirst()) {
                let cell = Double(hex.count) / 4
                guard cell >= 10 * scale, abs(Double(ascii.count) - 25.25 * scale) <= 2 * scale,
                      abs(Double(ascii.lowerBound - hex.lowerBound) - (10 * cell + 42.875 * scale)) <= 5 * scale else { continue }
                let origin = Double(hex.lowerBound) - 6 * cell
                guard origin >= 0, origin + 16 * cell < Double(w) else { continue }
                // Find a scanline through the first row with ink near every cell center.
                for dy in Int(32 * scale)...Int(64 * scale) where y >= dy {
                    let row = y - dy
                    let aligned = (0..<16).allSatisfy { col in
                        let center = Int((origin + (Double(col) + 0.5) * cell).rounded())
                        let radius = max(2, Int(5 * scale))
                        return (max(0, center - radius)...min(w - 1, center + radius)).contains { xx in
                            let i = 4 * (row * w + xx)
                            return bytes[i] > 140 && bytes[i + 1] > 140 && bytes[i + 2] > 140
                        }
                    }
                    if aligned {
                        print("16 byte columns, four selected hex cells and four selected ASCII cells; display scale \(scale)")
                        return true
                    }
                }
            }
        }
        return false
    }
}

func verify() throws {
    let (id, bounds) = try applicationWindow()
    NSRunningApplication(processIdentifier: pid)?.activate(options: [])
    let heading = chinese ? "协议字段" : "protocolfields"
    var labels: [Label] = []
    for _ in 0..<8 {
        Thread.sleep(forTimeInterval: 1)
        labels = try snapshot("capture", id: id)
        if labels.contains(where: { $0.compact.contains(heading) }),
           labels.contains(where: { $0.compact.contains("arp") }) { break }
    }
    guard labels.contains(where: { $0.compact.contains(heading) }),
          labels.contains(where: { $0.compact.contains("arp") }) else {
        throw VerificationError(message: "The localized protocol fields and decoded ARP record were not both visible.")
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
        // Vision can read the zero in C0 as a capital O at the UI's 11-point font size.
        let rawBytes = labels.contains { $0.compact.replacingOccurrences(of: "o", with: "0").filter { $0.isHexDigit }.contains("c0000202") }
        if selected && rawBytes && text.contains("192.0.2.2") && text.contains("0026") && text.contains("0029")
            && text.contains("0020")
            && alignedSelection(in: output.appendingPathComponent("hex.png"), windowWidth: bounds.width) {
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
