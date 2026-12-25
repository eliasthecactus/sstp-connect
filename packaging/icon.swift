// Draws packaging/AppIcon.icns. Run it after a change: swift packaging/icon.swift
import AppKit

let set = FileManager.default.temporaryDirectory.appendingPathComponent("AppIcon.iconset")
try? FileManager.default.removeItem(at: set)
try! FileManager.default.createDirectory(at: set, withIntermediateDirectories: true)

func draw(_ px: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let t = NSAffineTransform()
    t.scale(by: CGFloat(px) / 1024)
    t.concat()
    let plate = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185)
    NSGradient(starting: NSColor(red: 0.16, green: 0.72, blue: 0.55, alpha: 1), ending: NSColor(red: 0.03, green: 0.35, blue: 0.30, alpha: 1))!.draw(in: plate, angle: -90)
    // Three arches, one inside the other: a tunnel.
    for (i, white) in [0.28, 0.55, 1.0].enumerated() {
        let r = 290 - CGFloat(i) * 95
        let arch = NSBezierPath()
        arch.move(to: NSPoint(x: 512 - r, y: 290))
        arch.line(to: NSPoint(x: 512 - r, y: 470))
        arch.appendArc(withCenter: NSPoint(x: 512, y: 470), radius: r, startAngle: 180, endAngle: 0, clockwise: true)
        arch.line(to: NSPoint(x: 512 + r, y: 290))
        arch.lineWidth = 52
        arch.lineCapStyle = .round
        NSColor(white: 1, alpha: white).setStroke()
        arch.stroke()
    }
    return rep.representation(using: .png, properties: [:])!
}

for size in [16, 32, 128, 256, 512] {
    try! draw(size).write(to: set.appendingPathComponent("icon_\(size)x\(size).png"))
    try! draw(size * 2).write(to: set.appendingPathComponent("icon_\(size)x\(size)@2x.png"))
}
let p = Process()
p.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
p.arguments = ["-c", "icns", "-o", "packaging/AppIcon.icns", set.path]
try! p.run()
p.waitUntilExit()
exit(p.terminationStatus)
