// Draws Lacre's app icon: a letter closed with a red wax seal (lacre is Portuguese for sealing
// wax), a keyhole pressed into the wax. Flat colours. Writes every macOS size into
// AppIcon.appiconset.
// Usage: swift scripts/make-app-icon.swift apple/Lacre/Assets.xcassets/AppIcon.appiconset
import AppKit

func color(_ hex: UInt32) -> NSColor {
    NSColor(
        srgbRed: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255,
        blue: CGFloat(hex & 0xff) / 255, alpha: 1)
}

// Flat colours: parchment, paper, a fold line, and two shades of sealing wax.
let parchment = color(0xF1E4CC), paper = color(0xFFFFFF), fold = color(0xD9C9AE)
let wax = color(0xB3262D), waxDeep = color(0x8A1B21)

func drawIcon(size: CGFloat) -> NSImage {
    NSImage(size: NSSize(width: size, height: size), flipped: false) { _ in
        let s = size / 1024
        func r(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat) -> NSRect {
            NSRect(x: x * s, y: y * s, width: w * s, height: h * s)
        }
        func p(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: x * s, y: y * s) }
        func circle(_ x: CGFloat, _ y: CGFloat, _ radius: CGFloat) -> NSBezierPath {
            NSBezierPath(ovalIn: r(x - radius, y - radius, radius * 2, radius * 2))
        }

        // macOS icon grid: an 824×824 rounded square, centred, with a soft shadow.
        let tile = r(100, 100, 824, 824)
        let shape = NSBezierPath(roundedRect: tile, xRadius: 185 * s, yRadius: 185 * s)
        NSGraphicsContext.saveGraphicsState()
        let shadow = NSShadow()
        shadow.shadowColor = .black.withAlphaComponent(0.3)
        shadow.shadowOffset = NSSize(width: 0, height: -10 * s)
        shadow.shadowBlurRadius = 24 * s
        shadow.set()
        parchment.setFill()
        shape.fill()
        NSGraphicsContext.restoreGraphicsState()

        // The letter, seen from the back, its flap folded down to the middle.
        paper.setFill()
        NSBezierPath(roundedRect: r(210, 300, 604, 420), xRadius: 26 * s, yRadius: 26 * s).fill()
        let flap = NSBezierPath()
        flap.move(to: p(224, 706))
        flap.line(to: p(512, 486))
        flap.line(to: p(800, 706))
        flap.lineWidth = 14 * s
        flap.lineCapStyle = .round
        flap.lineJoinStyle = .round
        fold.setStroke()
        flap.stroke()

        // The wax seal where the flap meets the letter: a blob with an uneven rim, a pressed
        // ring and a keyhole.
        let centre = (x: CGFloat(512), y: CGFloat(486))
        wax.setFill()
        for i in 0..<11 {
            let angle = CGFloat(i) / 11 * 2 * .pi + 0.3
            let reach: CGFloat = i % 2 == 0 ? 104 : 96
            circle(centre.x + cos(angle) * reach, centre.y + sin(angle) * reach, 42).fill()
        }
        circle(centre.x, centre.y, 128).fill()
        let ring = circle(centre.x, centre.y, 86)
        ring.lineWidth = 12 * s
        waxDeep.setStroke()
        ring.stroke()
        waxDeep.setFill()
        circle(centre.x, centre.y + 20, 30).fill()
        let slot = NSBezierPath()
        slot.move(to: p(centre.x - 13, centre.y + 12))
        slot.line(to: p(centre.x + 13, centre.y + 12))
        slot.line(to: p(centre.x + 20, centre.y - 46))
        slot.line(to: p(centre.x - 20, centre.y - 46))
        slot.close()
        slot.fill()
        return true
    }
}

func png(_ image: NSImage, pixels: Int) -> Data {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8,
        samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
        bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    image.draw(in: NSRect(x: 0, y: 0, width: pixels, height: pixels))
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

let dir = URL(filePath: CommandLine.arguments[1])
var images: [[String: String]] = []
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let pixels = points * scale
        let name = "icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"
        try! png(drawIcon(size: CGFloat(pixels)), pixels: pixels).write(to: dir.appending(path: name))
        images.append(["idiom": "mac", "scale": "\(scale)x", "size": "\(points)x\(points)", "filename": name])
    }
}
let json: [String: Any] = ["images": images, "info": ["author": "xcode", "version": 1]]
try! JSONSerialization.data(withJSONObject: json, options: [.prettyPrinted, .sortedKeys])
    .write(to: dir.appending(path: "Contents.json"))
print("Wrote \(dir.path)")
