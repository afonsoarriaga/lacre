// Trims a screenshot's empty bottom (rows the colour of its last row), keeping a margin.
// Usage: swift scripts/trim-bottom.swift <png> <margin in pixels>
import AppKit

let path = CommandLine.arguments[1]
let margin = Int(CommandLine.arguments[2]) ?? 48
guard let image = NSImage(contentsOfFile: path), let rep = image.representations.first as? NSBitmapImageRep,
    let cg = rep.cgImage
else { exit(1) }
let width = cg.width, height = cg.height
let background = rep.colorAt(x: width / 2, y: height - 1)
func same(_ a: NSColor?, _ b: NSColor?) -> Bool {
    guard let a = a?.usingColorSpace(.deviceRGB), let b = b?.usingColorSpace(.deviceRGB) else { return false }
    return abs(a.redComponent - b.redComponent) + abs(a.greenComponent - b.greenComponent) + abs(a.blueComponent - b.blueComponent) < 0.02
}
var last = height - 1
// From the bottom up, the first row with anything on it (sampled every 4 pixels, past the edges).
search: while last > 0 {
    for x in stride(from: 40, to: width - 40, by: 4) where !same(rep.colorAt(x: x, y: last), background) { break search }
    last -= 1
}
let keep = min(height, last + 1 + margin)
guard keep < height, let cropped = cg.cropping(to: CGRect(x: 0, y: 0, width: width, height: keep)) else { exit(0) }
let out = NSBitmapImageRep(cgImage: cropped)
try out.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: path))
print("\(path): \(height) → \(keep)")
