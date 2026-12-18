// The Mac App Store screenshots (2880×1800, the size Apple asks for): each of the website's
// light pictures on Lacre's paper colour, with a caption above. No new pictures are taken; run
// scripts/site-screenshots.sh first if the app changed.
// Usage: swift scripts/appstore-screenshots.swift <output folder>
import AppKit
import CoreText

let shots: [(file: String, caption: String)] = [
    ("read-light.png", "Decrypt anything. See who signed it."),
    ("mail-light.png", "Works with Apple Mail."),
    ("compose-light.png", "Signed and encrypted, for them and for you."),
    ("contacts-light.png", "Keys found by email. Verified once."),
    ("key-light.png", "Your key stays on your YubiKey."),
]
let width = 2880, height = 1800
let paper = CGColor(red: 0xf7 / 255, green: 0xf3 / 255, blue: 0xec / 255, alpha: 1)
let ink = NSColor(red: 0x1c / 255, green: 0x1a / 255, blue: 0x17 / 255, alpha: 1)

let out = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
let images = URL(fileURLWithPath: "website/images", isDirectory: true)

for (index, shot) in shots.enumerated() {
    guard let source = NSImage(contentsOf: images.appending(path: shot.file))?
        .cgImage(forProposedRect: nil, context: nil, hints: nil)
    else { fatalError("Can't read \(shot.file)") }
    // My Key is as tall as its page: only its top, down to the end of the Expires row.
    let picture = source.height > source.width ? source.cropping(to: CGRect(x: 0, y: 0, width: source.width, height: source.width * 1090 / 1600))! : source

    let context = CGContext(
        data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
        space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    context.setFillColor(paper)
    context.fill(CGRect(x: 0, y: 0, width: width, height: height))

    // The caption, centred near the top, in the website's serif.
    let font = NSFont(descriptor: NSFont.systemFont(ofSize: 88, weight: .bold).fontDescriptor.withDesign(.serif)!, size: 88)!
    let paragraph = NSMutableParagraphStyle()
    paragraph.alignment = .center
    let text = NSAttributedString(string: shot.caption, attributes: [.font: font, .foregroundColor: ink, .paragraphStyle: paragraph, .kern: -1.5])
    let frame = CTFramesetterCreateFrame(
        CTFramesetterCreateWithAttributedString(text), CFRange(location: 0, length: 0),
        CGPath(rect: CGRect(x: 160, y: height - 300, width: width - 320, height: 160), transform: nil), nil)
    CTFrameDraw(frame, context)

    // The picture below it, as large as fits, with rounded corners and a soft shadow.
    let box = CGRect(x: 0, y: 90, width: width, height: height - 300 - 90 - 40)
    let scale = min(box.width * 0.86 / CGFloat(picture.width), box.height / CGFloat(picture.height))
    let size = CGSize(width: CGFloat(picture.width) * scale, height: CGFloat(picture.height) * scale)
    let rect = CGRect(x: (CGFloat(width) - size.width) / 2, y: box.minY + (box.height - size.height) / 2, width: size.width, height: size.height)
    let rounded = CGPath(roundedRect: rect, cornerWidth: 28, cornerHeight: 28, transform: nil)
    // Mail's picture is a whole window with its own shadow, on a clear background: as it is.
    if picture.alphaInfo != .none && picture.alphaInfo != .noneSkipLast && picture.alphaInfo != .noneSkipFirst {
        context.draw(picture, in: rect)
    } else {
    context.saveGState()
    context.setShadow(offset: CGSize(width: 0, height: -24), blur: 70, color: CGColor(red: 0.24, green: 0.16, blue: 0.08, alpha: 0.28))
    context.addPath(rounded)
    context.setFillColor(CGColor(gray: 1, alpha: 1))
    context.fillPath()
    context.restoreGState()
    context.saveGState()
    context.addPath(rounded)
    context.clip()
    context.draw(picture, in: rect)
    context.restoreGState()
    }

    let file = out.appending(path: "\(index + 1)-\(shot.file.replacingOccurrences(of: "-light", with: ""))")
    let destination = CGImageDestinationCreateWithURL(file as CFURL, "public.png" as CFString, 1, nil)!
    CGImageDestinationAddImage(destination, context.makeImage()!, nil)
    guard CGImageDestinationFinalize(destination) else { fatalError("Can't write \(file.path)") }
    print(file.path)
}
