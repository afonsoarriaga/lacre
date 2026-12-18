// The website's link preview, website/images/og.png (1200 × 630): the app icon, the name and the
// tagline. Run: swift scripts/make-og-image.swift
import AppKit

let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
let iconURL = root.appending(path: "apple/Lacre/Assets.xcassets/AppIcon.appiconset/icon_512x512@2x.png")
let outURL = root.appending(path: "website/images/og.png")

let width = 1200, height = 630
guard let icon = NSImage(contentsOf: iconURL),
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: width, pixelsHigh: height, bitsPerSample: 8, samplesPerPixel: 4,
        hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)
else { fatalError("can't read \(iconURL.path)") }

NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

// Background: the site's light paper colour.
NSColor(srgbRed: 0xfa / 255, green: 0xf7 / 255, blue: 0xf2 / 255, alpha: 1).setFill()
NSRect(x: 0, y: 0, width: width, height: height).fill()

// Icon on the left, with a soft shadow.
let shadow = NSShadow()
shadow.shadowColor = NSColor(white: 0, alpha: 0.16)
shadow.shadowBlurRadius = 24
shadow.shadowOffset = NSSize(width: 0, height: -8)
NSGraphicsContext.saveGraphicsState()
shadow.set()
icon.draw(in: NSRect(x: 96, y: 155, width: 340, height: 340))
NSGraphicsContext.restoreGraphicsState()

// Name and tagline on the right.
let ink = NSColor(srgbRed: 0x1c / 255, green: 0x1a / 255, blue: 0x17 / 255, alpha: 1)
let soft = NSColor(srgbRed: 0x6b / 255, green: 0x63 / 255, blue: 0x5b / 255, alpha: 1)
let name = NSAttributedString(
    string: "Lacre", attributes: [.font: NSFont.systemFont(ofSize: 112, weight: .bold), .foregroundColor: ink])
name.draw(at: NSPoint(x: 500, y: 330))
let tagline = NSAttributedString(
    string: "OpenPGP for your Mac.\nWorks with YubiKey and Apple Mail.",
    attributes: [.font: NSFont.systemFont(ofSize: 40, weight: .regular), .foregroundColor: soft])
tagline.draw(in: NSRect(x: 503, y: 180, width: 680, height: 130))

NSGraphicsContext.restoreGraphicsState()
guard let png = rep.representation(using: .png, properties: [:]) else { fatalError("can't encode") }
try png.write(to: outURL)
print("wrote \(outURL.path)")
