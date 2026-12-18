// swift-tools-version: 6.0
// LacreKit: the Rust core (as an XCFramework) plus its Swift bindings.
// Run scripts/build-xcframework.sh first: it generates Frameworks/ and Sources/LacreCore/Generated/.

import PackageDescription

let package = Package(
    name: "LacreKit",
    platforms: [.macOS("26.0")],
    products: [
        .library(name: "LacreCore", targets: ["LacreCore"])
    ],
    targets: [
        .binaryTarget(
            name: "LacreCoreFFI",
            path: "Frameworks/LacreCoreFFI.xcframework"
        ),
        .target(
            name: "LacreCore",
            dependencies: ["LacreCoreFFI"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "LacreCoreTests",
            dependencies: ["LacreCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
    ]
)
