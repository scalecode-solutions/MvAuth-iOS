// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "MvAuth",
    platforms: [
        .iOS(.v26),
        .macOS(.v26)
    ],
    products: [
        .library(name: "MvAuth", targets: ["MvAuth"])
    ],
    targets: [
        .target(
            name: "MvAuth",
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "MvAuthTests",
            dependencies: ["MvAuth"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        )
    ]
)
