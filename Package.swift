// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MvAuth",
    platforms: [
        .iOS(.v17),
        .macOS(.v14)
    ],
    products: [
        .library(name: "MvAuth", targets: ["MvAuth"])
    ],
    targets: [
        .target(name: "MvAuth"),
        .testTarget(name: "MvAuthTests", dependencies: ["MvAuth"])
    ]
)
