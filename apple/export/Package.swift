// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AppArmorX",
    platforms: [
        .iOS(.v15),
    ],
    products: [
        .library(
            name: "AppArmorX",
            targets: ["AppArmorX"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "AppArmorXCore",
            path: "build/XCFrameworks/release/AppArmorXCore.xcframework"
        ),
        .target(
            name: "AppArmorX",
            dependencies: ["AppArmorXCore"],
            path: "Sources/AppArmorX"
        ),
        .testTarget(
            name: "AppArmorXTests",
            dependencies: ["AppArmorX"],
            path: "Tests/AppArmorXTests"
        ),
    ]
)
