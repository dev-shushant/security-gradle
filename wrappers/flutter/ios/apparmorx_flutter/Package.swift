// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "apparmorx_flutter",
    platforms: [
        .iOS(.v15),
    ],
    products: [
        .library(
            name: "apparmorx-flutter",
            targets: ["apparmorx_flutter"]
        ),
    ],
    dependencies: [
        .package(path: "../../../apple/export"),
    ],
    targets: [
        .target(
            name: "apparmorx_flutter",
            dependencies: [
                .product(name: "AppArmorX", package: "export"),
            ],
            path: "Sources/apparmorx_flutter"
        ),
    ]
)
