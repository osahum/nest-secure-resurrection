// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "NestGuardCore",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "NestGuardCore",
            targets: ["NestGuardCore"]
        ),
    ],
    targets: [
        .target(
            name: "NestGuardCore",
            path: "Sources/NestGuardCore"
        ),
        .testTarget(
            name: "NestGuardCoreTests",
            dependencies: ["NestGuardCore"],
            path: "Tests/NestGuardCoreTests"
        ),
    ]
)
