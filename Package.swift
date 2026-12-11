// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "RemoteSudo",
    platforms: [
        .macOS(.v15),
        .iOS(.v18),
    ],
    products: [
        .executable(name: "kc-secret", targets: ["kc-secret"]),
        .executable(name: "remote-sudo", targets: ["remote-sudo"]),
        .executable(name: "KCSecretMac", targets: ["KCSecretMac"]),
        .library(name: "KcSecretMacRuntime", targets: ["KcSecretMacRuntime"]),
        .library(name: "KcSecretCore", targets: ["KcSecretCore"]),
    ],
    dependencies: [
        .package(path: "Packages/KcSecretShared"),
        .package(path: "Packages/RFBKit"),
        .package(url: "https://github.com/oozoofrog/Swiftail.git", .upToNextMinor(from: "0.1.2")),
    ],
    targets: [
        .target(
            name: "KcSecretMacRuntime",
            dependencies: [
                .product(name: "KcSecretDomain", package: "KcSecretShared"),
                .product(name: "KcSecretCrypto", package: "KcSecretShared"),
                .product(name: "KcSecretStorage", package: "KcSecretShared"),
                .product(name: "KcSecretProtocol", package: "KcSecretShared"),
                .product(name: "RFBKit", package: "RFBKit"),
                .product(name: "Swiftail", package: "Swiftail"),
                .product(name: "SwiftailPairing", package: "Swiftail"),
                .product(name: "SwiftailCertificates", package: "Swiftail"),
                .product(name: "SwiftailLoopback", package: "Swiftail"),
            ]
        ),
        .target(
            name: "KcSecretCore",
            dependencies: [
                .product(name: "KcSecretDomain", package: "KcSecretShared"),
                .product(name: "KcSecretCrypto", package: "KcSecretShared"),
                .product(name: "KcSecretStorage", package: "KcSecretShared"),
                .product(name: "KcSecretProtocol", package: "KcSecretShared"),
                .product(name: "RFBKit", package: "RFBKit"),
                "KcSecretMacRuntime",
            ]
        ),
        .executableTarget(
            name: "kc-secret",
            dependencies: ["KcSecretCore"]
        ),
        .executableTarget(
            name: "remote-sudo",
            dependencies: ["KcSecretCore"]
        ),
        .executableTarget(
            name: "KCSecretMac",
            dependencies: [
                .product(name: "KcSecretAppCore", package: "KcSecretShared"),
                .product(name: "KcSecretDomain", package: "KcSecretShared"),
                .product(name: "KcSecretCrypto", package: "KcSecretShared"),
                .product(name: "KcSecretStorage", package: "KcSecretShared"),
                .product(name: "KcSecretProtocol", package: "KcSecretShared"),
                .product(name: "KcSecretDesign", package: "KcSecretShared"),
                "KcSecretMacRuntime",
            ],
            resources: [
                .process("Resources"),
            ]
        ),
        .testTarget(
            name: "KcSecretCoreTests",
            dependencies: [
                "KcSecretCore",
                .product(name: "KcSecretAppCore", package: "KcSecretShared"),
                .product(name: "KcSecretDomain", package: "KcSecretShared"),
                .product(name: "KcSecretCrypto", package: "KcSecretShared"),
                .product(name: "KcSecretStorage", package: "KcSecretShared"),
                .product(name: "KcSecretProtocol", package: "KcSecretShared"),
                .product(name: "KcSecretDesign", package: "KcSecretShared"),
                "KcSecretMacRuntime",
                .product(name: "RFBKit", package: "RFBKit"),
                .product(name: "SwiftailPairing", package: "Swiftail"),
            ]
        ),
    ]
)
