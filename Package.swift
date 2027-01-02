// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "paprika",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "paprika", targets: ["paprika"]),
        .library(name: "PaprikaCore", targets: ["PaprikaCore"]),
        .library(name: "PaprikaUI", targets: ["PaprikaUI"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-argument-parser.git", from: "1.7.1"),
    ],
    targets: [
        // ML-DSA-44 for ssh-mldsa44-ed25519 keys: mldsa-native, a git
        // submodule pinned to a release (see Sources/CMLDSA44/VENDORED.md),
        // compiled as one unit by paprika_mldsa44.c.
        .target(
            name: "CMLDSA44",
            exclude: ["mldsa-native", "VENDORED.md", "paprika_mldsa44_config.h"],
            cSettings: [.headerSearchPath(".")]
        ),
        // Records the commit each build comes from. See BuildVersion.
        .plugin(name: "RecordCommit", capability: .buildTool()),
        .target(
            name: "PaprikaCore",
            dependencies: ["CMLDSA44"],
            plugins: ["RecordCommit"]
        ),
        // The approval window. Apart from PaprikaCore so that the agent's
        // protocol and key handling build, and are tested, without AppKit.
        // The logo is compiled in rather than bundled: the agent ships as
        // one binary, with no resource bundle to go missing beside it.
        .target(
            name: "PaprikaUI",
            dependencies: ["PaprikaCore"],
            resources: [
                .embedInCode("Resources/PaprikaLogo.png"),
                .embedInCode("Resources/PaprikaMenu.png"),
            ]
        ),
        .executableTarget(
            name: "paprika",
            dependencies: [
                "PaprikaCore",
                "PaprikaUI",
                .product(name: "ArgumentParser", package: "swift-argument-parser"),
            ],
            path: "Sources/PaprikaCLI"
        ),
        .testTarget(
            name: "PaprikaCoreTests",
            dependencies: ["PaprikaCore"]
        ),
        .testTarget(
            name: "PaprikaUITests",
            dependencies: ["PaprikaUI", "PaprikaCore"]
        ),
    ]
)
