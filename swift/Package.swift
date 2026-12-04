// swift-tools-version: 6.1
import PackageDescription
import Foundation

let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let rustLibDir = packageDir + "/../rust/target/release"
let rustDebugLibDir = packageDir + "/../rust/target/debug"
let selectedRustLibDir: String = {
    if FileManager.default.fileExists(atPath: rustLibDir + "/libstream_client_core.a") {
        return rustLibDir
    }
    return rustDebugLibDir
}()

let opusLinkerFlags: [String] = {
    var candidates: [String] = []
    if let envDir = ProcessInfo.processInfo.environment["OPUS_LIB_DIR"], !envDir.isEmpty {
        candidates.append(envDir)
    }
    candidates.append(contentsOf: [
        "/opt/homebrew/opt/opus/lib",
        "/usr/local/opt/opus/lib",
        "/opt/homebrew/lib",
        "/usr/local/lib",
    ])
    for dir in candidates {
        let staticLib = dir + "/libopus.a"
        if FileManager.default.fileExists(atPath: staticLib) {
            return [staticLib]
        }
    }
    return ["-L/opt/homebrew/lib", "-L/usr/local/lib", "-lopus"]
}()

let package = Package(
    name: "StreamClient",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "StreamClientKit", targets: ["StreamClientKit"]),
        .executable(name: "StreamClientApp", targets: ["StreamClientApp"]),
    ],
    targets: [
        .target(
            name: "CStreamClientCore",
            path: "Sources/CStreamClientCore",
            publicHeadersPath: "include"
        ),
        .target(
            name: "StreamClientKit",
            dependencies: ["CStreamClientCore"],
            path: "Sources/StreamClientKit",
            linkerSettings: [
                .unsafeFlags(["\(selectedRustLibDir)/libstream_client_core.a"]),
                .unsafeFlags(opusLinkerFlags),
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("Metal"),
                .linkedFramework("MetalKit"),
                .linkedFramework("QuartzCore"),
                .linkedFramework("VideoToolbox"),
                .linkedFramework("CoreMedia"),
                .linkedFramework("CoreVideo"),
                .linkedFramework("CoreAudio"),
                .linkedFramework("AudioToolbox"),
                .linkedFramework("AVFoundation"),
                .linkedFramework("Network"),
                .linkedFramework("Security"),
                .linkedFramework("CryptoKit"),
                .linkedFramework("ApplicationServices"),
                .linkedFramework("Carbon"),
            ]
        ),
        .executableTarget(
            name: "StreamClientApp",
            dependencies: ["StreamClientKit"],
            path: "Sources/StreamClientApp"
        ),
        .executableTarget(
            name: "StreamClientVerify",
            dependencies: ["StreamClientKit"],
            path: "Sources/StreamClientVerify"
        ),
    ]
)
