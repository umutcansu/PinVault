// swift-tools-version: 6.0
//
// Alamofire and Kingfisher over PinVault's trust decision. Not a product of
// PinVault (the library has no third-party dependencies): each source file
// here is meant to be copied into an app, and the README shows the same code.
// The tests (Tests/, run inside the small host app of project.yml so the
// Keychain works) go against the repo's demo-server on an iOS simulator:
// see README.md.

import PackageDescription

let package = Package(
    name: "PinVaultNetworkLibraries",
    platforms: [.iOS(.v14), .macOS(.v13)],
    products: [
        .library(name: "PinVaultAlamofire", targets: ["PinVaultAlamofire"]),
        .library(name: "PinVaultKingfisher", targets: ["PinVaultKingfisher"]),
        // For the host app and its tests (project.yml): one dynamic library, so
        // the app and the test bundle share one PinVault, Alamofire and Kingfisher.
        .library(name: "PinVaultNetworkLibrariesDynamic", type: .dynamic, targets: ["PinVaultAlamofire", "PinVaultKingfisher"]),
    ],
    dependencies: [
        .package(name: "PinVault", path: "../.."),
        .package(url: "https://github.com/Alamofire/Alamofire.git", from: "5.10.0"),
        .package(url: "https://github.com/onevcat/Kingfisher.git", from: "8.0.0"),
    ],
    targets: [
        // The budget of both files' recovery; copied into an app together with either.
        .target(
            name: "PinVaultRecoveryGate",
            dependencies: [.product(name: "PinVault", package: "PinVault")]
        ),
        .target(
            name: "PinVaultAlamofire",
            dependencies: [.product(name: "PinVault", package: "PinVault"), "PinVaultRecoveryGate", "Alamofire"]
        ),
        .target(
            name: "PinVaultKingfisher",
            dependencies: [.product(name: "PinVault", package: "PinVault"), "PinVaultRecoveryGate", "Kingfisher"]
        ),
        // `swift test` on the Mac: the gate's rules with a fetch and a clock of the test's own.
        .testTarget(name: "PinVaultRecoveryGateTests", dependencies: ["PinVaultRecoveryGate"]),
    ]
)
