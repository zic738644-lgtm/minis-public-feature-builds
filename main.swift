import Foundation

// Compiled on the public runner as a small, non-production scope check.
// It never accesses Keychain, user files, signing identities, or device APIs.
let patchURL = URL(fileURLWithPath: "Minis.patch")
let patch = try String(contentsOf: patchURL, encoding: .utf8)
let requiredMarkers = [
    "engineering.diagnostics.enabled",
    "engineering.build.enabled",
    "engineering.cache.enabled",
    "engineering.migration.enabled",
    "engineering.mcp.enabled",
    "engineering.device.enabled",
    "MINIS_JIT_EMIT",
    "MINIS_LEGACY_SDK",
]
for marker in requiredMarkers {
    precondition(patch.contains(marker), "missing public marker: \(marker)")
}
for forbidden in [
    "ProviderKeychainHelper",
    "SecItemAdd(",
    "SecItemDelete(",
    "SecItemCopyMatching(",
    "/var/minis",
    "/var/mobile",
    "BEGIN PRIVATE KEY",
] {
    precondition(!patch.contains(forbidden), "forbidden public marker: \(forbidden)")
}
print("PASS public scope smoke: \(requiredMarkers.count) required markers; no credential write path or signing material")
