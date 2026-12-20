from pathlib import Path
import hashlib
import re
import subprocess


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


root = Path("upstream")
changes = subprocess.check_output(
    ["git", "diff", "--cached", "--name-only"], cwd=root, text=True
).splitlines()
expected = {
    "deps/build_ish.sh",
    "src/ios/Agent/Chat/AIChatViewModel+ToolDefinitions.swift",
    "src/ios/Views/Chat/AIChatView/Floating/FloatingWindowChrome.swift",
    "src/ios/Views/Chat/AIChatView/Toolbar/ChatToolbarHost.swift",
    "src/ios/Views/ContentView/Support/FoldAvoidance.swift",
    "src/ios/Views/ContentView/Support/ToolbarVisibilityPriority.swift",
    "src/ios/Views/ContentView/Support/VerticalBarProbe.swift",
    "src/ios/Views/Settings/ToolsSettingsView.swift",
    "src/ios/default_mount/usr/local/bin/minis-ccache",
    "src/ios/default_mount/usr/local/bin/minis-device",
    "src/ios/default_mount/usr/local/bin/minis-engineer",
    "src/ios/default_mount/usr/local/bin/minis-engineering-mcp",
    "src/ios/default_mount/usr/local/bin/minis-features",
    "src/ios/default_mount/usr/local/bin/minis-migration",
    "src/ios/default_mount/usr/local/bin/minis-project",
}
require(set(changes) == expected, "unexpected public patch scope")
subprocess.run(["git", "diff", "--cached", "--check"], check=True, cwd=root)

patch = subprocess.check_output(
    ["git", "diff", "--cached", "--binary"], cwd=root
)
for forbidden in (
    b"ProviderKeychainHelper",
    b"SecItemAdd(",
    b"SecItemDelete(",
    b"SecItemCopyMatching(",
    b"saveAPIKey(",
    b"/var/minis",
    b"/var/mobile",
    b"BEGIN PRIVATE KEY",
):
    require(forbidden not in patch, "forbidden content in public patch: " + forbidden.decode())

settings = (root / "src/ios/Views/Settings/ToolsSettingsView.swift").read_text()
for key in (
    "engineering.diagnostics.enabled",
    "engineering.build.enabled",
    "engineering.cache.enabled",
    "engineering.migration.enabled",
    "engineering.mcp.enabled",
    "engineering.device.enabled",
):
    require('@AppStorage("' + key + '")' in settings, "missing persistent switch " + key)
require("stateVerified" in settings and ".disabled(busy || !stateVerified)" in settings,
        "switches are not fail-closed before verification")

expected_hashes = {
    "minis-engineer": "c09cc450c125bc8ce0dd524b55cf2fa0348b3cdd0ed7c4f36ee494f48415f541",
    "minis-project": "5ffc9a2b13a57dbe25a74026e215f24b3c3e672fbbc406a4981c57c01b254eee",
    "minis-migration": "d1ed3ededcb8db20b173d6e312e323a716131521aaa362a7c3c099429e4b3e8d",
}
for name, expected_hash in expected_hashes.items():
    path = root / "src/ios/default_mount/usr/local/bin" / name
    require(path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == expected_hash,
            "tool fingerprint mismatch: " + name)

for name in (
    "minis-ccache",
    "minis-device",
    "minis-engineer",
    "minis-engineering-mcp",
    "minis-features",
    "minis-migration",
    "minis-project",
):
    path = root / "src/ios/default_mount/usr/local/bin" / name
    text = path.read_bytes()
    require(b"/var/minis" not in text and b"/var/mobile" not in text,
            "private path in newly bundled helper: " + path.name)

device_tool=(root/'src/ios/default_mount/usr/local/bin/minis-device').read_text()
for token in ('MINIS_DEVICE_IDENTITY_FILE','MINIS_DEVICE_KNOWN_HOSTS','StrictHostKeyChecking=yes','PasswordAuthentication=no'):
    require(token in device_tool,'missing strict configurable device SSH contract: '+token)
mcp_tool=(root/'src/ios/default_mount/usr/local/bin/minis-engineering-mcp').read_text()
for token in ('def request_id(q):','-32602','-32700','Internal error'):
    require(token in mcp_tool,'missing JSON-RPC error contract: '+token)
workflow_path=Path(__file__).resolve().with_name('minis-ios.yml')
if not workflow_path.exists():workflow_path=Path(__file__).resolve().parent/'.github'/'workflows'/'minis-ios.yml'
workflow=workflow_path.read_text()
require("MINIS_JIT_EMIT: 'true'" in workflow,'CI is not explicitly configured for emitted JIT code')
require('8a61cd5d3a6e226d6a56cfd556123b8658225f69' in workflow,'iSH submodule is not pinned')
print('Verified public scope:', len(changes), 'paths; strict SSH, JSON-RPC, and JIT build contracts PASS')
