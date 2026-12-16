# Minis iOS public development build

This public branch targets the upstream `ios-v1.17-beta-build16` source at commit `91901db77349579890c2449d607a19e93caf5274`.

The patch contains only the Minis development-tool surface:

- persistent native SwiftUI switches for engineering diagnostics, manual builds, cache, migration checks, read-only MCP, and read-only device diagnostics;
- local `minis-engineer`, `minis-project`, `minis-migration`, `minis-features`, `minis-ccache`, `minis-device`, and `minis-engineering-mcp` helpers;
- AI tool-routing guidance for the engineering helpers;
- iSH JIT emission configuration and pre-iOS-27 SDK compatibility guards.

It does **not** change the provider Keychain/API-key implementation, include user IPA/backup data, or contain signing materials. The CI workflow applies the patch to a clean public upstream checkout, verifies the exact path scope, runs syntax and scope checks, and attempts an unsigned iOS device build on GitHub-hosted macOS with Xcode.

An unsigned archive is for engineering inspection only. A successful CI run does not prove signing, installation, Keychain behavior, device startup, JIT execution, or persistence after an app restart. Do not use this branch to recover credentials. Follow the pinned upstream `BUILDING.md` for local work and keep secrets and local configuration outside this repository.
