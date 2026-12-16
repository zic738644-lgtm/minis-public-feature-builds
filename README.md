# Minis iOS build validation

This independent GPLv3 development patch targets [OpenMinis/OpenMinis](https://github.com/OpenMinis/OpenMinis/tree/91901db77349579890c2449d607a19e93caf5274) at tag `ios-v1.17-beta-build16`. It changes API key write handling, readback checks, error reporting, cloud timestamps, and migration for providers. The upstream build scripts determine the native dependency versions, app version and runtime mode. There are no private signing materials or personal development images here.

The workflow uses GitHub-hosted macOS and Xcode. It applies the patch, checks direct call sites, type-checks the Security adapter, tests the extracted policy with memory-only data, and attempts the upstream unsigned device build. An unsigned archive is for engineering inspection only. A successful build cannot confirm iOS Keychain identity, UI navigation or persistence after restart. Test with synthetic items under an isolated development identity. Do not rely on this branch to recover previous secrets.

For a local build, follow the pinned upstream BUILDING.md. Apply `git apply /path/to/Minis.patch` from the upstream checkout. See the workflow for the specific build invocation. Keep all secrets and local configuration outside this repository.
