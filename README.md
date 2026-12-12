# Insulation inline2 source validation

## Product and status

This repository now contains the exact 20 implementation/header files listed in `product-src/SOURCE-MANIFEST.json`, publicly approved by the owner. They are public, forkable source code. The original baseline DEB, existing preferences implementation, maintainer scripts, device logs, crash reports, SDK binaries, credentials, and toolchain binaries are not included.

The `inline2-product-validation` workflow is manual-only. On the pinned Xcode 16.4 macOS runner it builds the two product images twice from the frozen 20-source input: compiler-default pointer ABI and explicit ABI 0. Both outputs must pass a static Objective-C superclass chained-fixup gate. The workflow archives object/IR files, linked bundle/dylib, effective compiler arguments, commands, warnings, raw static reports, and SHA manifests for seven days. Since repository contents and Actions artifacts/logs are public, all included files are intentionally public.

## Link-only SDK declaration

The bundle link uses a 309-byte build-only TAPI stub declaring only `PSViewController` at the real Preferences install-name. It contains no framework implementation or SDK binary; its exact SHA is pinned and mutations are rejected. Strict linking and fatal warnings remain; no broad `dynamic_lookup` fallback is used. This is only for static class-fixup inspection and does not establish runtime framework resolution or installability.

## Safety boundary

The workflow does not code-sign, run either output, package or install a DEB, contact a phone, toggle injection/trust, attach to a process, or restart a device. Failure preserves the artifact evidence and stops; there is no automatic retry. A successful workflow proves only that this frozen source compiles/links under the recorded Xcode environment and that the specific superclass metadata schema matches. It does **not** prove cryptographic PAC authentication at runtime, ABI compatibility beyond the tested metadata, kernel trust, app loading, settings behavior, or physical 120 Hz.

The previous `0.1.43.18+original120.inline2` DEB caused a user-reported boot black screen and remains **withdrawn**. This build is diagnostic validation only and cannot replace or rehabilitate that package. The root cause was observed in the `IRDisplayPolicyObserver` superclass pointer during `libobjc` class registration; this workflow checks class metadata but does not assert the failure is repaired on device.

## Exact workflow

Run `.github/workflows/inline2-product-validation.yml` manually against a specifically reviewed commit. Before dispatch, inspect the commit tree and the 20-file manifest. The workflow is not automatic and does not upload source elsewhere beyond this public repository.
