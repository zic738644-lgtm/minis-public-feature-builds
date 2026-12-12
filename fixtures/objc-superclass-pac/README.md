# Objective-C superclass PAC build probe

This folder contains a newly written generic compiler fixture, not application or tweak source.

The manual GitHub Actions workflow builds two **arm64e iOS 16.0** images with Apple Xcode 16.4 on a macOS runner. It saves the compiler/SDK versions, effective driver arguments, object and LLVM IR, linked images, and static superclass-schema reports. Neither image is loaded or executed. No signing command, device connection, package installation or restart is performed.

The superclass check is deliberately narrow: each non-null superclass pointer must use the authenticated-data key, address diversity and discriminator `0xb5ab` in its actual chained fixup. Unsupported layouts fail closed. An empty class list or missing expected class also fails; removing the fixture classes cannot produce a pass.

The fixture caller additionally requires exactly two non-null `MATCH` rows with the declared inheritance: `MetadataProbeBase` binds the concrete, non-weak `NSObject` import, and `MetadataProbeChild` points to `MetadataProbeBase` in the same image (local rebase or explicitly self-bound import). All superclass import and pointer addends must be zero. A matching authentication schema with a null or incorrect parent is not accepted.

## Scope and privacy

Only this generic fixture and general-purpose build/check scripts belong in this public repository. Do not add private projects, source archives, SDKs, credentials, device identifiers or crash logs. Workflow artifacts and logs from a public repository are public too.

**A passing check proves only this static superclass schema.** It does not validate other Objective-C fields, live PAC authentication, runtime loading, kernel trust or any application feature. The fixture is not an installable product or a fix for an application.

Run the workflow manually from its exact committed revision. Download the evidence artifact and verify its `SHA256.json`. If compilation or checking fails, retain the failed evidence and diagnose it; do not patch headers or pointer bits to manufacture a pass.
