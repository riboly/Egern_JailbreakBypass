---
name: ios-jailbreak-bypass-builder
description: Analyze decrypted iOS IPAs and live app behavior, then build, package, install, and validate version-gated Theos rootless jailbreak-detection bypass tweaks for Dopamine devices. Use for apps that crash when tweak injection is enabled, reject a jailbroken device, detect Frida or injected images, or repeatedly stop an app extension such as a Packet Tunnel or VPN provider; also use when updating an existing bypass for a new app version, Mach-O UUID, or extension bundle.
---

# iOS Jailbreak Bypass Builder

Build target-specific rootless tweaks from static and dynamic evidence. Treat each app version and each executable extension as a separate binary target. Do not reuse offsets across builds.

## Load The Relevant References

- Read [device-environment.md](references/device-environment.md) before using SSH, Frida, the phone, or external network access.
- Read [required-app-inputs.md](references/required-app-inputs.md) when starting a new app or when supplied inputs are incomplete.
- Read [analysis-workflow.md](references/analysis-workflow.md) before binary analysis, Frida tracing, crash triage, or hook design.
- Read [validation-checklist.md](references/validation-checklist.md) before installing a DEB or declaring the tweak complete.

## Enforce Device Boundaries

1. Use the decrypted IPA and local device only for the app named by the user.
2. Prefer offline IPA analysis and read-only device inspection.
3. Permit installation or removal of only the target app's bypass package when the user has authorized it.
4. Do not change Dopamine, ElleKit, Frida, Choicy, other tweaks, jailbreak configuration, SSH configuration, or system files without explicit approval for the exact change.
5. Do not respring, reboot, restart jailbreak services, or clear app data unless the user approves that exact action.
6. Preserve rollback artifacts and report every device-side file or package changed.

## Execute The Workflow

### 1. Capture The Target Contract

Record all fields from [required-app-inputs.md](references/required-app-inputs.md). Require at minimum:

- app name, main Bundle ID, version, and build number;
- decrypted IPA path;
- main executable and every relevant `.appex` Bundle ID;
- observed behavior with normal injection and with injection disabled;
- permission status for SSH inspection, Frida, test DEB installation, and source backup.

Keep unknown values explicit. Do not infer Bundle IDs, versions, or extension coverage from the app name.

### 2. Inventory The IPA

Run:

```sh
python scripts/inspect_ipa.py APP.ipa --json ipa-report.json
```

Verify the app and extension Bundle IDs, versions, executable names, architectures, Mach-O UUIDs, and `cryptid` values. Use the report as the identity manifest for the tweak.

Inspect every executable that participates in the failing feature. A main app that launches successfully does not prove its Packet Tunnel, Network Extension, Share Extension, or XPC component is stable.

### 3. Establish Baselines

Capture these states when available:

1. normal injection with no bypass;
2. injection disabled for the main app;
3. injection enabled with a candidate bypass;
4. the user-visible feature that starts an extension or background process.

Collect crash reports, process lifetime, syslog lines, and exact timing. Separate an immediate constructor/startup failure from a delayed callback or an extension-only failure.

### 4. Locate Detection Paths

Perform static analysis first. Search strings, imports, cross-references, call sites, and termination paths for:

- `ptrace`, `PT_DENY_ATTACH`, `sysctl`, direct syscalls, and debugger flags;
- `DYLD_INSERT_LIBRARIES`, dyld image enumeration, suspicious dylib names, and Frida artifacts;
- jailbreak paths, URL schemes, sandbox escapes, fork behavior, and writable protected paths;
- Mach-O `cryptid`, `SC_Info`, receipt, signing, and sideload checks;
- Swift assertions, `fatalError`, trap instructions, `abort`, `_exit`, and delayed dispatch callbacks.

Use Frida to confirm call order and return semantics. Start with the passive probe in `assets/frida/baseline-probe.js`; add narrow hooks only after identifying candidate code.

### 5. Design Version-Gated Hooks

Copy `assets/rootless-tweak-template` or generate a project with:

```sh
python scripts/scaffold_rootless_tweak.py OUTPUT_DIR \
  --name AppJailbreakBypass \
  --package-id com.example.appjailbreakbypass \
  --display-name "App Jailbreak Bypass" \
  --version APP_VERSION --build APP_BUILD \
  --bundle-id MAIN_BUNDLE_ID --bundle-id EXTENSION_BUNDLE_ID
```

Apply these invariants:

- Gate hooks by version, build, Bundle ID, and Mach-O UUID.
- Obtain the executable header with `_NSGetMachExecuteHeader()`. Do not assume `_dyld_get_image_header(0)` is the app executable after injection.
- Use the exact native signature and return convention for every hook.
- Prefer exported or stable functions; use internal offsets only when static and dynamic evidence agree.
- Cover direct internal call sites when wrappers are bypassed.
- Treat randomized delayed callbacks and termination handlers as separate hook targets.
- Leave unknown versions untouched and log why hooks were skipped.
- Include all required Bundle IDs in the MobileSubstrate filter plist.

### 6. Build And Package

Build for Dopamine rootless using Theos with `THEOS_PACKAGE_SCHEME = rootless` and both `arm64 arm64e` when the toolchain supports them. Keep warnings enabled and fail on incompatible signatures.

Use the configured LAN proxy for GitHub Actions or package downloads. Publish both the standalone dylib and rootless DEB as artifacts. Do not publish the decrypted IPA.

### 7. Test Without Frida

Use Frida only to diagnose. After installing the candidate DEB, detach Frida and launch normally. A Frida script that makes the app work does not prove that the packaged dylib works.

Require all checks in [validation-checklist.md](references/validation-checklist.md), including a minimum 20-second no-Frida launch, extension stability during the real feature flow, and equality between the packaged and delivered dylib hashes.

### 8. Deliver Reproducible Evidence

Deliver:

- source project and build configuration;
- rootless `.deb` and standalone `.dylib`;
- app identity manifest with Bundle IDs, versions, builds, and UUIDs;
- SHA-256 values and package-content verification;
- device test results, changed device items, and rollback command;
- repository commit and CI run when GitHub backup is requested.

## Use Bundled Resources

- `scripts/inspect_ipa.py`: inventory bundles and parse Mach-O UUID/cryptid data without extracting the IPA.
- `scripts/run_frida_spawn.py`: spawn or attach through the existing Frida endpoint and load a JavaScript probe.
- `scripts/scaffold_rootless_tweak.py`: render a rootless Theos project with explicit identity placeholders.
- `scripts/verify_artifact.py`: compare a standalone dylib with the copy packaged in a DEB.
- `assets/frida/baseline-probe.js`: passive termination, debugger, environment, and filesystem probe.
- `assets/rootless-tweak-template`: rootless Theos scaffold with executable-header identity gating.

Keep app-specific offsets and signatures in the generated app project, not in this reusable skill.
