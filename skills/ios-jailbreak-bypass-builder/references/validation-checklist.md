# Validation Checklist

Do not declare completion until all applicable checks pass.

## Static Identity

- [ ] Record decrypted IPA SHA-256.
- [ ] Record app version and build.
- [ ] Record main and extension Bundle IDs.
- [ ] Record executable names, architectures, and Mach-O UUIDs.
- [ ] Confirm the installed App Store binaries match the analyzed identities.
- [ ] Confirm each internal offset is guarded by the matching identity table.
- [ ] Confirm `_NSGetMachExecuteHeader()` supplies the executable header.

## Package

- [ ] Build for rootless `iphoneos-arm64` packaging.
- [ ] Include `arm64` and `arm64e` slices when supported by the toolchain.
- [ ] Install dylib and plist under `/var/jb/Library/MobileSubstrate/DynamicLibraries`.
- [ ] Include every required app and extension Bundle ID in the filter.
- [ ] List DEB contents and confirm no IPA, credentials, logs, or analysis databases are packaged.
- [ ] Compare the standalone dylib SHA-256 with the dylib inside the DEB.
- [ ] Compare the installed dylib SHA-256 with the delivered dylib.

Run the local package comparison:

```sh
python scripts/verify_artifact.py PACKAGE.deb STANDALONE.dylib
```

## Device

- [ ] Record package status and version.
- [ ] Launch the app normally with Frida detached.
- [ ] Keep the main process alive for at least 20 seconds.
- [ ] Exercise the user-visible feature that starts each relevant extension.
- [ ] Confirm the extension remains alive and does not restart repeatedly.
- [ ] Stop and restart the feature once.
- [ ] Relaunch the app once.
- [ ] Confirm unrelated apps and jailbreak components were not changed.

## Delivery Evidence

- [ ] Deliver source, DEB, dylib, SHA-256 values, and identity manifest.
- [ ] Document the exact device-side package installed or removed.
- [ ] Provide the rollback command for the target package.
- [ ] Record the Git commit and CI run URL when remote backup is requested.
- [ ] Record the user's manual confirmation of launch and feature behavior.
