# Egern Jailbreak Bypass

Rootless Theos tweak for Egern `2.20.0 (783)`. The package targets:

- `com.bytecrossing.Egern`
- `com.bytecrossing.Egern.EgernPacketTunnel`

The implementation is gated by the app version, build number, and Mach-O UUID.
Unknown Egern builds are left untouched instead of applying stale offsets.
The executable UUID is read from `_NSGetMachExecuteHeader()` so injected images
cannot change which Mach-O is treated as the app executable.

## Build

```sh
export THEOS=/path/to/theos
gmake clean package FINALPACKAGE=1
```

The package is built for `arm64` and `arm64e` with the Theos rootless package
scheme. GitHub Actions publishes both the standalone dylib and the rootless
DEB as workflow artifacts.

## Runtime scope

The tweak replaces the following Egern checks with clean results:

- debugger state checks using direct syscalls
- `DYLD_INSERT_LIBRARIES` injection detection
- Mach-O `cryptid` validation
- sideload validation
- `SC_Info` validation
- `PT_DENY_ATTACH`
- direct internal call sites that bypass the exported check wrappers
- randomized delayed protection callbacks
- the protection response handlers, fatal traps, and bounds trap

The package filters injection to Egern and its Packet Tunnel extension and does
not require Choicy.

## Compatibility

Supported binaries:

| Component | Bundle ID | UUID |
| --- | --- | --- |
| Main app | `com.bytecrossing.Egern` | `4AC38D30-B3C3-30E4-87F1-1BB112BDA16A` |
| Packet Tunnel | `com.bytecrossing.Egern.EgernPacketTunnel` | `8345EAE8-ADFB-3106-A224-CF902623BBCB` |

These identifiers were recovered from a decrypted Egern `2.20.0 (783)` IPA.
The UUIDs remain unchanged in the corresponding App Store installation.

## Reusable skill

The repository also includes `skills/ios-jailbreak-bypass-builder`, a reusable
Codex skill for analyzing other decrypted iOS apps and building version-gated
Dopamine rootless bypass tweaks. Chinese usage instructions are available in
`docs/IOS_JAILBREAK_BYPASS_SKILL_USAGE.zh-CN.md`.
