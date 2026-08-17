# Required App Inputs

Collect this form before implementation. Ask only for fields that cannot be recovered safely from the IPA or read-only device inspection.

```text
App name:
Main Bundle ID:
Version:
Build number:
Decrypted IPA path:
Main executable name:
Extension names and Bundle IDs:

Observed behavior with normal injection:
Observed behavior when injection is disabled with Choicy or an equivalent tool:
Observed behavior when starting the feature that uses an extension:
Approximate crash or restart timing:

SSH read-only inspection allowed: yes/no
Frida spawn/attach allowed: yes/no
Test DEB installation allowed: yes/no
Target app process termination/relaunch allowed: yes/no
GitHub repository URL:
```

## Minimum Artifact Rules

- Require a decrypted IPA for static analysis of executable code.
- Record the IPA SHA-256 before extraction or analysis.
- Extract identifiers from every nested `.appex`, not only the main `Info.plist`.
- Identify which extension implements the failing function, such as a Packet Tunnel provider.
- Match the App Store installation to the IPA by version, build, Bundle ID, and Mach-O UUID before applying offsets.

## Symptom Matrix

Capture a short matrix instead of treating all failures as the same check:

| Injection state | Main app | App extension | User-visible feature |
| --- | --- | --- | --- |
| Enabled, no bypass |  |  |  |
| Disabled |  |  |  |
| Enabled, candidate bypass |  |  |  |

For each failure, record whether it is an immediate launch crash, a delayed crash, a silent process exit, an extension restart loop, or a functional rejection shown by the app.
