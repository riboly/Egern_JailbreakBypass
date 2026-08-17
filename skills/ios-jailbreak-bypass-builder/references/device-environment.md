# Device Environment And Change Policy

## Verified Device

| Item | Value |
| --- | --- |
| Device | iPhone XS Max |
| iOS | 18.2.1 |
| Jailbreak | Dopamine rootless 3.0.7 |
| Injection platform | ElleKit through the rootless MobileSubstrate-compatible directory |
| Frida server | 16.3.3, already installed by the user |
| USB Frida endpoint | `127.0.0.1:27042` |

Treat these values as the current user's reusable test fixture. Reconfirm them if the user reports an iOS, Dopamine, or Frida update.

## SSH Access

| Item | Value |
| --- | --- |
| Host | `192.168.6.242` |
| Initial user | `mobile` |
| Initial password | `root` |
| Privilege command | `sudo -i` |
| sudo password | `root` |

Connect interactively:

```sh
ssh mobile@192.168.6.242
sudo -i
```

If `zsh-newuser-install` appears on an untouched account, enter `q` to leave without creating `.zshrc`. The user previously used option `0`, which exits after creating an empty `.zshrc`; do not repeat environment-changing setup merely to obtain a shell.

Use SSH for read-only operations by default: process listing, package status, file hashes, log collection, and verification of the installed target dylib. Quote all remote paths. Do not store credentials in command history or automation logs.

## Frida Access

Prefer the existing USB-forwarded endpoint:

```sh
frida-ps -H 127.0.0.1:27042 -ai
frida -H 127.0.0.1:27042 -f BUNDLE_ID -l PROBE.js
```

Confirm the Frida client is compatible with server `16.3.3`. Do not upgrade, reinstall, restart, or reconfigure Frida on the phone as part of routine analysis.

## Network Proxy

Use the user's LAN mihomo mixed port for all external network operations:

```text
HTTP_PROXY=http://192.168.6.110:7892
HTTPS_PROXY=http://192.168.6.110:7892
ALL_PROXY=socks5://192.168.6.110:7892
```

For browsers that do not inherit environment variables, use `--proxy-server=http://192.168.6.110:7892`.

## Allowed Changes

The standing permission covers installation and removal of the bypass package made specifically for the current target app. It does not cover changes to:

- Dopamine or jailbreak bootstrap files;
- ElleKit or global injection settings;
- Frida installation or service configuration;
- Choicy or any other tweak;
- system daemons, SSH configuration, app data, or unrelated packages.

Before any non-target-package change, show the exact command, affected path or package, purpose, risk, and rollback, then wait for explicit approval.
