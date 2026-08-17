# Analysis And Hooking Workflow

## Contents

1. Static inventory
2. Crash triage
3. Frida confirmation
4. Hook design
5. Main app and extension coverage
6. Known failure patterns

## 1. Static Inventory

Run `inspect_ipa.py` first. Preserve the resulting Bundle ID, executable, version, build, UUID, architecture, and cryptid manifest.

For each executable:

1. Load it at the Mach-O image base expected by the analysis tool.
2. Search imported C functions and Objective-C selectors related to process state, files, dyld, signing, receipts, sandbox behavior, and termination.
3. Search strings for jailbreak paths, tweak names, `DYLD_INSERT_LIBRARIES`, `SC_Info`, receipt paths, and error messages.
4. Follow cross-references to wrapper functions and then to direct call sites.
5. Mark delayed `dispatch_after`, timer, async-task, and extension-start callbacks.
6. Record exact function signatures and ARM64 return semantics before writing hooks.

Common categories include:

- debugger checks: `ptrace`, `PT_DENY_ATTACH`, `sysctl`, `P_TRACED`, `task_get_exception_ports`, or direct syscall veneers;
- injection checks: dyld image enumeration, environment variables, suspicious image names, Objective-C runtime enumeration, or caller/image validation;
- filesystem checks: jailbreak paths, `SC_Info`, writable protected paths, symlinks, package manager files, and URL schemes;
- binary checks: `LC_ENCRYPTION_INFO[_64].cryptid`, executable UUID, code-signing flags, receipts, provisioning profiles, and sideload markers;
- response paths: `abort`, `_exit`, `exit`, Swift `fatalError`, assertion functions, `brk #1`, bounds traps, and delayed termination closures.

## 2. Crash Triage

Classify the point of failure before bypassing anything:

- Constructor or pre-main crash: inspect injected image assumptions, early debugger checks, and unsafe hook signatures.
- Immediate post-launch crash: inspect initialization callbacks and direct internal checks.
- Delayed crash: inspect randomized protection callbacks, timers, dispatch closures, and termination handlers.
- Feature-only loop: identify and analyze the responsible extension process.
- Works only under Frida: compare the Frida hook set to the packaged dylib and check executable image-base selection.

Pull or inspect only the relevant crash reports. Preserve exception type, termination reason, triggered thread, image UUIDs, and the failing PC offset.

## 3. Frida Confirmation

Start passively:

```sh
python scripts/run_frida_spawn.py BUNDLE_ID assets/frida/baseline-probe.js \
  --host 127.0.0.1:27042 --duration 20
```

The baseline probe logs termination APIs, debugger-related APIs, environment lookups, and suspicious path checks without changing return values. Add narrow hooks to a working copy only after the logs identify candidates.

For internal functions, compute runtime addresses from the actual executable module base and the static offset. Confirm:

- the module UUID matches the analyzed executable;
- the function prologue and calling convention match the static view;
- the return value that represents a clean state;
- whether the wrapper is bypassed by direct callers;
- whether the main app and extension execute different implementations.

Do not treat a Frida-assisted success as final validation. Frida may alter timing, image order, environment state, and which callbacks run.

## 4. Hook Design

Use `_NSGetMachExecuteHeader()` for the actual process executable. In an injected environment, `_dyld_get_image_header(0)` can resolve to an injected image and invalidate base-address calculations.

Gate every internal offset by all four identities:

1. Bundle ID;
2. short version;
3. build number;
4. Mach-O UUID.

Keep separate offset tables per executable. Fail closed for unsupported identities by installing no hooks and logging the mismatch.

Choose replacements by exact native signature. A check may return `bool`, integer, pointer, Objective-C object, Swift value, or terminate without returning. Hooking all candidates with one `bool(void)` function can corrupt registers or ARC state.

Use these implementation priorities:

1. stable exported function with verified semantics;
2. internal implementation with verified signature;
3. direct call sites that bypass the implementation wrapper;
4. delayed protection callbacks;
5. termination handlers or traps reached only by confirmed detection paths.

Avoid broad hooks of all `abort`, exception, or file APIs in the final dylib. They can hide unrelated application defects and destabilize extensions.

## 5. Main App And Extension Coverage

Add every required Bundle ID to the filter plist. Maintain a separate UUID and offset table for each executable.

Test process states independently:

- main app launches and remains alive;
- extension starts when the user activates its feature;
- main app and extension remain alive together;
- stopping and restarting the feature does not create a process loop;
- relaunching without Frida produces the same result.

Choicy can help isolate injection-related symptoms, but disabling injection only for the main app can mask the launch crash while leaving a Packet Tunnel or other extension in a restart loop.

## 6. Known Failure Patterns

### Incorrect executable header

Symptom: static addresses and UUIDs are correct, Frida succeeds, but the dylib crashes or skips hooks during normal launch.

Check whether `_dyld_get_image_header(0)` resolved to an injected image. Switch executable identity and base calculations to `_NSGetMachExecuteHeader()`.

### Stale offsets

Symptom: a tweak works on one build and crashes after an app update.

Reject the new build until its Mach-O UUID, offsets, and signatures are re-derived. A matching marketing version alone is insufficient.

### Wrapper-only bypass

Symptom: an exported detection wrapper returns clean, but the app still terminates.

Find direct calls to the internal implementation and protection callbacks. Verify each call path dynamically.

### Delayed protection

Symptom: launch is initially normal, then the app exits after a variable delay.

Trace scheduled closures and termination handlers. Do not shorten validation to a quick launch check.

### Extension restart loop

Symptom: the app opens, but a VPN or provider repeatedly turns on and off.

Analyze and inject the extension executable separately. Confirm its Bundle ID, UUID, checks, and lifecycle logs.
