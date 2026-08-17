#!/usr/bin/env python3
"""Spawn or attach to an app through an existing Frida remote endpoint."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any


def format_message(message: dict[str, Any], data: bytes | None) -> str:
    if message.get("type") == "send":
        payload = message.get("payload")
        rendered = payload if isinstance(payload, str) else json.dumps(payload)
        return f"[send] {rendered}"
    if message.get("type") == "error":
        return f"[script error] {message.get('stack') or message.get('description')}"
    suffix = f" data={data.hex()}" if data else ""
    return f"[message] {json.dumps(message)}{suffix}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Bundle ID for spawn, or process name/PID for attach")
    parser.add_argument("script", type=Path, help="Frida JavaScript file")
    parser.add_argument("--host", default="127.0.0.1:27042", help="Frida endpoint")
    parser.add_argument("--attach", action="store_true", help="attach instead of spawn")
    parser.add_argument(
        "--duration",
        type=float,
        default=20.0,
        help="seconds to trace; use 0 to wait for Enter",
    )
    args = parser.parse_args()

    if not args.script.is_file():
        parser.error(f"script does not exist: {args.script}")
    if args.duration < 0:
        parser.error("duration must be zero or positive")

    try:
        import frida  # type: ignore
    except ImportError:
        print("error: install a Frida Python client compatible with server 16.3.3", file=sys.stderr)
        return 2

    source = args.script.read_text(encoding="utf-8")
    device = frida.get_device_manager().add_remote_device(args.host)
    pid: int | None = None
    try:
        if args.attach:
            target: int | str = int(args.target) if args.target.isdigit() else args.target
            session = device.attach(target)
            print(f"Attached to {args.target} through {args.host}")
        else:
            pid = device.spawn([args.target])
            session = device.attach(pid)
            print(f"Spawned {args.target} as PID {pid} through {args.host}")

        script = session.create_script(source)
        script.on("message", lambda message, data: print(format_message(message, data)))
        script.load()
        if pid is not None:
            device.resume(pid)

        if args.duration == 0:
            input("Tracing; press Enter to detach.\n")
        else:
            time.sleep(args.duration)
        session.detach()
        return 0
    except frida.InvalidOperationError as exc:
        print(f"error: Frida operation failed: {exc}", file=sys.stderr)
        return 1
    except frida.TransportError as exc:
        print(f"error: Frida endpoint {args.host} is unavailable: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
