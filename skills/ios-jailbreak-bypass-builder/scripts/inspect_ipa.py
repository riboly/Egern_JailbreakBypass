#!/usr/bin/env python3
"""Inventory iOS bundles and Mach-O identities directly from an IPA."""

from __future__ import annotations

import argparse
import hashlib
import json
import plistlib
import struct
import sys
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any


LC_UUID = 0x1B
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def architecture_name(cpu_type: int, cpu_subtype: int) -> str:
    cpu_type &= 0xFFFFFFFF
    cpu_subtype &= 0xFFFFFFFF
    if cpu_type == 0x0100000C:
        if cpu_subtype & 0x00FFFFFF == 2:
            return "arm64e"
        return "arm64"
    if cpu_type == 12:
        return "arm"
    if cpu_type == 0x01000007:
        return "x86_64"
    if cpu_type == 7:
        return "x86"
    return f"cpu-0x{cpu_type:08X}-subtype-0x{cpu_subtype:08X}"


def parse_thin_macho(data: bytes, start: int = 0) -> dict[str, Any]:
    magic = data[start : start + 4]
    variants = {
        b"\xcf\xfa\xed\xfe": ("<", True),
        b"\xfe\xed\xfa\xcf": (">", True),
        b"\xce\xfa\xed\xfe": ("<", False),
        b"\xfe\xed\xfa\xce": (">", False),
    }
    if magic not in variants:
        raise ValueError(f"unrecognized Mach-O magic {magic.hex() or '<empty>'}")

    endian, is_64 = variants[magic]
    header_size = 32 if is_64 else 28
    if start + header_size > len(data):
        raise ValueError("truncated Mach-O header")

    cpu_type, cpu_subtype, _filetype, ncmds, sizeofcmds, _flags = (
        struct.unpack_from(endian + "6I", data, start + 4)
    )
    commands_start = start + header_size
    commands_end = commands_start + sizeofcmds
    if commands_end > len(data):
        raise ValueError("truncated Mach-O load commands")

    image_uuid: str | None = None
    cryptid: int | None = None
    cursor = commands_start
    for _ in range(ncmds):
        if cursor + 8 > commands_end:
            raise ValueError("truncated Mach-O load command")
        command, command_size = struct.unpack_from(endian + "2I", data, cursor)
        if command_size < 8 or cursor + command_size > commands_end:
            raise ValueError("invalid Mach-O load command size")
        if command == LC_UUID and command_size >= 24:
            image_uuid = str(uuid.UUID(bytes=data[cursor + 8 : cursor + 24])).upper()
        if command in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and command_size >= 20:
            cryptid = struct.unpack_from(endian + "I", data, cursor + 16)[0]
        cursor += command_size

    return {
        "architecture": architecture_name(cpu_type, cpu_subtype),
        "cpu_type": f"0x{cpu_type:08X}",
        "cpu_subtype": f"0x{cpu_subtype:08X}",
        "uuid": image_uuid,
        "cryptid": cryptid,
    }


def parse_macho(data: bytes) -> list[dict[str, Any]]:
    magic = data[:4]
    fat_variants = {
        b"\xca\xfe\xba\xbe": (">", False),
        b"\xbe\xba\xfe\xca": ("<", False),
        b"\xca\xfe\xba\xbf": (">", True),
        b"\xbf\xba\xfe\xca": ("<", True),
    }
    if magic not in fat_variants:
        return [parse_thin_macho(data)]

    endian, is_64 = fat_variants[magic]
    if len(data) < 8:
        raise ValueError("truncated universal Mach-O header")
    architecture_count = struct.unpack_from(endian + "I", data, 4)[0]
    if architecture_count > 128:
        raise ValueError(f"unreasonable architecture count: {architecture_count}")

    record_format = endian + ("IIQQII" if is_64 else "IIIII")
    record_size = struct.calcsize(record_format)
    cursor = 8
    results: list[dict[str, Any]] = []
    for _ in range(architecture_count):
        if cursor + record_size > len(data):
            raise ValueError("truncated universal Mach-O architecture table")
        record = struct.unpack_from(record_format, data, cursor)
        offset = record[2]
        size = record[3]
        if offset + size > len(data):
            raise ValueError("universal Mach-O slice exceeds file size")
        results.append(parse_thin_macho(data, offset))
        cursor += record_size
    return results


def is_bundle_info(path: PurePosixPath) -> bool:
    if path.name != "Info.plist":
        return False
    suffix = path.parent.suffix.lower()
    return suffix in {".app", ".appex", ".xpc"}


def inspect_ipa(path: Path) -> dict[str, Any]:
    report: dict[str, Any] = {
        "ipa": str(path.resolve()),
        "ipa_sha256": hashlib.sha256(path.read_bytes()).hexdigest().upper(),
        "bundles": [],
    }
    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        plist_names = sorted(
            (name for name in names if is_bundle_info(PurePosixPath(name))),
            key=lambda item: (item.count("/"), item),
        )
        for plist_name in plist_names:
            bundle_path = str(PurePosixPath(plist_name).parent)
            try:
                info = plistlib.loads(archive.read(plist_name))
            except (plistlib.InvalidFileException, ValueError) as exc:
                report["bundles"].append(
                    {"bundle_path": bundle_path, "error": f"invalid Info.plist: {exc}"}
                )
                continue

            executable = info.get("CFBundleExecutable")
            executable_path = f"{bundle_path}/{executable}" if executable else None
            entry: dict[str, Any] = {
                "bundle_path": bundle_path,
                "bundle_id": info.get("CFBundleIdentifier"),
                "display_name": info.get("CFBundleDisplayName")
                or info.get("CFBundleName"),
                "version": info.get("CFBundleShortVersionString"),
                "build": info.get("CFBundleVersion"),
                "executable": executable,
                "executable_path": executable_path,
            }
            if not executable_path or executable_path not in names:
                entry["macho_error"] = "executable is missing from the IPA"
            else:
                executable_data = archive.read(executable_path)
                entry["executable_sha256"] = sha256_bytes(executable_data)
                try:
                    entry["slices"] = parse_macho(executable_data)
                except (ValueError, struct.error) as exc:
                    entry["macho_error"] = str(exc)
            report["bundles"].append(entry)
    return report


def print_report(report: dict[str, Any]) -> None:
    print(f"IPA: {report['ipa']}")
    print(f"SHA-256: {report['ipa_sha256']}")
    for bundle in report["bundles"]:
        print()
        print(f"Bundle: {bundle.get('bundle_id') or '<unknown>'}")
        print(f"  path: {bundle['bundle_path']}")
        print(f"  version/build: {bundle.get('version')} ({bundle.get('build')})")
        print(f"  executable: {bundle.get('executable') or '<missing>'}")
        for macho_slice in bundle.get("slices", []):
            print(
                "  slice: "
                f"{macho_slice['architecture']}, UUID={macho_slice['uuid']}, "
                f"cryptid={macho_slice['cryptid']}"
            )
        if "macho_error" in bundle:
            print(f"  Mach-O error: {bundle['macho_error']}")
        if "error" in bundle:
            print(f"  error: {bundle['error']}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ipa", type=Path, help="path to a decrypted IPA")
    parser.add_argument("--json", type=Path, help="write the full report as JSON")
    args = parser.parse_args()

    if not args.ipa.is_file():
        parser.error(f"IPA does not exist: {args.ipa}")
    try:
        report = inspect_ipa(args.ipa)
    except (OSError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print_report(report)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"\nJSON report: {args.json.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
