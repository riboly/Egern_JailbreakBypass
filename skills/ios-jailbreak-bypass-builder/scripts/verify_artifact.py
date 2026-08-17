#!/usr/bin/env python3
"""Compare a standalone dylib with the corresponding file inside a DEB."""

from __future__ import annotations

import argparse
import hashlib
import io
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def read_ar_members(path: Path) -> dict[str, bytes]:
    data = path.read_bytes()
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar/Debian package")
    members: dict[str, bytes] = {}
    cursor = 8
    while cursor < len(data):
        if cursor + 60 > len(data):
            raise ValueError("truncated ar member header")
        header = data[cursor : cursor + 60]
        if header[58:60] != b"`\n":
            raise ValueError("invalid ar member header")
        raw_name = header[:16].decode("ascii", errors="strict").strip()
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError as exc:
            raise ValueError("invalid ar member size") from exc
        cursor += 60
        payload = data[cursor : cursor + size]
        if len(payload) != size:
            raise ValueError("truncated ar member payload")
        if raw_name.startswith("#1/"):
            name_size = int(raw_name[3:])
            name = payload[:name_size].decode("utf-8").rstrip("\x00")
            payload = payload[name_size:]
        else:
            name = raw_name.rstrip("/")
        members[name] = payload
        cursor += size + size % 2
    return members


def open_data_tar(name: str, data: bytes) -> tarfile.TarFile:
    if name.endswith((".zst", ".zstd")):
        try:
            import zstandard  # type: ignore

            data = zstandard.ZstdDecompressor().decompress(data)
        except ImportError:
            zstd = shutil.which("zstd")
            if not zstd:
                raise ValueError("zstandard module or zstd executable is required")
            process = subprocess.run(
                [zstd, "-d", "-q", "-c"],
                input=data,
                capture_output=True,
                check=False,
            )
            if process.returncode:
                raise ValueError(process.stderr.decode(errors="replace").strip())
            data = process.stdout
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    return tarfile.open(fileobj=io.BytesIO(data), mode="r:*")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deb", type=Path)
    parser.add_argument("dylib", type=Path)
    parser.add_argument(
        "--member",
        help="expected packaged dylib basename; defaults to standalone basename",
    )
    args = parser.parse_args()

    if not args.deb.is_file():
        parser.error(f"DEB does not exist: {args.deb}")
    if not args.dylib.is_file():
        parser.error(f"dylib does not exist: {args.dylib}")

    try:
        ar_members = read_ar_members(args.deb)
        data_tar_name = next(name for name in ar_members if name.startswith("data.tar"))
        with open_data_tar(data_tar_name, ar_members[data_tar_name]) as archive:
            file_members = [item for item in archive.getmembers() if item.isfile()]
            expected_name = args.member or args.dylib.name
            candidates = [
                item for item in file_members if Path(item.name).name == expected_name
            ]
            if len(candidates) != 1:
                raise ValueError(
                    f"expected one {expected_name} in the DEB, found {len(candidates)}"
                )
            packaged_file = archive.extractfile(candidates[0])
            if packaged_file is None:
                raise ValueError("packaged dylib could not be read")
            packaged_data = packaged_file.read()
    except (OSError, ValueError, StopIteration, tarfile.TarError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    standalone_data = args.dylib.read_bytes()
    standalone_hash = sha256(standalone_data)
    packaged_hash = sha256(packaged_data)
    print(f"DEB SHA-256:        {sha256(args.deb.read_bytes())}")
    print(f"Standalone SHA-256: {standalone_hash}")
    print(f"Packaged SHA-256:   {packaged_hash}")
    print(f"Packaged path:      {candidates[0].name}")
    print("Package files:")
    for member in file_members:
        print(f"  {member.name}")

    if standalone_data != packaged_data:
        print("MISMATCH: standalone and packaged dylibs differ", file=sys.stderr)
        return 1
    print("MATCH: standalone and packaged dylibs are byte-identical")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
