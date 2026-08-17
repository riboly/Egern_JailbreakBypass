#!/usr/bin/env python3
"""Render a rootless Theos tweak project with strict identity placeholders."""

from __future__ import annotations

import argparse
import re
import shutil
from pathlib import Path


IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
BUNDLE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")
PACKAGE_ID = re.compile(r"^[a-z0-9][a-z0-9.-]*$")


def target_rows(bundle_ids: list[str]) -> str:
    zero_uuid = ", ".join("0x00" for _ in range(16))
    return "\n".join(
        f'    {{"{bundle_id}", {{{zero_uuid}}}}},' for bundle_id in bundle_ids
    )


def filter_plist(bundle_ids: list[str]) -> str:
    rows = ",\n".join(f'            "{bundle_id}"' for bundle_id in bundle_ids)
    return "{\n    Filter = {\n        Bundles = (\n" + rows + "\n        );\n    };\n}\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new project directory")
    parser.add_argument("--name", required=True, help="Theos tweak identifier")
    parser.add_argument("--package-id", required=True)
    parser.add_argument("--display-name", required=True)
    parser.add_argument("--version", required=True, help="target app short version")
    parser.add_argument("--build", required=True, help="target app build number")
    parser.add_argument("--bundle-id", action="append", required=True)
    parser.add_argument("--package-version", default="0.1.0")
    parser.add_argument("--minimum-ios", default="15.0")
    args = parser.parse_args()

    if not IDENTIFIER.fullmatch(args.name):
        parser.error("--name must be a C/Theos identifier")
    if not PACKAGE_ID.fullmatch(args.package_id):
        parser.error("--package-id must contain lowercase letters, digits, dots, or hyphens")
    invalid_bundles = [item for item in args.bundle_id if not BUNDLE_ID.fullmatch(item)]
    if invalid_bundles:
        parser.error(f"invalid Bundle ID: {invalid_bundles[0]}")
    for label, value in {
        "display name": args.display_name,
        "version": args.version,
        "build": args.build,
        "package version": args.package_version,
        "minimum iOS": args.minimum_ios,
    }.items():
        if not value or any(character in value for character in "\r\n\""):
            parser.error(f"invalid {label}")
    if args.output.exists():
        parser.error(f"output already exists: {args.output}")

    template_dir = Path(__file__).resolve().parent.parent / "assets" / "rootless-tweak-template"
    replacements = {
        "__TWEAK_NAME__": args.name,
        "__PACKAGE_ID__": args.package_id,
        "__DISPLAY_NAME__": args.display_name,
        "__PACKAGE_VERSION__": args.package_version,
        "__MINIMUM_IOS__": args.minimum_ios,
        "__APP_VERSION__": args.version,
        "__APP_BUILD__": args.build,
        "__TARGET_ROWS__": target_rows(args.bundle_id),
    }

    args.output.mkdir(parents=True)
    for template in template_dir.glob("*.tpl"):
        output_name = template.name[:-4]
        rendered = template.read_text(encoding="utf-8")
        for token, value in replacements.items():
            rendered = rendered.replace(token, value)
        (args.output / output_name).write_text(rendered, encoding="utf-8")
    (args.output / f"{args.name}.plist").write_text(
        filter_plist(args.bundle_id), encoding="utf-8"
    )

    unresolved = []
    for output_file in args.output.iterdir():
        if output_file.is_file() and "__" in output_file.read_text(encoding="utf-8"):
            unresolved.append(output_file.name)
    if unresolved:
        shutil.rmtree(args.output)
        parser.error(f"unresolved template tokens in: {', '.join(unresolved)}")

    print(f"Created rootless Theos project: {args.output.resolve()}")
    print("Next: replace every zero UUID and implement only signature-verified hooks.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
