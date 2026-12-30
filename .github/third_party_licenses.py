"""Prints the license texts of every dependency, to ship next to the binaries."""

import json
import pathlib
import subprocess
import sys

metadata = json.loads(
    subprocess.check_output(["cargo", "metadata", "--format-version=1", "--locked"])
)
members = set(metadata["workspace_members"])
missing = []
for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
    if package["id"] in members:
        continue
    folder = pathlib.Path(package["manifest_path"]).parent
    files = sorted(
        path
        for path in folder.iterdir()
        if path.is_file()
        and path.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE"))
    )
    print("=" * 80)
    print(f"{package['name']} {package['version']} ({package['license']})")
    print(package["repository"] or "")
    if not files:
        missing.append(package["name"])
        print("Authors: " + ", ".join(package["authors"]))
    for path in files:
        print("-" * 80)
        print(path.read_text(encoding="utf-8", errors="replace").strip())
print("No license file in package: " + (", ".join(missing) or "none"), file=sys.stderr)
