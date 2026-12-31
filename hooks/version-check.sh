#!/bin/bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

python3 - <<'PY'
from pathlib import Path
import json
import subprocess
import tomllib


def cargo_version(text):
    return tomllib.loads(text)["package"]["version"]


def manifest_version(text):
    return json.loads(text)["version"]


def next_patch(version):
    major, minor, patch = (int(part) for part in version.split("."))
    return f"{major}.{minor}.{patch + 1}"


current_cargo = cargo_version(Path("rust/Cargo.toml").read_text())
current_manifest = manifest_version(Path("manifest.json").read_text())
base_cargo = cargo_version(
    subprocess.check_output(["git", "show", "origin/main:rust/Cargo.toml"], text=True)
)
base_manifest = manifest_version(
    subprocess.check_output(["git", "show", "origin/main:manifest.json"], text=True)
)
expected_cargo = next_patch(base_cargo)
expected_manifest = next_patch(base_manifest)
if current_cargo != current_manifest:
    raise SystemExit(
        f"rust/Cargo.toml and manifest.json versions differ: {current_cargo} vs {current_manifest}"
    )
if current_cargo != expected_cargo or current_manifest != expected_manifest:
    raise SystemExit(
        f"expected one patch increment {base_cargo} -> {expected_cargo} in both manifests; "
        f"got {current_cargo} vs {current_manifest}"
    )
print(f"Package version bump OK: {base_cargo} -> {current_cargo}")
PY
