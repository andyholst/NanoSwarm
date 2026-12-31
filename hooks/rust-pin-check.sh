#!/bin/bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

python3 - <<'PY'
from pathlib import Path
import re
import subprocess
import tomllib

manifest_pairs = (
    (Path("rust/Cargo.toml"), Path("rust/Cargo.lock")),
    (Path("rust/dagger-pipeline/Cargo.toml"), Path("rust/dagger-pipeline/Cargo.lock")),
)
for manifest, lockfile in manifest_pairs:
    data = tomllib.loads(manifest.read_text())
    locked = {
        (package["name"], package["version"])
        for package in tomllib.loads(lockfile.read_text()).get("package", [])
    }
    for section in ("dependencies", "dev-dependencies"):
        for name, spec in data.get(section, {}).items():
            if isinstance(spec, str):
                version = spec
            elif isinstance(spec, dict):
                version = spec.get("version", "")
            else:
                version = ""
            if not version.startswith("="):
                raise SystemExit(f"{manifest}: {name} is not exactly pinned: {spec}")
            expected = version[1:]
            if (name, expected) not in locked:
                raise SystemExit(
                    f"{lockfile}: lockfile drift for {name}; expected {expected}"
                )

pipeline = Path("rust/dagger-pipeline/src/main.rs").read_text()
for name in ("RUST_IMAGE", "WOLFI_IMAGE"):
    match = re.search(rf'{name}: &str = "([^"]+)"', pipeline)
    if not match or "@sha256:" not in match.group(1) or not match.group(1).startswith("cgr.dev/chainguard/"):
        raise SystemExit(f"{name} must be a digest-pinned Chainguard Wolfi image")
if "bash=5.3-r15" not in pipeline:
    raise SystemExit("Wolfi hook validation must pin bash=5.3-r15")

rust_image = re.search(r'RUST_IMAGE: &str = "([^"]+)"', pipeline).group(1)
cargo_version = subprocess.check_output(
    ["docker", "run", "--rm", "--entrypoint", "cargo", rust_image, "--version"],
    text=True,
    stderr=subprocess.STDOUT,
)
if not cargo_version.startswith("cargo 1.101.0 "):
    raise SystemExit(f"Unexpected pinned Cargo CLI: {cargo_version.strip()}")

for path in [Path("rust/dagger-pipeline/src/main.rs"), *Path("rust/src").glob("*.rs")]:
    text = path.read_text()
    for forbidden in ("cargo install --git", "git clone", "git fetch", "git pull"):
        if forbidden in text:
            raise SystemExit(f"{path}: forbidden remote or mutable dependency operation: {forbidden}")

print("Rust dependency, lockfile, CLI, and image pins OK")
PY
