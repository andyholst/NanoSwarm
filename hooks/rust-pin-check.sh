#!/bin/bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

python3 - <<'PY'
from pathlib import Path
import tomllib

for manifest in (Path("rust/Cargo.toml"), Path("rust/dagger-pipeline/Cargo.toml")):
    data = tomllib.loads(manifest.read_text())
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

import re

pipeline = Path("rust/dagger-pipeline/src/main.rs").read_text()
for name in ("RUST_IMAGE", "WOLFI_IMAGE"):
    match = re.search(rf'{name}: &str = "([^"]+)"', pipeline)
    if not match or "@sha256:" not in match.group(1) or not match.group(1).startswith("cgr.dev/chainguard/"):
        raise SystemExit(f"{name} must be a digest-pinned Chainguard Wolfi image")

print("Rust dependency and image pins OK")
PY
