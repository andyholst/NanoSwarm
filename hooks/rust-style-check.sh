#!/bin/bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

shopt -s globstar nullglob
files=()
for file in rust/**/*.rs; do
  [[ "$file" == */target/* ]] && continue
  files+=("$file")
done

if ((${#files[@]} == 0)); then
  echo "No Rust files found" >&2
  exit 1
fi

for file in "${files[@]}"; do
  lines=$(wc -l < "$file")
  if ((lines > 1000)); then
    echo "$file exceeds the 1000-line Rust file limit" >&2
    exit 1
  fi
  if ! grep -q '^//!' "$file"; then
    echo "$file is missing module documentation" >&2
    exit 1
  fi
done

printf 'Rust style check OK: %d file(s), each documented and <= 1000 lines\n' "${#files[@]}"
