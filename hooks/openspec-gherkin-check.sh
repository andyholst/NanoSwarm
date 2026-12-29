#!/bin/bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

shopt -s nullglob
specs=(openspec/changes/*/specs/*/spec.md)
if ((${#specs[@]} == 0)); then
  echo "No OpenSpec spec.md files found" >&2
  exit 1
fi

if [[ -e rust/tests/gherkin.rs ]]; then
  echo "Shared rust/tests/gherkin.rs is forbidden; use one Cucumber target per spec" >&2
  exit 1
fi

declare -A seen_specs=()
for spec in "${specs[@]}"; do
  spec_name=$(basename "$(dirname "$spec")")
  feature="features/${spec_name}.feature"
  test_file="rust/tests/${spec_name}_gherkin.rs"

  if [[ -n "${seen_specs[$spec_name]+x}" ]]; then
    echo "Duplicate OpenSpec spec name '$spec_name'; each spec needs a unique feature/test pair" >&2
    exit 1
  fi
  seen_specs[$spec_name]=1

  [[ -f "$feature" ]] || { echo "Missing $feature for $spec" >&2; exit 1; }
  [[ -f "$test_file" ]] || { echo "Missing $test_file for $spec" >&2; exit 1; }

  grep -q '^Given ' "$spec" || { echo "OpenSpec spec lacks Given steps: $spec" >&2; exit 1; }
  grep -q '^When ' "$spec" || { echo "OpenSpec spec lacks When steps: $spec" >&2; exit 1; }
  grep -q '^Then ' "$spec" || { echo "OpenSpec spec lacks Then steps: $spec" >&2; exit 1; }
  grep -q 'World::run' "$test_file" || { echo "Test target is not Cucumber: $test_file" >&2; exit 1; }
  grep -q "name = \"${spec_name}_gherkin\"" rust/Cargo.toml || { echo "Missing Cargo test target ${spec_name}_gherkin" >&2; exit 1; }

  while IFS= read -r scenario; do
    grep -F "Scenario: $scenario" "$feature" >/dev/null || { echo "Feature file is missing scenario '$scenario' for $spec" >&2; exit 1; }
  done < <(grep '^### Scenario: ' "$spec" | sed 's/^### Scenario: //')

done

printf 'OpenSpec/Gherkin mapping OK: %d spec(s)\n' "${#specs[@]}"
