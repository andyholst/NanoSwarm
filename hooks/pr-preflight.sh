#!/bin/bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"
hooks/rust-pin-check.sh
hooks/rust-style-check.sh
hooks/openspec-gherkin-check.sh
make pr-preflight
