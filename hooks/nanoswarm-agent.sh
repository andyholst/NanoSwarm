#!/bin/bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: omarchy hook nanoswarm-agent <package-or-config-path>" >&2
  exit 2
fi

target=$1
if [[ $target == -* || $target == *$'\n'* || $target == *$'\r'* || ${#target} -gt 200 ]]; then
  echo "Invalid NanoSwarm target" >&2
  exit 2
fi

prompt="Analyze the user-selected NanoSwarm target: ${target}. Inspect it read-only, identify CVE vulnerabilities or hardening gaps, and produce a Critical/High/Medium/Low report with evidence and remediation. Do not file or modify maintainer issues without explicit user confirmation."

nanoswarm agent-prompt "$prompt"
