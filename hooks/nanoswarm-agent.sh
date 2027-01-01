#!/bin/bash
set -euo pipefail

if [[ $# -eq 1 ]]; then
  target=$1
  if [[ $target == -* || $target == *$'\n'* || $target == *$'\r'* || ${#target} -gt 200 ]]; then
    echo "Invalid NanoSwarm target" >&2
    exit 2
  fi
  prompt="Analyze the user-selected NanoSwarm target: ${target}. Inspect it read-only, identify CVE vulnerabilities or hardening gaps, and produce a Critical/High/Medium/Low report with evidence and remediation. Do not file or modify maintainer issues without explicit user confirmation."
  nanoswarm agent-prompt "$prompt"
  exit 0
fi

if [[ $# -eq 3 ]]; then
  report=$1
  section=$2
  index=$3
  if [[ $report == -* || $report == *$'\n'* || $report == *$'\r'* || ${#report} -gt 4096 ]]; then
    echo "Invalid NanoSwarm report path" >&2
    exit 2
  fi
  case "$section" in
    docker|arch|omarchy|configuration|kernel) ;;
    *) echo "Invalid NanoSwarm section" >&2; exit 2 ;;
  esac
  if [[ ! $index =~ ^[0-9]+$ ]]; then
    echo "Invalid NanoSwarm finding index" >&2
    exit 2
  fi
  nanoswarm agent-finding "$report" "$section" "$index"
  exit 0
fi

echo "Usage: omarchy hook nanoswarm-agent <package-or-config-path> | omarchy hook nanoswarm-agent <report-json> <section> <index>" >&2
exit 2
