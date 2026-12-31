#!/bin/bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

if [[ $# -ne 3 ]]; then
  echo "Usage: hooks/pr-acceptance-check.sh <pr-body-file> <issue-body-file> <openspec-tasks-file>" >&2
  exit 2
fi

body_file=$1
issue_body_file=$2
tasks_file=$3
commit_message=${COMMIT_MESSAGE:-$(git log -1 --format=%B)}

for file in "$body_file" "$issue_body_file" "$tasks_file"; do
  [[ -f "$file" ]] || { printf 'Missing file: %s\n' "$file" >&2; exit 1; }
done

boxes() {
  grep -E '^- \[[ x]\]' "$1" || true
}

body_boxes=$(boxes "$body_file")
issue_boxes=$(boxes "$issue_body_file")
tasks_boxes=$(boxes "$tasks_file")
commit_boxes=$(grep -E '^- \[[ x]\]' <<<"$commit_message" || true)

if [[ -z "$body_boxes" || -z "$issue_boxes" || -z "$tasks_boxes" || -z "$commit_boxes" ]]; then
  echo "Every metadata file must contain at least one checkbox item" >&2
  exit 1
fi

for file in "$body_file" "$issue_body_file" "$tasks_file"; do
  if grep -q '^- \[ \]' "$file"; then
    printf 'Unchecked acceptance item in %s\n' "$file" >&2
    exit 1
  fi
done
if grep -q '^- \[ \]' <<<"$commit_message"; then
  echo "Unchecked acceptance item in commit message" >&2
  exit 1
fi

if [[ "$body_boxes" != "$commit_boxes" ]]; then
  echo "PR body and commit message checkbox items must match exactly" >&2
  exit 1
fi
if [[ "$issue_boxes" != "$body_boxes" ]]; then
  echo "Issue and PR body checkbox items must match exactly" >&2
  exit 1
fi
if [[ "$tasks_boxes" != "$body_boxes" ]]; then
  echo "OpenSpec tasks and PR body checkbox items must match exactly" >&2
  exit 1
fi

hooks/openspec-gherkin-check.sh
printf 'PR acceptance metadata OK: %s checked item(s)\n' "$(printf '%s\n' "$body_boxes" | wc -l)"
