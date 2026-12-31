#!/bin/bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

if [[ $# -ne 2 ]]; then
  echo "Usage: hooks/pr-close-check.sh <pr-title> <pr-body-file>" >&2
  exit 2
fi

title=$1
body_file=$2
commit_message=${COMMIT_MESSAGE:-$(git log -1 --format=%B)}

if grep -q '^Issue #[0-9]' <<<"$commit_message"; then
  echo "Commit message must not contain a separate 'Issue #N' line" >&2
  exit 1
fi
if grep -q '#[0-9]' <<<"$title"; then
  echo "PR title must be issue-neutral; do not repeat #N" >&2
  exit 1
fi

if ! grep -q 'closes #[0-9]' <<<"$commit_message"; then
  echo "Commit message must contain 'closes #N'" >&2
  exit 1
fi
commit_close_count=$(grep -o 'closes #[0-9]\+' <<<"$commit_message" | wc -l)
if [[ "$commit_close_count" -ne 1 ]]; then
  echo "Commit message must contain exactly one 'closes #N'" >&2
  exit 1
fi
commit_issue=$(grep -o 'closes #[0-9]\+' <<<"$commit_message" | head -n 1 || true)

if ! grep -q 'closes #[0-9]' "$body_file"; then
  echo "PR body must contain 'closes #N'" >&2
  exit 1
fi
body_close_count=$(grep -o 'closes #[0-9]\+' "$body_file" | wc -l)
if [[ "$body_close_count" -ne 1 ]]; then
  echo "PR body must contain exactly one 'closes #N'" >&2
  exit 1
fi
body_issue=$(grep -o 'closes #[0-9]\+' "$body_file" | head -n 1 || true)
if [[ "$body_issue" != "$commit_issue" ]]; then
  echo "PR body and commit message must close the same issue" >&2
  exit 1
fi
issue_number=${commit_issue#closes #}
if grep -q "issues/${issue_number}" "$body_file"; then
  echo "PR body must not repeat the issue as a full URL" >&2
  exit 1
fi
body_issue_mentions=$(grep -o "#${issue_number}" "$body_file" | wc -l)
if [[ "$body_issue_mentions" -ne 1 ]]; then
  echo "PR body must mention the closing issue exactly once" >&2
  exit 1
fi

printf 'PR close metadata OK for #%s\n' "$issue_number"
