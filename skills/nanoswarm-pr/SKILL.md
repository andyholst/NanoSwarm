---
name: nanoswarm-pr
description: Use when creating or updating NanoSwarm PRs with correct issue-closing metadata.
---

# NanoSwarm PR workflow

- Read the live GitHub issue body and comments before implementing; check for an existing PR with the same issue number.
- Squash the implementation into one coherent, atomic commit.
- The commit message must contain exactly one literal `closes #N`; do not add a separate `Issue #N` line.
- Keep the PR title issue-neutral; do not repeat `#N` in the title.
- The PR body must contain exactly one literal `closes #N`; do not repeat `#N` elsewhere or add a full issue URL.
- Before creating or updating a PR, run `hooks/pr-close-check.sh <pr-title> <pr-body-file>` and require it to pass.
- After pushing, read the PR back and verify its head SHA, base branch, title, body, and files.
- Do not push directly to `main` or merge without user approval.
