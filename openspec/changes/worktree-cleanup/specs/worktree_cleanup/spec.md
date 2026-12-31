# Worktree cleanup after merged PRs

This OpenSpec change mirrors GitHub issue #19.

Each scenario below is mirrored in `features/worktree_cleanup.feature` and implemented by the dedicated Rust Cucumber target `rust/tests/worktree_cleanup_gherkin.rs`.

## Requirement: Documented merged-PR worktree cleanup

The agent behavior file must require cleanup of the related worktree and any merged local branch after a PR is merged and after fetching or pulling the latest upstream `main`.

### Scenario: Merged PR worktree cleanup is documented

Given a merged PR and the latest upstream main
When the agent behavior file is read
Then the cleanup rule is documented

Test mapping: `rust/tests/worktree_cleanup_gherkin.rs`.
