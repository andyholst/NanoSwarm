# Post-merge plugin validation

This OpenSpec change mirrors GitHub issue #59.

Each scenario below is mirrored in `features/post_merge_plugin_validation.feature` and implemented by the dedicated Rust Cucumber target `rust/tests/post_merge_plugin_validation_gherkin.rs`.

## Requirement: Documented post-merge plugin reinstall and pentest validation

The agent behavior file must require integration of the latest upstream `main`, a complete plugin reinstall through `make plugin-test`, and pentest validation through `make test` and `agent_pentest_gherkin` before merged-worktree cleanup.

### Scenario: Post-merge plugin reinstall and pentest validation are documented
Given a merged PR and the latest upstream main
When the agent behavior file is read
Then Post-merge plugin reinstall and pentest validation are documented

Test mapping: `AGENTS.md`, `rust/tests/post_merge_plugin_validation_gherkin.rs`, and Make validation.
