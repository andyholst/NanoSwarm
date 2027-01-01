# Headless plugin integration

## Feature Description
Require a complete NanoSwarm reinstall and a real headless Omarchy GUI integration test before a PR.

## Motivation
Source-only checks and an on-screen preview can miss installation and layer-shell rendering failures. The agent must prove that the installed plugin is enabled and renders without a visible display.

## Proposed Solution
Make `make plugin-test` remove, reinstall, and enable the plugin from the issue worktree; validate the installed plugin; render it with Omarchy's offscreen preview path; and verify the enabled plugin listing. Skip layer-shell panels only in Omarchy's preview mode so the real shell retains its normal panel behavior.

Test mapping: `AGENTS.md`, `BarWidget.qml`, `rust/dagger-pipeline/src/main.rs`, and `rust/tests/headless_plugin_test_gherkin.rs`.

### Scenario: AGENTS requires complete reinstall and headless GUI validation
Given the headless plugin validation sources
When the validation sources are read
Then AGENTS requires complete reinstall and headless GUI validation

Test mapping: `rust/tests/headless_plugin_test_gherkin.rs` and `make plugin-test`.

### Scenario: Preview mode skips the layer-shell panel
Given the NanoSwarm plugin directory
When the validation sources are read
Then preview mode skips the layer-shell panel

Test mapping: `rust/tests/headless_plugin_test_gherkin.rs` and `make omarchy-plugin-validation`.

### Scenario: Complete reinstall and headless GUI integration test passes
Given the NanoSwarm plugin directory
When the complete reinstall and headless GUI integration test is run
Then the complete reinstall and headless GUI integration test passes

Test mapping: `rust/tests/headless_plugin_test_gherkin.rs` and `make plugin-test`.
