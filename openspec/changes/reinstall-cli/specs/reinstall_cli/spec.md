# Reinstall CLI and GUI button verification

## Feature Description
Require every complete plugin reinstall to install the matching Rust CLI and require real GUI button tests with captured command output.

## Motivation
The QML UI can invoke a stale executable or a different report directory. Exit-status-only tests and source-string checks miss both problems.

## Proposed Solution
Install the locked Rust CLI into `$HOME/.local` during both reinstall paths, verify the real dashboard JSON, and run the committed Hyprland QML harness that clicks all six per-view buttons and the global button. Capture and assert stdout, stderr, and exit status for each command.

Test mapping: `AGENTS.md`, `Panel.qml`, `tests/gui-buttons/shell.qml`, `hooks/gui-button-test.sh`, `rust/dagger-pipeline/src/main.rs`, and `rust/tests/reinstall_cli_gherkin.rs`.

### Scenario: Reinstall sources require the matching CLI and dashboard JSON validation
Given reinstall and GUI test sources
When the sources are read
Then reinstall installs the CLI and validates dashboard output.

Test mapping: `rust/tests/reinstall_cli_gherkin.rs`, `make plugin-reinstall`, and `make plugin-test`.

### Scenario: The committed GUI harness clicks every scan button and asserts output
Given reinstall and GUI test sources
When the GUI button hook is run
Then every clicked button has explicit command output.

Test mapping: `rust/tests/reinstall_cli_gherkin.rs` and `hooks/gui-button-test.sh`.

### Scenario: Dedicated validation covers every reinstall criterion
Given reinstall and GUI test sources
When the sources are read
Then reinstall validation is registered.

Test mapping: `rust/Cargo.toml`, `rust/dagger-pipeline/src/main.rs`, and `hooks/openspec-gherkin-check.sh`.
