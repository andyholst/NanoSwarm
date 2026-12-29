# NanoSwarm PR #6 requirements

This OpenSpec change mirrors GitHub issues #1-#3. Issues #4, #5, and #7-#10 remain open and are not claimed by this PR.

Each scenario below is mirrored in `features/nanoswarm.feature` and implemented by the dedicated Rust Cucumber test target `rust/tests/nanoswarm_gherkin.rs`.

## Requirement: Architecture and language boundaries

The architecture documentation must name the plugin kind and ID and state that QML is required for the Omarchy shell UI while Rust is limited to backend, CLI, or tooling.

### Scenario: Architecture documentation names the plugin kind and ID

Given the NanoSwarm repository
When the architecture documentation is read
Then the plugin kind and ID are documented

Test mapping: `rust/tests/nanoswarm_gherkin.rs`.

### Scenario: Architecture documentation states the QML/Rust boundary

Given the NanoSwarm repository
When the architecture documentation is read
Then the QML and Rust boundary is documented

Test mapping: `rust/tests/nanoswarm_gherkin.rs`.

## Requirement: Plugin validation and preview

The plugin must validate and render without QML errors.

### Scenario: Plugin validation succeeds

Given the NanoSwarm plugin directory
When `omarchy plugin validate` is run
Then plugin validation succeeds

Test mapping: `rust/tests/nanoswarm_gherkin.rs` and `make omarchy-plugin-validation`.

### Scenario: Plugin preview renders without QML errors

Given the NanoSwarm plugin directory
When `omarchy agent look plugin` is run
Then the plugin preview renders

Test mapping: `rust/tests/nanoswarm_gherkin.rs` and `make omarchy-plugin-validation`.

## Requirement: Rust backend checks

The Rust workspace must pass tests, clippy, and formatting checks.

### Scenario: Rust tests pass

Given the Rust backend workspace
When unit and CLI tests are run
Then all unit and CLI integration tests pass

Test mapping: `rust/tests/nanoswarm_gherkin.rs`, `make test`, and `rust/tests/cli.rs`.

### Scenario: Rust clippy passes

Given the Rust backend workspace
When `cargo clippy -- -D warnings` is run
Then clippy passes

Test mapping: `rust/tests/nanoswarm_gherkin.rs` and `make lint`.

### Scenario: Rust formatting passes

Given the Rust backend workspace
When `cargo fmt --check` is run
Then formatting passes

Test mapping: `rust/tests/nanoswarm_gherkin.rs` and `make lint`.
