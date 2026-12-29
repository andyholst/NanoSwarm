Feature: NanoSwarm PR #6 acceptance criteria
  As a NanoSwarm maintainer
  I want every acceptance criterion to have a test
  So that the PR is verified

  @serial
  Scenario: Architecture documentation names the plugin kind and ID
    Given the NanoSwarm repository
    When the architecture documentation is read
    Then the plugin kind and ID are documented

  @serial
  Scenario: Architecture documentation states the QML/Rust boundary
    Given the NanoSwarm repository
    When the architecture documentation is read
    Then the QML and Rust boundary is documented

  @serial
  Scenario: Plugin validation succeeds
    Given the NanoSwarm plugin directory
    When `omarchy plugin validate` is run
    Then plugin validation succeeds

  @serial
  Scenario: Plugin preview renders without QML errors
    Given the NanoSwarm plugin directory
    When `omarchy agent look plugin` is run
    Then the plugin preview renders

  @serial
  Scenario: Rust tests pass
    Given the Rust backend workspace
    When unit and CLI tests are run
    Then all unit and CLI integration tests pass

  @serial
  Scenario: Rust clippy passes
    Given the Rust backend workspace
    When `cargo clippy -- -D warnings` is run
    Then clippy passes

  @serial
  Scenario: Rust formatting passes
    Given the Rust backend workspace
    When `cargo fmt --check` is run
    Then formatting passes
