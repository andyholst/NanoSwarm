Feature: NanoSwarm issue #10 cross-cutting scanner quality and safety
  As a NanoSwarm maintainer
  I want reusable Rust scanner modules and fixtures with explicit safety boundaries
  So that package, Docker, configuration, port, kernel, and hotfix checks remain consistent

  @serial
  Scenario: `cargo test`, `cargo clippy -- -D warnings`, and `cargo fmt --check` pass.
    Given scanner quality sources
    When the sources are read
    Then `cargo test`, `cargo clippy -- -D warnings`, and `cargo fmt --check` pass.

  @serial
  Scenario: Tests cover the scanner modules and fixtures tracked in #7/#8/#12/#13/#14/#15.
    Given scanner quality sources
    When the sources are read
    Then Tests cover the scanner modules and fixtures tracked in #7/#8/#12/#13/#14/#15.

  @serial
  Scenario: Scanning logic is read-only and does not execute untrusted package content.
    Given scanner quality sources
    When the sources are read
    Then Scanning logic is read-only and does not execute untrusted package content.

  @serial
  Scenario: Rust code and tests are documented, clean, consistently named, reusable, and keep each `.rs` file at most 1000 lines.
    Given scanner quality sources
    When the sources are read
    Then Rust code and tests are documented, clean, consistently named, reusable, and keep each `.rs` file at most 1000 lines.

  @serial
  Scenario: CI and local validation follow #5.
    Given scanner quality sources
    When the sources are read
    Then CI and local validation follow #5.
