# Cross-cutting scanner quality and safety

## Feature Description
Keep the Rust scanner modules, fixtures, documentation, and validation stages consistent across package, Docker, configuration, port, kernel, and hotfix-rescan checks.

## Motivation
The specific scanner implementations are tracked by #7, #8, #12, #13, #14, and #15. This change verifies their shared quality and safety contract instead of duplicating those implementations.

## Proposed Solution
Add a dedicated `scanner_quality_gherkin` target covering the existing scanner modules and their tests. Document direct quality commands for formatting, testing, and clippy, read-only handling of package content, pinned runtime boundaries, Rust module documentation and the 1000-line limit, and the #5 preflight validation workflow. Run the complete local and Dagger-backed validation suite; do not execute application runtime through Make or Dagger.

Test mapping: `rust/tests/scanner_quality_gherkin.rs`, `hooks/rust-style-check.sh`, `hooks/pr-preflight.sh`, and the existing module-specific Gherkin targets.

### Scenario: `cargo test`, `cargo clippy -- -D warnings`, and `cargo fmt --check` pass.
Given scanner quality sources
When the sources are read
Then `cargo test`, `cargo clippy -- -D warnings`, and `cargo fmt --check` pass.

### Scenario: Tests cover the scanner modules and fixtures tracked in #7/#8/#12/#13/#14/#15.
Given scanner quality sources
When the sources are read
Then Tests cover the scanner modules and fixtures tracked in #7/#8/#12/#13/#14/#15.

### Scenario: Scanning logic is read-only and does not execute untrusted package content.
Given scanner quality sources
When the sources are read
Then Scanning logic is read-only and does not execute untrusted package content.

### Scenario: Rust code and tests are documented, clean, consistently named, reusable, and keep each `.rs` file at most 1000 lines.
Given scanner quality sources
When the sources are read
Then Rust code and tests are documented, clean, consistently named, reusable, and keep each `.rs` file at most 1000 lines.

### Scenario: CI and local validation follow #5.
Given scanner quality sources
When the sources are read
Then CI and local validation follow #5.
