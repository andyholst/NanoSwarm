# NanoSwarm PR #16 refactoring requirements

This OpenSpec change mirrors GitHub issue #16. Older-image CVE detection remains tracked in issues #11, #12, and #15.

Each scenario below is mirrored in `features/refactor.feature` and implemented by the dedicated Rust Cucumber target `rust/tests/refactor_gherkin.rs`.

## Requirement: Documented reusable Rust refactoring

The Rust source and AGENTS.md must document the refactoring behavior, reusable helpers, benchmarks, and the prohibition on GitHub Actions runners/workflows.

### Scenario: Rust refactoring documentation is present

Given the Rust backend workspace
When the Rust source and AGENTS.md are read
Then refactoring documentation is present

Test mapping: `rust/tests/refactor_gherkin.rs`.

## Requirement: Made-up vulnerable input is handled

The CLI must accept case-insensitive severity and sort made-up vulnerable input correctly.

### Scenario: Made-up vulnerable input is sorted

Given made-up vulnerable package input
When the nanoswarm CLI is run with the input
Then vulnerabilities are sorted by severity

Test mapping: `rust/tests/refactor_gherkin.rs` and `rust/tests/cli.rs`.

## Requirement: Parse benchmark runs

The parser benchmark must process 1000 made-up vulnerability lines and report its elapsed time.

### Scenario: Parse benchmark runs

Given 1000 made-up vulnerability lines
When the parse benchmark is run
Then the benchmark completes

Test mapping: `rust/tests/refactor_gherkin.rs` and `rust/src/main.rs`.
