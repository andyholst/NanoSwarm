Feature: NanoSwarm PR #16 refactoring acceptance criteria
  As a NanoSwarm maintainer
  I want every acceptance criterion to have a test
  So that the PR is verified

  @serial
  Scenario: Rust refactoring documentation is present
    Given the Rust backend workspace
    When the Rust source and AGENTS.md are read
    Then refactoring documentation is present

  @serial
  Scenario: Made-up vulnerable input is sorted
    Given made-up vulnerable package input
    When the nanoswarm CLI is run with the input
    Then vulnerabilities are sorted by severity

  @serial
  Scenario: Parse benchmark runs
    Given 1000 made-up vulnerability lines
    When the parse benchmark is run
    Then the benchmark completes
