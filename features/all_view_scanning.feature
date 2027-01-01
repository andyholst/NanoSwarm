Feature: NanoSwarm issue #46 per-view and global scanning controls
  As a NanoSwarm user
  I want per-view scan buttons and one global all-view scan button
  So that every view can be scanned read-only with explicit coverage and failures

  @serial
  Scenario: Every view exposes an explicit per-view scan button.
    Given all-view scan sources
    When sources are read
    Then every view has an explicit per-view scan action.

  @serial
  Scenario: Each per-view button invokes the correct CLI and report destination.
    Given all-view scan sources
    When sources are read
    Then per-view commands target the correct reports.

  @serial
  Scenario: The global button invokes the direct all-view scanner.
    Given all-view scan sources
    When sources are read
    Then the global action invokes the direct all-view scanner.

  @serial
  Scenario: Configuration and ports share one hardening report.
    Given configuration and port sources
    When configuration and port sources are read
    Then configuration and ports share one hardening report.

  @serial
  Scenario: Global results and failures remain explicit per view.
    Given made-up all-view reports
    When `nanoswarm dashboard-status` is run
    Then global results and failures remain explicit per view.

  @serial
  Scenario: Runtime scanning remains direct, read-only, and user-controlled.
    Given runtime safety sources
    When sources are read
    Then global scanning remains direct and read-only.

  @serial
  Scenario: Per-view commands assert success and failure output.
    Given a fresh per-view command report directory
    When the per-view commands are run
    Then per-view command results have explicit success and failure output.

  @serial
  Scenario: The global command preserves per-view failure output.
    Given a fresh global command report directory
    When `nanoswarm scan-all-views` is run
    Then global command output preserves explicit per-view failures.

  @serial
  Scenario: Dedicated validation covers every all-view scanning criterion.
    Given validation sources
    When validation sources are read
    Then all-view scanning validation is registered.
