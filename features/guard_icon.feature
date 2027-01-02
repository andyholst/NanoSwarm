Feature: NanoSwarm issue #39 aggregated guard icon
  As a NanoSwarm user
  I want one guard icon to summarize unresolved vulnerability severity
  So that critical, high, resolved, and incomplete states are visible without unsafe assumptions

  @serial
  Scenario: The guard icon aggregates critical and high findings across package views.
    Given guard icon sources
    When the sources are read
    Then The guard icon aggregates critical and high findings across package views.

  @serial
  Scenario: Critical unresolved findings produce red; high-only findings produce yellow; resolved complete scans produce green.
    Given guard icon sources
    When the sources are read
    Then Critical unresolved findings produce red; high-only findings produce yellow; resolved complete scans produce green.

  @serial
  Scenario: Unavailable, uncovered, and stale states are explicit and never treated as safe.
    Given guard icon sources
    When the sources are read
    Then Unavailable, uncovered, and stale states are explicit and never treated as safe.

  @serial
  Scenario: The icon does not modify packages, configurations, repositories, or external targets.
    Given guard icon sources
    When the sources are read
    Then The icon does not modify packages, configurations, repositories, or external targets.

  @serial
  Scenario: Rust and QML tests cover aggregation, color selection, and unavailable states.
    Given guard icon sources
    When the sources are read
    Then Rust and QML tests cover aggregation, color selection, and unavailable states.
    And Every shipped i18n catalog has full key parity with English
