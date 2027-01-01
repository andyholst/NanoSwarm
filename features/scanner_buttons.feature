Feature: NanoSwarm issue #38 per-view scanner buttons
  As a NanoSwarm user
  I want direct scan actions in each package view
  So that read-only scans and explicit coverage states are available without Docker or Make/Dagger runtime

  @serial
  Scenario: The Omarchy/AUR package view exposes an explicit read-only scan button.
    Given scanner button sources
    When the sources are read
    Then The Omarchy/AUR package view exposes an explicit read-only scan button.

  @serial
  Scenario: The Arch package view exposes an explicit read-only scan button.
    Given scanner button sources
    When the sources are read
    Then The Arch package view exposes an explicit read-only scan button.

  @serial
  Scenario: The kernel view exposes an explicit read-only scan button.
    Given scanner button sources
    When the sources are read
    Then The kernel view exposes an explicit read-only scan button.

  @serial
  Scenario: Each button invokes the pinned nanoswarm CLI directly and does not require Docker images or Make/Dagger application runtime.
    Given scanner button sources
    When the sources are read
    Then Each button invokes the pinned nanoswarm CLI directly and does not require Docker images or Make/Dagger application runtime.

  @serial
  Scenario: Scan results distinguish vulnerable, uncovered, unavailable, and no-known-vulnerability states.
    Given scanner button sources
    When the sources are read
    Then Scan results distinguish vulnerable, uncovered, unavailable, and no-known-vulnerability states.

  @serial
  Scenario: QML validation and Rust tests cover button actions, CLI boundaries, and explicit statuses.
    Given scanner button sources
    When the sources are read
    Then QML validation and Rust tests cover button actions, CLI boundaries, and explicit statuses.
