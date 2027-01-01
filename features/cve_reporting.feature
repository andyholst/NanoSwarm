Feature: NanoSwarm issue #9 actionable CVE reporting
  As a NanoSwarm maintainer
  I want severity-grouped actionable reports with an approval-safe upstream path
  So that findings lead to evidence-based reporting without automatic submissions

  @serial
  Scenario: Reports include complete actionable metadata
    Given CVE reporting sources
    When the sources are read
    Then Reports include complete actionable metadata

  @serial
  Scenario: External submissions require explicit per-report confirmation
    Given CVE reporting sources
    When the sources are read
    Then External submissions require explicit per-report confirmation

  @serial
  Scenario: Proposed filings contain reproduction and upstream behavior
    Given CVE reporting sources
    When the sources are read
    Then Proposed filings contain reproduction and upstream behavior

  @serial
  Scenario: Patch and hotfix verification remain explicit
    Given CVE reporting sources
    When the sources are read
    Then Patch and hotfix verification remain explicit

  @serial
  Scenario: Reports use the plugin storage location
    Given CVE reporting sources
    When the sources are read
    Then Reports use the plugin storage location

  @serial
  Scenario: Made-up and older-image reports are stored correctly
    Given CVE reporting sources
    When the sources are read
    Then Made-up and older-image reports are stored correctly
