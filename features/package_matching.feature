Feature: NanoSwarm issue #12 package advisory matching
  As a NanoSwarm maintainer
  I want installed package versions matched against advisory data
  So that findings and unavailable coverage are explicit

  @serial
  Scenario: Installed versions use package-manager version semantics
    Given package advisory sources
    When the sources are read
    Then Installed versions use package-manager version semantics

  @serial
  Scenario: Findings include complete package advisory metadata
    Given package advisory sources
    When the sources are read
    Then Findings include complete package advisory metadata

  @serial
  Scenario: Uncovered and unavailable sources are explicit
    Given package advisory sources
    When the sources are read
    Then Uncovered and unavailable sources are explicit

  @serial
  Scenario: Unit tests cover matching and ordering
    Given package advisory sources
    When the sources are read
    Then Unit tests cover matching and ordering

  @serial
  Scenario: Made-up Omarchy and Arch fixtures detect CVEs
    Given package advisory sources
    When the sources are read
    Then Made-up Omarchy and Arch fixtures detect CVEs
