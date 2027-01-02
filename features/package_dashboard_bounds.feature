Feature: Dashboard sections stay readable when reports are large or imperfect

  @serial
  Scenario: Large package sections are capped, truncated, and never discarded
    Given dashboard sources
    When the sources are read
    Then Large package sections are capped, truncated, and never discarded.

  @serial
  Scenario: One invalid CVE entry is quarantined without discarding the section
    Given dashboard sources
    When the sources are read
    Then One invalid CVE entry is quarantined without discarding the section.

  @serial
  Scenario: Zero findings with uncovered artifacts is not presented as clean
    Given dashboard sources
    When the sources are read
    Then Zero findings with uncovered artifacts is not presented as clean.

  @serial
  Scenario: Long report paths are bounded and deterministic
    Given dashboard sources
    When the sources are read
    Then Long report paths are bounded and deterministic.
