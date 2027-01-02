Feature: Bounded advisory lookup for packages without CVE reports

  @serial
  Scenario: Lookup classifies found, no-match, and unknown metadata
    Given lookup sources
    When the sources are read
    Then Lookup classifies found, no-match, and unknown metadata.

  @serial
  Scenario: Invalid lookup input fails before any network access
    Given lookup sources
    When the sources are read
    Then Invalid lookup input fails before any network access.

  @serial
  Scenario: Unavailable lookups never fabricate findings or claim safety
    Given lookup sources
    When the sources are read
    Then Unavailable lookups never fabricate findings or claim safety.

  @serial
  Scenario: Agent prompts analyze uncovered packages without inferring safety
    Given lookup sources
    When the sources are read
    Then Agent prompts analyze uncovered packages without inferring safety.
