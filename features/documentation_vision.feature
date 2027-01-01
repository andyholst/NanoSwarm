Feature: NanoSwarm issue #40 documentation hierarchy and vision
  As a NanoSwarm user
  I want synchronized Markdown documentation and an explicit plugin vision
  So that behavior, sources, commands, tests, and safety boundaries remain traceable

  @serial
  Scenario: Markdown documentation uses consistent #, ##, and ### hierarchy.
    Given documentation sources
    When the sources are read
    Then Markdown documentation uses consistent #, ##, and ### hierarchy.

  @serial
  Scenario: Sections cross-reference relevant issues, source files, commands, and tests.
    Given documentation sources
    When the sources are read
    Then Sections cross-reference relevant issues, source files, commands, and tests.

  @serial
  Scenario: The vision and rationale for having the plugin are explicit.
    Given documentation sources
    When the sources are read
    Then The vision and rationale for having the plugin are explicit.

  @serial
  Scenario: Documentation is updated when corresponding behavior or validation changes.
    Given documentation sources
    When the sources are read
    Then Documentation is updated when corresponding behavior or validation changes.

  @serial
  Scenario: No GitHub Actions runner or workflow is run.
    Given documentation sources
    When the sources are read
    Then No GitHub Actions runner or workflow is run.
