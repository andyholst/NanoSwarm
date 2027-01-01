Feature: NanoSwarm issue #22 agent-assisted vulnerability explanation
  As a NanoSwarm user
  I want to explicitly invoke an agent for a selected finding
  So that impact and remediation are explained read-only with exact evidence and safety controls

  @serial
  Scenario: Agent invocation is explicit and read-only.
    Given agent runtime sources
    When runtime sources are read
    Then agent invocation is explicit and read-only.

  @serial
  Scenario: The prompt contains exact finding metadata.
    Given made-up finding report
    When `nanoswarm agent-finding-prompt` is run
    Then the prompt contains exact artifact, layer, version, CVE, severity, fixed version, source, report path, provenance, links, and contribution channel.

  @serial
  Scenario: Unknown provenance and contribution metadata are explicit.
    Given unknown finding report
    When `nanoswarm agent-finding-prompt` is run
    Then unknown provenance and contribution metadata are stated explicitly.

  @serial
  Scenario: The agent explains impact and remediation without unrelated modifications.
    Given agent runtime sources
    When runtime sources are read
    Then the agent is instructed to explain impact and remediation without modifying unrelated files.

  @serial
  Scenario: External submissions follow explicit per-report approval under #9.
    Given agent runtime sources
    When runtime sources are read
    Then external submissions require explicit per-report approval under #9.

  @serial
  Scenario: Hotfix closure requires before/after rescan evidence under #14.
    Given hotfix sources
    When hotfix sources are read
    Then hotfix closure requires before/after rescan evidence under #14.

  @serial
  Scenario: QML and hook validation cover prompt generation and safety boundaries.
    Given validation sources
    When validation sources are read
    Then QML, hook, prompt generation, provenance, and safety boundaries are covered.
