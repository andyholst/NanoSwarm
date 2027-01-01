Feature: NanoSwarm issue #51 reinstall CLI and GUI button verification
  As a NanoSwarm maintainer
  I want every plugin reinstall to update the CLI and every GUI scan button to report real output
  So that stale executables and hidden command failures cannot remain in the installed plugin

  @serial
  Scenario: Reinstall sources require the matching CLI and dashboard JSON validation.
    Given reinstall and GUI test sources
    When the sources are read
    Then reinstall installs the CLI and validates dashboard output.

  @serial
  Scenario: The committed GUI harness clicks every scan button and asserts output.
    Given reinstall and GUI test sources
    When the GUI button hook is run
    Then every clicked button has explicit command output.

  @serial
  Scenario: Dedicated validation covers every reinstall criterion.
    Given reinstall and GUI test sources
    When the sources are read
    Then reinstall validation is registered.
