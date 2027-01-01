Feature: NanoSwarm issue #49 headless plugin integration
  As a NanoSwarm maintainer
  I want complete reinstall and real headless GUI validation
  So that installation and rendering failures cannot be hidden by source checks

  @serial
  Scenario: AGENTS requires complete reinstall and headless GUI validation
    Given the headless plugin validation sources
    When the validation sources are read
    Then AGENTS requires complete reinstall and headless GUI validation

  @serial
  Scenario: Preview mode skips the layer-shell panel
    Given the NanoSwarm plugin directory
    When the validation sources are read
    Then preview mode skips the layer-shell panel

  @serial
  Scenario: Complete reinstall and headless GUI integration test passes
    Given the NanoSwarm plugin directory
    When the complete reinstall and headless GUI integration test is run
    Then the complete reinstall and headless GUI integration test passes
