Feature: NanoSwarm issue #5 validation workflow acceptance criteria
  As a NanoSwarm maintainer
  I want every repository change validated locally
  So that unavailable checks are never claimed as passing

  @serial
  Scenario: Dagger CLI and SDK pins are verified before stages
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then Dagger and SDK version checks precede every validation stage

  @serial
  Scenario: Rust tests and lint run through the Dagger pipeline
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then every registered Gherkin target runs through the Dagger pipeline

  @serial
  Scenario: Omarchy validation validates the manifest and renders the preview
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then plugin validation and preview rendering are validation stages

  @serial
  Scenario: Package validation verifies the Rust package
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then the package stage verifies the Rust package

  @serial
  Scenario: Installation verifies installation into a chosen root
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then the install stage exports into the chosen installation root

  @serial
  Scenario: Plugin testing removes and reinstalls, enables, validates, renders, and lists the plugin
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then plugin-test performs the complete Omarchy lifecycle

  @serial
  Scenario: Hook checking validates the Omarchy hook scripts
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then hook-check validates the hook scripts in the pinned Wolfi image

  @serial
  Scenario: PR preflight checks mapping and the complete suite against latest origin/main
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then PR preflight fetches latest origin/main, checks mapping and version increment, runs the complete suite, and checks the diff

  @serial
  Scenario: Every acceptance criterion is mapped to a concrete test or validation stage
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then the dedicated spec, feature, and registered Cucumber target cover the workflow

  @serial
  Scenario: The qmllint fallback states the omission
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then qmllint fallback is explicit and documented

  @serial
  Scenario: No GitHub Actions runners or workflows are run
    Given the validation pipeline and Makefile
    When the validation sources are read
    Then GitHub Actions workflows are absent and prohibited
