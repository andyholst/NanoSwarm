Feature: NanoSwarm application runtime boundary acceptance criteria
  As a NanoSwarm maintainer
  I want runtime actions to use the installed CLI directly
  So that Make and Dagger remain validation-only

  @serial
  Scenario: Runtime buttons invoke the installed NanoSwarm CLI directly
    Given the QML runtime actions
    When Panel.qml is read
    Then image scanning and agent prompts invoke nanoswarm directly without Make or Dagger

  @serial
  Scenario: Runtime hook invokes the installed NanoSwarm CLI directly
    Given the NanoSwarm runtime hook
    When the hook script is read
    Then the hook invokes nanoswarm agent-prompt directly without Make or Dagger

  @serial
  Scenario: Make scan targets are removed
    Given the Makefile
    When the Makefile is read
    Then scan targets are absent and the test target does not invoke a scan

  @serial
  Scenario: Dagger validation stages do not execute application runtime commands
    Given the Dagger pipeline
    When rust/dagger-pipeline/src/main.rs is read
    Then image and package scan stages are absent and only dashboard validation invokes the CLI

  @serial
  Scenario: Runtime boundary is documented
    Given the agent behavior and README
    When AGENTS.md and README.md are read
    Then the installed CLI boundary is documented and development commands no longer use Make scan targets

  @serial
  Scenario: Metadata parsing and pinned fallback CLIs run directly outside Make and Dagger
    Given the Rust fallback CLI implementation
    When packages.rs, local_scan.rs, and the Dagger pipeline are read
    Then Arch and Omarchy metadata are parsed in Rust; pinned Omarchy and Trivy CLIs run directly; runtime_fallback_cli is not a Make or Dagger stage

  @serial
  Scenario: Validation images are pinned without a second Quickshell process
    Given the validation pipeline and shell entry points
    When the pipeline, Makefile, and QML files are read
    Then containerized validation images are digest-pinned, host-only validation is direct, and no second Quickshell process is started
