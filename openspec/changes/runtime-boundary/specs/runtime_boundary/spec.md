# Runtime boundary requirements

This OpenSpec change implements the application runtime boundary: QML Rust application actions invoke the installed pinned `nanoswarm` CLI directly, and hook actions invoke their installed Omarchy CLIs directly, while Make and Dagger are restricted to tests, linting, CI, packaging, installation, and plugin validation.

### Scenario: Runtime buttons invoke the installed NanoSwarm CLI directly

Given the QML runtime actions
When Panel.qml is read
Then image scanning and agent prompts invoke `nanoswarm` directly without Make or Dagger

Test mapping: `rust/tests/runtime_boundary_gherkin.rs` and `Panel.qml`.

### Scenario: Runtime hook invokes the installed NanoSwarm CLI directly

Given the NanoSwarm runtime hook
When the hook script is read
Then the hook invokes `nanoswarm agent-prompt` directly without Make or Dagger

Test mapping: `rust/tests/runtime_boundary_gherkin.rs` and `hooks/nanoswarm-agent.sh`.

### Scenario: Make scan targets are removed

Given the Makefile
When the Makefile is read
Then scan targets are absent and the test target does not invoke a scan

Test mapping: `rust/tests/runtime_boundary_gherkin.rs` and `Makefile`.

### Scenario: Dagger validation stages do not execute application runtime commands

Given the Dagger pipeline
When `rust/dagger-pipeline/src/main.rs` is read
Then image and package scan stages are absent and only dashboard validation invokes the CLI

Test mapping: `rust/tests/runtime_boundary_gherkin.rs` and `rust/dagger-pipeline/src/main.rs`.

### Scenario: Runtime boundary is documented

Given the agent behavior and README
When `AGENTS.md` and `README.md` are read
Then the installed CLI boundary is documented and development commands no longer use Make scan targets

Test mapping: `rust/tests/runtime_boundary_gherkin.rs`, `AGENTS.md`, and `README.md`.

### Scenario: Metadata parsing and pinned fallback CLIs run directly outside Make and Dagger

Given the Rust fallback CLI implementation
When `packages.rs`, `local_scan.rs`, and the Dagger pipeline are read
Then Arch and Omarchy metadata are parsed in Rust; pinned Omarchy and Trivy CLIs run directly; `runtime_fallback_cli` is not a Make or Dagger stage

Test mapping: `rust/tests/runtime_boundary_gherkin.rs` and `rust/tests/runtime_fallback_cli.rs`.

### Scenario: Validation images are pinned without a second Quickshell process

Given the validation pipeline and shell entry points
When the pipeline, Makefile, and QML files are read
Then containerized validation images are digest-pinned, host-only validation is direct, and no second Quickshell process is started

Test mapping: `rust/tests/runtime_boundary_gherkin.rs`, `rust/dagger-pipeline/src/main.rs`, `Makefile`, and `Panel.qml`.

## Issue #25 acceptance mapping

- AC1: QML and hook runtime actions use the installed `nanoswarm` CLI directly — runtime button and runtime hook scenarios.
- AC2: Rust fallback CLIs run directly at runtime — fallback CLI scenario and `rust/tests/runtime_fallback_cli.rs`.
- AC3: Runtime fallback calls are direct, not Make/Dagger stages — fallback CLI scenario and the absence of `runtime_fallback_cli` in the pipeline.
- AC4: No Make or Dagger stage executes `nanoswarm` application runtime commands — Dagger validation scenario.
- AC5: Existing Make scan targets are removed — Make scan targets scenario.
- AC6: Direct runtime commands and fallback integration are documented — runtime boundary documentation scenario.
- AC7: `make test` is validation only — Make scan targets and Dagger validation scenarios; `runtime_fallback_cli` is excluded from the pipeline test stage.
- AC8: Validation stages use digest-pinned Wolfi-based images and pinned CLIs — validation image scenario, `hooks/rust-pin-check.sh`, and `make hook-check`.
- AC9: Direct runtime and fallback integration tests pass while Make/Dagger runtime paths are absent — `runtime_boundary_gherkin.rs` and the direct `runtime_fallback_cli` test command.
- AC10: No second Quickshell process or Dagger runtime path is introduced — validation isolation scenario.
