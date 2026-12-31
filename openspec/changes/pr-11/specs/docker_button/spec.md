# Docker button requirements

This OpenSpec change covers the Docker-view button behavior for PR #11.

## Requirement: Docker button uses the installed Rust scanner CLI

The Generate CVE reports button must invoke the installed `nanoswarm scan-local-images` command directly with the NanoSwarm report directory. It must never invoke Make. Make targets remain development and test-validation entry points.

### Scenario: Docker button uses the Rust CLI

Given the Docker images section
When the Generate CVE reports button is inspected
Then the button invokes `nanoswarm scan-local-images` with the report directory and does not invoke Make

Test mapping: `rust/tests/docker_button_gherkin.rs`.

## Requirement: Local image discovery uses the Docker Rust API

The local scanner must list and export installed images through the pinned `bollard` Docker API dependency. It must not invoke the Docker CLI; Trivy remains the pinned scanner CLI.

### Scenario: Local image discovery uses the Docker Rust API

Given the Docker images section
When the Generate CVE reports button is inspected
Then the local scanner uses a pinned Docker Rust API dependency and does not invoke the Docker CLI

Test mapping: `rust/tests/docker_button_gherkin.rs`.
