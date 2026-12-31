Feature: NanoSwarm Docker button acceptance criteria
  As a NanoSwarm maintainer
  I want the Docker view button to use the Rust scanner CLI
  So that runtime behavior does not depend on Make

  @serial
  Scenario: Docker button uses the Rust CLI
    Given the Docker images section
    When the Generate CVE reports button is inspected
    Then the button invokes `nanoswarm scan-local-images` with the report directory and does not invoke Make

  @serial
  Scenario: Local image discovery uses the Docker Rust API
    Given the Docker images section
    When the Generate CVE reports button is inspected
    Then the local scanner uses a pinned Docker Rust API dependency and does not invoke the Docker CLI
