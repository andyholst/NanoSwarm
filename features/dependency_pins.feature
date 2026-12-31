Feature: NanoSwarm immutable dependency and CLI pins
  As a NanoSwarm maintainer
  I want every dependency and fallback CLI to be immutable
  So that builds and runtime behavior are reproducible

  @serial
  Scenario: Exact Rust and pipeline dependency pins are locked
    Given Cargo manifests and lockfiles
    When the manifests and lockfiles are read
    Then every direct dependency is exactly pinned and each lockfile contains the pinned version

  @serial
  Scenario: Rust metadata parsing replaces unpinned package CLIs
    Given packages.rs
    When packages.rs is read
    Then pacman and omarchy plugin-list commands are absent and direct metadata parsing is present

  @serial
  Scenario: Fallback CLIs are digest-pinned and invoked directly
    Given the fallback modules
    When packages.rs, local_scan.rs, and pins.rs are read
    Then Omarchy agent and Trivy have immutable SHA-256 pins and direct invocation checks

  @serial
  Scenario: Missing pins, mutable tags, and lockfile drift are rejected
    Given pin validation rules
    When fixture strings are evaluated
    Then unpinned dependencies, mutable image tags, and lockfile drift are rejected

  @serial
  Scenario: Mutable dependency and remote git operations are absent
    Given the pipeline and Rust sources
    When the pipeline and Rust sources are read
    Then no cargo install --git, git clone, git fetch, git pull, or mutable image tag is present

  @serial
  Scenario: Dagger validation images and CLIs are pinned
    Given the validation pipeline
    When the pipeline is read
    Then RUST_IMAGE and WOLFI_IMAGE are digest-pinned and bash has an exact version pin

  @serial
  Scenario: The pin checker verifies dependencies and lockfiles
    Given the pin checker and Makefile
    When the hook script and Makefile are read
    Then exact pins, lockfile drift, image digests, and pinned Cargo are checked

  @serial
  Scenario: Application runtime obeys the runtime boundary
    Given the Makefile and Dagger pipeline
    When the Makefile and pipeline are read
    Then scan targets and nanoswarm runtime invocation are absent
