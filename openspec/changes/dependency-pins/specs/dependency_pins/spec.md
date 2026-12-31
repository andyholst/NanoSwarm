# Immutable dependency and CLI pin requirements

This OpenSpec change implements GitHub issue #24: exact Rust dependency pins, committed lockfiles, digest-pinned fallback CLIs, digest-pinned Wolfi validation images, and validation-only Make/Dagger runtime boundaries.

### Scenario: Exact Rust and pipeline dependency pins are locked

Given Cargo manifests and lockfiles
When the manifests and lockfiles are read
Then every direct dependency is exactly pinned and each lockfile contains the pinned version

Test mapping: `rust/tests/dependency_pins_gherkin.rs` and `hooks/rust-pin-check.sh`.

### Scenario: Rust metadata parsing replaces unpinned package CLIs

Given packages.rs
When packages.rs is read
Then pacman and omarchy plugin-list commands are absent and direct metadata parsing is present

Test mapping: `rust/tests/dependency_pins_gherkin.rs` and `rust/src/packages.rs`.

### Scenario: Fallback CLIs are digest-pinned and invoked directly

Given the fallback modules
When packages.rs, local_scan.rs, and pins.rs are read
Then Omarchy agent and Trivy have immutable SHA-256 pins and direct invocation checks

Test mapping: `rust/tests/dependency_pins_gherkin.rs` and `rust/tests/runtime_fallback_cli.rs`.

### Scenario: Missing pins, mutable tags, and lockfile drift are rejected

Given pin validation rules
When fixture strings are evaluated
Then unpinned dependencies, mutable image tags, and lockfile drift are rejected

Test mapping: `rust/tests/dependency_pins_gherkin.rs` and `hooks/rust-pin-check.sh`.

### Scenario: Mutable dependency and remote git operations are absent

Given the pipeline and Rust sources
When the pipeline and Rust sources are read
Then no cargo install --git, git clone, git fetch, git pull, or mutable image tag is present

Test mapping: `rust/tests/dependency_pins_gherkin.rs` and `hooks/rust-pin-check.sh`.

### Scenario: Dagger validation images and CLIs are pinned

Given the validation pipeline
When the pipeline is read
Then RUST_IMAGE and WOLFI_IMAGE are digest-pinned and bash has an exact version pin

Test mapping: `rust/tests/dependency_pins_gherkin.rs` and `hooks/rust-pin-check.sh`.

### Scenario: The pin checker verifies dependencies and lockfiles

Given the pin checker and Makefile
When the hook script and Makefile are read
Then exact pins, lockfile drift, image digests, and pinned Cargo are checked

Test mapping: `rust/tests/dependency_pins_gherkin.rs`, `hooks/rust-pin-check.sh`, and `make dagger-version-check`.

### Scenario: Application runtime obeys the runtime boundary

Given the Makefile and Dagger pipeline
When the Makefile and pipeline are read
Then scan targets and nanoswarm runtime invocation are absent

Test mapping: `rust/tests/dependency_pins_gherkin.rs` and `rust/tests/runtime_boundary_gherkin.rs`.
