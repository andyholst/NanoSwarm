# Docker hardening

## Feature Description
Add read-only Docker image hardening checks with explicit provenance metadata.

## Motivation
Image findings must identify the image, package or layer, severity, advisory, fix, and source without starting or modifying containers.

## Proposed Solution
Use the Docker Rust API for read-only image listing and export, and the digest-pinned Trivy CLI for scanning. Record repository, digest, layer, package, severity, CVE/advisory, fixed version, and source in normalized findings. Mark provenance and maintainer metadata explicitly when unknown. Prefer digest-pinned Chainguard Wolfi/Rust validation images; Alpine is only a local test fallback. Test CVE detection against a real older slim Arch base image pulled by an immutable dated tag and verified by digest.

Test mapping: `rust/tests/docker_hardening_gherkin.rs` and `rust/tests/runtime_fallback_cli.rs`.

### Scenario: Docker inspection does not start or modify containers
Given Docker hardening sources
When the sources are read
Then Docker inspection does not start or modify containers

### Scenario: Docker findings include repository, digest, package, layer, severity, CVE, fixed version, and source
Given Docker hardening sources
When the sources are read
Then Docker findings include repository, digest, package, layer, severity, CVE, fixed version, and source

### Scenario: Docker provenance, maintainer, and advisory links are explicit when unknown
Given Docker hardening sources
When the sources are read
Then Docker provenance, maintainer, and advisory links are explicit when unknown

### Scenario: Docker validation targets prefer digest-pinned minimal images
Given Docker hardening sources
When the sources are read
Then Docker validation targets prefer digest-pinned minimal images

### Scenario: Tests detect CVEs in an older slim Arch base image
Given Docker hardening sources
When the sources are read
Then Tests detect CVEs in an older slim Arch base image
