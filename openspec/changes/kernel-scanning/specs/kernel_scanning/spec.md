# Installed kernel vulnerability scanning

## Feature Description
Collect running-kernel and installed-kernel-package metadata read-only, match it against current advisories, and preserve explicit unavailable or uncovered status.

## Motivation
User-space packages can be clean while the running kernel or installed kernel packages contain vulnerabilities. Kernel source and provenance metadata must not be inferred when unavailable.

## Proposed Solution
Add a Rust kernel module with two direct CLI stages. `kernel-inventory` reads an osrelease file and pacman local database, filters kernel packages rather than headers, and writes running-kernel/package metadata plus explicit unavailable sources. `kernel-scan` reads that inventory and the existing Arch, OSV, and NVD inputs, reuses #12 matching and #9 actionable reporting, and writes kernel CVE and actionable reports. Findings include kernel version/package, installed version, severity, CVE/advisory, fixed version when known, source, upstream URL, maintainer, and contribution channel. Unknown metadata is explicit. Made-up vulnerable kernel package fixtures verify CVE detection; unavailable or uncovered sources are never treated as safe.

Test mapping: `rust/src/kernel.rs`, `rust/src/reporting.rs`, and `rust/tests/kernel_scanning_gherkin.rs`.

### Scenario: Running kernel version and installed kernel packages are collected read-only.
Given kernel scanning sources
When the sources are read
Then Running kernel version and installed kernel packages are collected read-only.

### Scenario: Inventory includes kernel version/package and explicit uncovered or unavailable status.
Given kernel scanning sources
When the sources are read
Then Inventory includes kernel version/package and explicit uncovered or unavailable status.

### Scenario: Findings include kernel version/package, severity, CVE/advisory, fixed version when known, and source.
Given kernel scanning sources
When the sources are read
Then Findings include kernel version/package, severity, CVE/advisory, fixed version when known, and source.

### Scenario: Kernel provenance, maintainer, and upstream links use #23 when known; unknown metadata is explicit.
Given kernel scanning sources
When the sources are read
Then Kernel provenance, maintainer, and upstream links use #23 when known; unknown metadata is explicit.

### Scenario: Unavailable or uncovered kernel data sources are reported explicitly rather than treated as safe.
Given kernel scanning sources
When the sources are read
Then Unavailable or uncovered kernel data sources are reported explicitly rather than treated as safe.

### Scenario: Tests include made-up vulnerable kernel package fixtures to verify CVE detection.
Given kernel scanning sources
When the sources are read
Then Tests include made-up vulnerable kernel package fixtures to verify CVE detection.
