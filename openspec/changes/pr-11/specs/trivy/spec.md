# NanoSwarm PR #11 requirements

This OpenSpec change mirrors GitHub issue #11: https://github.com/andyholst/NanoSwarm/issues/11

The pinned Wolfi stage changes are included because issue #11 requires a digest-pinned Wolfi scanner. Local fixture scenarios are implemented by `rust/tests/trivy_gherkin.rs`; the older-image scan is validated by `make scan-image`.

## Requirement: Read-only Trivy image scanning and reporting

The scanner must parse Trivy JSON, sort findings, run through Dagger in a pinned Wolfi image, scan downloaded local Docker images, and write reports outside the Omarchy plugin watch directory.

### Scenario: Made-up Trivy JSON is parsed and sorted

Given made-up Trivy JSON
When the JSON is parsed and sorted
Then image, package, CVE, severity, fixed version, and source are preserved

Test mapping: `rust/tests/trivy_gherkin.rs` and `rust/src/scanner.rs`.

### Scenario: CLI prints made-up image findings

Given a made-up image report file
When `nanoswarm parse-image-report` is run
Then findings are printed in severity order

Test mapping: `rust/tests/trivy_gherkin.rs` and `rust/tests/cli.rs`.

### Scenario: Dagger scanner uses pinned Wolfi image and local Docker images

Given the scan-image stage
When the pipeline and Makefile are read
Then Docker save is read-only, Trivy runs in a digest-pinned Wolfi image, `IMAGE=local` scans downloaded Docker image IDs, and Rust tests cover Trivy exec arguments and JSON report writing

Test mapping: `rust/tests/trivy_gherkin.rs` and `hooks/rust-pin-check.sh`.

### Scenario: Report destination is outside the plugin watch directory

Given the plugin report directory
When the Makefile is read
Then the default report directory is `~/.local/share/nanoswarm/reports`, outside `~/.config/omarchy/plugins`

Test mapping: `rust/tests/trivy_gherkin.rs` and `make scan-image`.

### Scenario: Older Arch image scan is configured

Given an older digest-pinned Arch image
When the README is read
Then the older Arch image and user data report path are documented

Test mapping: `rust/tests/trivy_gherkin.rs` and `make scan-image`.

### Scenario: Docker section displays local CVE report

Given the mounted NanoSwarm reports folder
When the Docker images section is selected
Then `docker-cve-report.json` is displayed in a clickable full-screen detail window; Escape closes it, and the clicked finding shows readable package, severity, fix, and NVD text instead of raw JSON.

Test mapping: `rust/tests/trivy_gherkin.rs`.
