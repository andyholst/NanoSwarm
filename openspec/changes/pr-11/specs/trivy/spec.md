# NanoSwarm PR #11 requirements

This OpenSpec change mirrors GitHub issue #11: https://github.com/andyholst/NanoSwarm/issues/11

The direct installed CLI is the only runtime scan path. Local fixture scenarios are implemented by `rust/tests/trivy_gherkin.rs`; Make and Dagger remain validation-only.

## Requirement: Read-only Trivy image scanning and reporting

The scanner must parse Trivy JSON, sort findings, invoke the installed pinned CLI directly at runtime, scan downloaded local Docker images, and write reports outside the Omarchy plugin watch directory.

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

### Scenario: Dagger validation pipeline never executes application scans

Given the Dagger validation pipeline
When the pipeline and Makefile are read
Then application scan stages and Make scan targets are absent while Rust report tests remain

Test mapping: `rust/tests/trivy_gherkin.rs` and `rust/dagger-pipeline/src/main.rs`.

### Scenario: Report destination is outside the plugin watch directory

Given the plugin report directory
When the Makefile is read
Then the default report directory is `~/.local/share/nanoswarm/reports`, outside `~/.config/omarchy/plugins`

Test mapping: `rust/tests/trivy_gherkin.rs` and `Makefile`.

### Scenario: Direct CLI image scanning is configured

Given the direct installed NanoSwarm CLI
When the README is read
Then the direct scan command and user data report path are documented

Test mapping: `rust/tests/trivy_gherkin.rs` and `README.md`.

### Scenario: Docker section displays local CVE report

Given the mounted NanoSwarm reports folder
When the Docker images section is selected
Then `docker-cve-report.json` is displayed in a clickable full-screen detail window; Escape closes it, and the clicked finding shows readable package, severity, fix, and NVD text instead of raw JSON.

Test mapping: `rust/tests/trivy_gherkin.rs`.
