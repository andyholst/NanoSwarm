# Unified read-only triage dashboard

## Feature Description
Provide an intuitive, read-only QML dashboard that lists installed Omarchy/AUR, Arch, kernel, configuration, local Docker, and open-port artifacts with explicit per-layer severity summaries and selectable evidence, remediation, provenance, and validated links.

## Motivation
Issue #21 requires a unified dashboard rather than separate status-only views. Missing or incomplete reports must never be presented as safe.

## Proposed Solution
Add a read-only `dashboard-status` Rust command that aggregates normalized reports into severity-sorted entries and artifact summaries. Reuse the existing panel detail window for readable evidence and provenance, refresh the dashboard after scans, and register a dedicated `triage_dashboard_gherkin` target in Cargo and the Dagger pipeline. Package scans remain direct pinned CLI actions and do not require Docker images, Make/Dagger application runtime, or external submissions.

Test mapping: `rust/tests/triage_dashboard_gherkin.rs`, dashboard unit tests, and the complete `hooks/pr-preflight.sh` validation suite.

### Scenario: Made-up normalized reports produce a unified dashboard.
Given made-up normalized reports
When `nanoswarm dashboard-status` is run
Then all installed artifact layers are listed with severity-sorted findings and fixed versions and sources.

### Scenario: Missing or unavailable coverage is explicit.
Given an empty report directory
When `nanoswarm dashboard-status` is run
Then missing reports and ports remain unavailable rather than safe.

### Scenario: Selectable dashboard details include evidence, remediation, provenance, and validated links.
Given dashboard sources
When the sources are read
Then selectable entries show readable evidence, remediation, provenance, and HTTPS-only links.

### Scenario: The panel refreshes per-layer summaries after scans without stale results.
Given dashboard refresh sources
When the refresh sources are read
Then per-layer summaries and selection are refreshed after scans.

### Scenario: Dashboard validation is registered without Docker or GitHub Actions runtime.
Given dashboard validation sources
When the validation sources are read
Then the direct read-only CLI and dedicated validation target are present.
