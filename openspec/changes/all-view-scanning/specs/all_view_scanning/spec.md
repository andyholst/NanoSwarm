# Per-view and global scanning controls

## Feature Description
Provide an explicit read-only scan button in each of the six NanoSwarm views and one global button that scans all views directly through the pinned NanoSwarm CLI.

## Motivation
Issue #46 covers the gap left by #38: configuration and ports lack per-view scan actions, and users need a single action to refresh every view.

## Proposed Solution
Add `nanoswarm scan-all-views REPORT_DIR` in `rust/src/all_views.rs`. It invokes the existing package, kernel, hardening, and local-image scanners directly, writes normalized unavailable reports after failures, and records per-view scan and coverage states. Configuration and ports share `configuration-cve-report.json`; ports is derived without another scan. Extend `Panel.qml` with per-view actions for configuration, ports, and Docker plus a global action, and register `all_view_scanning_gherkin` in Cargo and the Dagger pipeline.

Test mapping: `rust/tests/all_view_scanning_gherkin.rs`, `all_views` unit tests, dashboard tests, and `hooks/pr-preflight.sh`.

### Scenario: Every view exposes an explicit per-view scan button.
Given all-view scan sources
When sources are read
Then every view has an explicit per-view scan action.

### Scenario: Each per-view button invokes the correct CLI and report destination.
Given all-view scan sources
When sources are read
Then per-view commands target the correct reports.

### Scenario: The global button invokes the direct all-view scanner.
Given all-view scan sources
When sources are read
Then the global action invokes the direct all-view scanner.

### Scenario: Configuration and ports share one hardening report.
Given configuration and port sources
When configuration and port sources are read
Then configuration and ports share one hardening report.

### Scenario: Global results and failures remain explicit per view.
Given made-up all-view reports
When `nanoswarm dashboard-status` is run
Then global results and failures remain explicit per view.

### Scenario: Runtime scanning remains direct, read-only, and user-controlled.
Given runtime safety sources
When sources are read
Then global scanning remains direct and read-only.

### Scenario: Per-view commands assert success and failure output.
Given a fresh per-view command report directory
When the per-view commands are run
Then per-view command results have explicit success and failure output.

### Scenario: The global command preserves per-view failure output.
Given a fresh global command report directory
When `nanoswarm scan-all-views` is run
Then global command output preserves explicit per-view failures.

### Scenario: Dedicated validation covers every all-view scanning criterion.
Given validation sources
When validation sources are read
Then all-view scanning validation is registered.
