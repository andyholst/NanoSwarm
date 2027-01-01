# Aggregated guard icon

## Feature Description
Aggregate normalized Docker, Omarchy, Arch, configuration, and kernel reports into one guard icon with red, yellow, green, and unavailable states.

## Motivation
Issue #39 requires a single aggregated vulnerability indicator. A green icon must not hide critical/high findings or incomplete scan coverage.

## Proposed Solution
Add a read-only `guard-status` CLI command and a QML guard glyph. The Rust aggregator counts unresolved critical/high findings, resolved findings, uncovered entries, and unavailable reports. The QML icon uses the aggregated color and translated tooltip without modifying packaged Omarchy files.

Test mapping: `rust/tests/guard_icon_gherkin.rs`, guard unit tests, and Omarchy plugin validation/rendering.

### Scenario: The guard icon aggregates critical and high findings across package views.
Given guard icon sources
When the sources are read
Then The guard icon aggregates critical and high findings across package views.

### Scenario: Critical unresolved findings produce red; high-only findings produce yellow; resolved complete scans produce green.
Given guard icon sources
When the sources are read
Then Critical unresolved findings produce red; high-only findings produce yellow; resolved complete scans produce green.

### Scenario: Unavailable, uncovered, and stale states are explicit and never treated as safe.
Given guard icon sources
When the sources are read
Then Unavailable, uncovered, and stale states are explicit and never treated as safe.

### Scenario: The icon does not modify packages, configurations, repositories, or external targets.
Given guard icon sources
When the sources are read
Then The icon does not modify packages, configurations, repositories, or external targets.

### Scenario: Rust and QML tests cover aggregation, color selection, and unavailable states.
Given guard icon sources
When the sources are read
Then Rust and QML tests cover aggregation, color selection, and unavailable states.
