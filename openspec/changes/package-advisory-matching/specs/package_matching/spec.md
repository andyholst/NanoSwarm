# Package advisory matching

## Feature Description
Match installed Omarchy and Arch package versions against Arch Security Tracker and OSV advisories, enrich matched CVEs with NVD data, and write normalized reports with explicit coverage status.

## Motivation
Package inventory alone does not prove vulnerability coverage. Package-manager version semantics and explicit unavailable sources are required for actionable package reports.

## Proposed Solution
Add a Rust advisory-matching module that reuses existing package enumeration, Arch tracker parsing, version comparison, and scanning helpers. Match OSV affected package/ecosystem ranges using introduced, fixed, and last_affected events. Use NVD records to enrich matching CVE identifiers with severity and advisory URLs, while explicitly marking NVD package-version matching unavailable because standard NVD records do not provide those ranges. Sort findings by severity, preserve package origin and advisory source, report uncovered packages, and record source read/parse failures. Expose `nanoswarm match-package-advisories SECTION TRACKER_JSON OSV_JSON NVD_JSON OUTPUT_JSON` and test made-up vulnerable Omarchy and Arch fixtures.

Test mapping: `rust/tests/package_matching_gherkin.rs`, `rust/src/advisories.rs`, and `rust/src/packages.rs`.

### Scenario: Installed versions use package-manager version semantics
Given package advisory sources
When the sources are read
Then Installed versions use package-manager version semantics

### Scenario: Findings include complete package advisory metadata
Given package advisory sources
When the sources are read
Then Findings include complete package advisory metadata

### Scenario: Uncovered and unavailable sources are explicit
Given package advisory sources
When the sources are read
Then Uncovered and unavailable sources are explicit

### Scenario: Unit tests cover matching and ordering
Given package advisory sources
When the sources are read
Then Unit tests cover matching and ordering

### Scenario: Made-up Omarchy and Arch fixtures detect CVEs
Given package advisory sources
When the sources are read
Then Made-up Omarchy and Arch fixtures detect CVEs
