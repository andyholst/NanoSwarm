# Hotfix rescan verification

## Feature Description
Rescan before and after package inventories with current vulnerability data and record evidence that a hotfix removes the old vulnerable version.

## Motivation
A merged patch or version bump is not proof of closure. The shipped artifact must contain the hotfix version, the old version must be absent, and current rescans must clear the findings.

## Proposed Solution
Add a Rust hotfix module that reuses the existing advisory matcher and #9 actionable-report workflow. Accept before/after package inventory JSON and current Arch, OSV, and NVD JSON. Rescan both snapshots with the same current data, confirm the exact hotfix version is present and old versions are absent, and mark findings closed only when all evidence checks pass. Write normalized before/after reports, actionable before/after reports, and a comparison report containing artifact identity/version, CVE/advisory, severity, fixed version, source, and provenance when known. Test made-up older packages that detect the CVE before the hotfix and verify closure afterward.

Test mapping: `rust/tests/hotfix_rescan_gherkin.rs`, `rust/src/hotfix.rs`, `rust/src/advisories.rs`, and `rust/src/reporting.rs`.

### Scenario: Hotfix version is confirmed in the shipped artifact.
Given hotfix rescan sources
When the sources are read
Then Hotfix version is confirmed in the shipped artifact.

### Scenario: The old vulnerable version is absent and the fixed version is present.
Given hotfix rescan sources
When the sources are read
Then The old vulnerable version is absent and the fixed version is present.

### Scenario: Rescan uses current vulnerability data.
Given hotfix rescan sources
When the sources are read
Then Rescan uses current vulnerability data.

### Scenario: Before/after results include artifact identity/version, CVE/advisory, severity, fixed version, source, and provenance when known.
Given hotfix rescan sources
When the sources are read
Then Before/after results include artifact identity/version, CVE/advisory, severity, fixed version, source, and provenance when known.

### Scenario: Findings remain open unless rescan or targeted tests verify closure.
Given hotfix rescan sources
When the sources are read
Then Findings remain open unless rescan or targeted tests verify closure.

### Scenario: Before/after tests use older images or packages to verify CVEs are found and hotfixes remove them.
Given hotfix rescan sources
When the sources are read
Then Before/after tests use older images or packages to verify CVEs are found and hotfixes remove them.
