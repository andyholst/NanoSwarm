Feature: NanoSwarm issue #21 unified read-only triage dashboard
  As a NanoSwarm user
  I want one readable artifact dashboard
  So that installed packages, images, configuration, kernel, and ports remain actionable and explicit

  @serial
  Scenario: Made-up normalized reports produce a unified dashboard.
    Given made-up normalized reports
    When `nanoswarm dashboard-status` is run
    Then all installed artifact layers are listed with severity-sorted findings and fixed versions and sources.

  @serial
  Scenario: Missing or unavailable coverage is explicit.
    Given an empty report directory
    When `nanoswarm dashboard-status` is run
    Then missing reports and ports remain unavailable rather than safe.

  @serial
  Scenario: Selectable dashboard details include evidence, remediation, provenance, and validated links.
    Given dashboard sources
    When the sources are read
    Then selectable entries show readable evidence, remediation, provenance, and HTTPS-only links.

  @serial
  Scenario: The panel refreshes per-layer summaries after scans without stale results.
    Given dashboard refresh sources
    When the refresh sources are read
    Then per-layer summaries and selection are refreshed after scans.

  @serial
  Scenario: Dashboard validation is registered without Docker or GitHub Actions runtime.
    Given dashboard validation sources
    When the validation sources are read
    Then the direct read-only CLI and dedicated validation target are present.
