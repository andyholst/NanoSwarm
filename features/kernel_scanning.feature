Feature: NanoSwarm issue #15 installed kernel vulnerability scanning
  As a NanoSwarm maintainer
  I want read-only kernel inventory and advisory evidence
  So that kernel vulnerabilities are not hidden by clean user-space packages

  @serial
  Scenario: Running kernel version and installed kernel packages are collected read-only.
    Given kernel scanning sources
    When the sources are read
    Then Running kernel version and installed kernel packages are collected read-only.

  @serial
  Scenario: Inventory includes kernel version/package and explicit uncovered or unavailable status.
    Given kernel scanning sources
    When the sources are read
    Then Inventory includes kernel version/package and explicit uncovered or unavailable status.

  @serial
  Scenario: Findings include kernel version/package, severity, CVE/advisory, fixed version when known, and source.
    Given kernel scanning sources
    When the sources are read
    Then Findings include kernel version/package, severity, CVE/advisory, fixed version when known, and source.

  @serial
  Scenario: Kernel provenance, maintainer, and upstream links use #23 when known; unknown metadata is explicit.
    Given kernel scanning sources
    When the sources are read
    Then Kernel provenance, maintainer, and upstream links use #23 when known; unknown metadata is explicit.

  @serial
  Scenario: Unavailable or uncovered kernel data sources are reported explicitly rather than treated as safe.
    Given kernel scanning sources
    When the sources are read
    Then Unavailable or uncovered kernel data sources are reported explicitly rather than treated as safe.

  @serial
  Scenario: Tests include made-up vulnerable kernel package fixtures to verify CVE detection.
    Given kernel scanning sources
    When the sources are read
    Then Tests include made-up vulnerable kernel package fixtures to verify CVE detection.
