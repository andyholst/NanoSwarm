Feature: NanoSwarm issue #14 hotfix rescan verification
  As a NanoSwarm maintainer
  I want before/after evidence from current vulnerability data
  So that a hotfix is not treated as closed without verification

  @serial
  Scenario: Hotfix version is confirmed in the shipped artifact.
    Given hotfix rescan sources
    When the sources are read
    Then Hotfix version is confirmed in the shipped artifact.

  @serial
  Scenario: The old vulnerable version is absent and the fixed version is present.
    Given hotfix rescan sources
    When the sources are read
    Then The old vulnerable version is absent and the fixed version is present.

  @serial
  Scenario: Rescan uses current vulnerability data.
    Given hotfix rescan sources
    When the sources are read
    Then Rescan uses current vulnerability data.

  @serial
  Scenario: Before/after results include artifact identity/version, CVE/advisory, severity, fixed version, source, and provenance when known.
    Given hotfix rescan sources
    When the sources are read
    Then Before/after results include artifact identity/version, CVE/advisory, severity, fixed version, source, and provenance when known.

  @serial
  Scenario: Findings remain open unless rescan or targeted tests verify closure.
    Given hotfix rescan sources
    When the sources are read
    Then Findings remain open unless rescan or targeted tests verify closure.

  @serial
  Scenario: Before/after tests use older images or packages to verify CVEs are found and hotfixes remove them.
    Given hotfix rescan sources
    When the sources are read
    Then Before/after tests use older images or packages to verify CVEs are found and hotfixes remove them.
