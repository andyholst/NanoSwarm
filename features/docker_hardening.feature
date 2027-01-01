Feature: NanoSwarm issue #8 Docker image hardening
  As a NanoSwarm maintainer
  I want read-only Docker image hardening checks
  So that findings are metadata-rich without modifying containers

  @serial
  Scenario: Docker inspection does not start or modify containers
    Given Docker hardening sources
    When the sources are read
    Then Docker inspection does not start or modify containers

  @serial
  Scenario: Docker findings include repository, digest, package, layer, severity, CVE, fixed version, and source
    Given Docker hardening sources
    When the sources are read
    Then Docker findings include repository, digest, package, layer, severity, CVE, fixed version, and source

  @serial
  Scenario: Docker provenance, maintainer, and advisory links are explicit when unknown
    Given Docker hardening sources
    When the sources are read
    Then Docker provenance, maintainer, and advisory links are explicit when unknown

  @serial
  Scenario: Docker validation targets prefer digest-pinned minimal images
    Given Docker hardening sources
    When the sources are read
    Then Docker validation targets prefer digest-pinned minimal images

  @serial
  Scenario: Tests detect CVEs in an older slim Arch base image
    Given Docker hardening sources
    When the sources are read
    Then Tests detect CVEs in an older slim Arch base image
