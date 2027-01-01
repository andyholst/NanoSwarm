Feature: NanoSwarm issue #23 artifact provenance and validated links
  As a NanoSwarm user
  I want installed artifacts and vulnerability details to expose their origin and safe upstream links
  So that provenance is explicit and detail views can open validated HTTPS sources

  @serial
  Scenario: Pacman metadata supplies maintainer, upstream URL, repository URL, and explicit unknown values.
    Given provenance link sources
    When the sources are read
    Then Pacman metadata supplies maintainer, upstream URL, repository URL, and explicit unknown values.

  @serial
  Scenario: Omarchy plugin manifests supply author and upstream metadata, with unknown values when absent.
    Given provenance link sources
    When the sources are read
    Then Omarchy plugin manifests supply author and upstream metadata, with unknown values when absent.

  @serial
  Scenario: Docker image findings retain repository, digest, layer, and package-layer or SBOM provenance when available.
    Given provenance link sources
    When the sources are read
    Then Docker image findings retain repository, digest, layer, and package-layer or SBOM provenance when available.

  @serial
  Scenario: Only validated HTTPS links open a browser; unsafe or malformed links are rejected.
    Given provenance link sources
    When the sources are read
    Then Only validated HTTPS links open a browser; unsafe or malformed links are rejected.

  @serial
  Scenario: Every vulnerability detail view exposes labeled CVE, advisory, maintainer, and repository links using plain text and browser navigation.
    Given provenance link sources
    When the sources are read
    Then Every vulnerability detail view exposes labeled CVE, advisory, maintainer, and repository links using plain text and browser navigation.
