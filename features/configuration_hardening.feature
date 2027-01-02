Feature: NanoSwarm issue #13 configuration and listening-port hardening
  As a NanoSwarm maintainer
  I want read-only configuration and socket checks
  So that hardening findings and unavailable coverage are explicit

  @serial
  Scenario: Read-only configuration checks never modify configuration files.
    Given hardening sources
    When the sources are read
    Then Read-only configuration checks never modify configuration files.

  @serial
  Scenario: Findings include exact path, evidence, severity, and remediation.
    Given hardening sources
    When the sources are read
    Then Findings include exact path, evidence, severity, and remediation.

  @serial
  Scenario: Firewall, SSH, sudo, sysctl, plugin download/execution, and listening-port checks report explicit coverage or unavailable status.
    Given hardening sources
    When the sources are read
    Then Firewall, SSH, sudo, sysctl, plugin download/execution, and listening-port checks report explicit coverage or unavailable status.

  @serial
  Scenario: Open listening ports include host, port, protocol, and evidence.
    Given hardening sources
    When the sources are read
    Then Open listening ports include host, port, protocol, and evidence.

  @serial
  Scenario: Missing or unavailable sources are reported explicitly rather than treated as safe.
    Given hardening sources
    When the sources are read
    Then Missing or unavailable sources are reported explicitly rather than treated as safe.

  @serial
  Scenario: Made-up insecure configuration fixtures verify hardening findings.
    Given hardening sources
    When the sources are read
    Then Made-up insecure configuration fixtures verify hardening findings.

  @serial
  Scenario: Loopback, tailnet, local, and mDNS sockets are inventory only, not high findings.
    Given hardening sources
    When the sources are read
    Then Loopback, tailnet, local, and mDNS sockets are inventory only, not high findings.

  @serial
  Scenario: Wildcard sockets are high findings and UDP sockets are bound sockets.
    Given hardening sources
    When the sources are read
    Then Wildcard sockets are high findings and UDP sockets are bound sockets.

  @serial
  Scenario: The ports view is derived from configuration findings and inventory.
    Given hardening sources
    When the sources are read
    Then The ports view is derived from configuration findings and inventory.
