# Configuration and listening-port hardening

## Feature Description
Read configuration and listening-port evidence without modifying configuration files, and write normalized hardening reports with explicit coverage and unavailable statuses.

## Motivation
Missing hardening controls and open ports require actionable evidence. Configuration changes must never be applied implicitly, and unreadable sources must not be treated as safe.

## Proposed Solution
Add a Rust hardening module that reads bounded firewall, SSH, sudo, sysctl, plugin manifest, and `/proc/net` files. Detect insecure policy, directives, wildcard passwordless sudo rules, sysctl values, remote pipe-to-shell plugin commands, and listening sockets. Preserve exact path, evidence, severity, remediation, host, port, protocol, and source in normalized findings. Expose `nanoswarm scan-hardening OUTPUT_JSON`, allow the `configuration` section in the actionable-report aggregator, and test made-up insecure fixtures plus missing, unreadable, and IPv6 sources.

Test mapping: `rust/tests/configuration_hardening_gherkin.rs`, `rust/src/hardening.rs`, and `rust/src/reporting.rs`.

### Scenario: Read-only configuration checks never modify configuration files.
Given hardening sources
When the sources are read
Then Read-only configuration checks never modify configuration files.

### Scenario: Findings include exact path, evidence, severity, and remediation.
Given hardening sources
When the sources are read
Then Findings include exact path, evidence, severity, and remediation.

### Scenario: Firewall, SSH, sudo, sysctl, plugin download/execution, and listening-port checks report explicit coverage or unavailable status.
Given hardening sources
When the sources are read
Then Firewall, SSH, sudo, sysctl, plugin download/execution, and listening-port checks report explicit coverage or unavailable status.

### Scenario: Open listening ports include host, port, protocol, and evidence.
Given hardening sources
When the sources are read
Then Open listening ports include host, port, protocol, and evidence.

### Scenario: Missing or unavailable sources are reported explicitly rather than treated as safe.
Given hardening sources
When the sources are read
Then Missing or unavailable sources are reported explicitly rather than treated as safe.

### Scenario: Made-up insecure configuration fixtures verify hardening findings.
Given hardening sources
When the sources are read
Then Made-up insecure configuration fixtures verify hardening findings.

### Scenario: Loopback, tailnet, local, and mDNS sockets are inventory only, not high findings.
Given loopback, tailnet, local, or mDNS socket fixtures
When scan_hardening reads /proc/net fixtures
Then those sockets appear in the inventory with a scope and no high finding is emitted for them.

### Scenario: Wildcard sockets are high findings and UDP sockets are bound sockets.
Given a wildcard TCP listener and a wildcard UDP socket
When scan_hardening reads /proc/net fixtures
Then the TCP listener is a high wildcard finding and the UDP socket is a bound socket with kind bound.

### Scenario: The ports view is derived from configuration findings and inventory.
Given a configuration report with findings and inventory-only sockets
When dashboard_status renders the ports section
Then the ports section includes both, is marked derived, and does not claim independent coverage.
