# Configuration and listening-port hardening tasks

- [x] Read-only configuration checks never modify configuration files. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hardening::tests::configuration_scan_is_read_only rc=0.
- [x] Findings include exact path, evidence, severity, and remediation. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hardening::tests::insecure_configuration_fixtures_produce_findings rc=0.
- [x] Firewall, SSH, sudo, sysctl, plugin download/execution, and listening-port checks report explicit coverage or unavailable status. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hardening::tests::insecure_configuration_fixtures_produce_findings rc=0.
- [x] Open listening ports include host, port, protocol, and evidence. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hardening::tests::ipv6_proc_addresses_decode_correctly rc=0.
- [x] Missing or unavailable sources are reported explicitly rather than treated as safe. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hardening::tests::missing_sources_are_explicitly_unavailable rc=0.
- [x] Made-up insecure configuration fixtures verify hardening findings. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hardening::tests::insecure_configuration_fixtures_produce_findings rc=0.
- [x] Loopback, tailnet, local, and mDNS sockets are inventory only, not high findings. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hardening::tests::insecure_configuration_fixtures_produce_findings rc=0.
- [x] Wildcard sockets are high findings and UDP sockets are bound sockets. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hardening::tests::insecure_configuration_fixtures_produce_findings rc=0.
- [x] The ports view is derived from configuration findings and inventory. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm dashboard::tests::ports_include_inventory_and_are_derived rc=0.
