# Package advisory matching tasks

- [x] Installed versions use package-manager version semantics — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm advisories::tests::arch_version_semantics rc=0.
- [x] Findings include package, CVE/advisory, severity, fixed version, and source — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm advisories::tests::made_up_omarchy_and_arch_fixtures_detect_cves rc=0.
- [x] Uncovered and unavailable package sources are explicit — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm advisories::tests::unavailable_sources_are_explicit rc=0.
- [x] Unit tests cover severity ordering, package filtering, and version comparison — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm advisories::tests::severity_ordering_and_package_filtering rc=0.
- [x] Made-up vulnerable Omarchy and Arch fixtures verify CVE detection — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm advisories::tests::made_up_omarchy_and_arch_fixtures_detect_cves rc=0.
