# Hotfix rescan verification tasks

- [x] Hotfix version is confirmed in the shipped artifact. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hotfix::tests::older_package_hotfix_verifies_closure rc=0.
- [x] The old vulnerable version is absent and the fixed version is present. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hotfix::tests::older_package_hotfix_verifies_closure rc=0.
- [x] Rescan uses current vulnerability data. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hotfix::tests::older_package_hotfix_verifies_closure rc=0.
- [x] Before/after results include artifact identity/version, CVE/advisory, severity, fixed version, source, and provenance when known. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hotfix::tests::older_package_hotfix_verifies_closure rc=0.
- [x] Findings remain open unless rescan or targeted tests verify closure. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hotfix::tests::old_after_version_stays_open rc=0.
- [x] Before/after tests use older images or packages to verify CVEs are found and hotfixes remove them. — cargo test --locked --manifest-path rust/Cargo.toml --bin nanoswarm hotfix::tests::older_package_hotfix_verifies_closure rc=0.
